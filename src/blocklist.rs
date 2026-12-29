use anyhow::{Context, Result};
use ipnet::IpNet;
use std::{
    io::BufRead,
    net::{Ipv4Addr, Ipv6Addr},
};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressInterval {
    V4 {
        first: Ipv4Addr,
        after_last: Option<Ipv4Addr>,
    },
    V6 {
        first: Ipv6Addr,
        after_last: Option<Ipv6Addr>,
    },
}

impl AddressInterval {
    pub fn boundary_elements(self) -> usize {
        match self {
            Self::V4 { after_last, .. } => 1 + usize::from(after_last.is_some()),
            Self::V6 { after_last, .. } => 1 + usize::from(after_last.is_some()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPrefix {
    V4 { address: Ipv4Addr, prefix_len: u8 },
    V6 { address: Ipv6Addr, prefix_len: u8 },
}

/// Decompose an inclusive address interval into the smallest set of CIDR prefixes.
pub fn interval_prefixes(interval: AddressInterval) -> Vec<AddressPrefix> {
    match interval {
        AddressInterval::V4 { first, after_last } => {
            let mut start = u32::from(first);
            let end = after_last.map_or(u32::MAX, |value| u32::from(value) - 1);
            let mut out = Vec::new();
            loop {
                let alignment = if start == 0 {
                    32
                } else {
                    start.trailing_zeros()
                };
                let remaining = u64::from(end) - u64::from(start) + 1;
                let fit = 63 - remaining.leading_zeros();
                let host_bits = alignment.min(fit);
                out.push(AddressPrefix::V4 {
                    address: Ipv4Addr::from(start),
                    prefix_len: (32 - host_bits) as u8,
                });
                let size = 1u64 << host_bits;
                let next = u64::from(start) + size;
                if next > u64::from(end) {
                    break;
                }
                start = next as u32;
            }
            out
        }
        AddressInterval::V6 { first, after_last } => {
            let mut start = u128::from(first);
            let end = after_last.map_or(u128::MAX, |value| u128::from(value) - 1);
            let mut out = Vec::new();
            loop {
                if start == 0 && end == u128::MAX {
                    out.push(AddressPrefix::V6 {
                        address: Ipv6Addr::UNSPECIFIED,
                        prefix_len: 0,
                    });
                    break;
                }
                let alignment = if start == 0 {
                    128
                } else {
                    start.trailing_zeros()
                };
                let remaining = end - start + 1;
                let fit = 127 - remaining.leading_zeros();
                let host_bits = alignment.min(fit);
                out.push(AddressPrefix::V6 {
                    address: Ipv6Addr::from(start),
                    prefix_len: (128 - host_bits) as u8,
                });
                let Some(next) = start.checked_add(1u128 << host_bits) else {
                    break;
                };
                if next > end {
                    break;
                }
                start = next;
            }
            out
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamStats {
    pub cidrs: u64,
    pub ipv4_intervals: u64,
    pub ipv6_intervals: u64,
    pub ipv4_boundaries: u64,
    pub ipv6_boundaries: u64,
}

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("I/O while reading blocklist at line {line}: {source}")]
    Io { line: usize, source: std::io::Error },
    #[error("invalid CIDR at line {line}: {text:?}: {source}")]
    Invalid {
        line: usize,
        text: String,
        source: ipnet::AddrParseError,
    },
    #[error("non-canonical blocklist at line {line}: {text:?}: {reason}")]
    NonCanonical {
        line: usize,
        text: String,
        reason: &'static str,
    },
}

/// An inclusive address range. IPv4 ranges sort before IPv6 ones, as they do in a list file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Span {
    ipv6: bool,
    first: u128,
    last: u128,
}

impl Span {
    fn new(net: IpNet) -> Self {
        let (ipv6, first, host_bits) = match net {
            IpNet::V4(net) => (
                false,
                u128::from(u32::from(net.network())),
                32 - net.prefix_len(),
            ),
            IpNet::V6(net) => (true, u128::from(net.network()), 128 - net.prefix_len()),
        };
        let hosts = 1u128
            .checked_shl(u32::from(host_bits))
            .map_or(u128::MAX, |size| size - 1);
        Self {
            ipv6,
            first,
            last: first | hosts,
        }
    }

    fn interval(self) -> AddressInterval {
        // IPv4 spans are built from `u32` bounds, so truncating to one is lossless.
        if self.ipv6 {
            AddressInterval::V6 {
                first: Ipv6Addr::from(self.first),
                after_last: self.last.checked_add(1).map(Ipv6Addr::from),
            }
        } else {
            AddressInterval::V4 {
                first: Ipv4Addr::from(self.first as u32),
                after_last: (self.last as u32).checked_add(1).map(Ipv4Addr::from),
            }
        }
    }
}

/// Reads a canonical list file (sorted, disjoint, IPv4 first), joining adjacent CIDRs.
pub struct Intervals<R> {
    reader: R,
    line: String,
    number: usize,
    cidrs: u64,
    pending: Option<Span>,
}

impl<R: BufRead> Intervals<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            line: String::new(),
            number: 0,
            cidrs: 0,
            pending: None,
        }
    }

    /// CIDRs read so far.
    pub fn cidrs(&self) -> u64 {
        self.cidrs
    }

    fn next_span(&mut self) -> Result<Option<Span>> {
        while let Some(net) = self.next_net()? {
            let span = Span::new(net);
            let Some(pending) = &mut self.pending else {
                self.pending = Some(span);
                continue;
            };
            if pending.ipv6 && !span.ipv6 {
                return Err(self.non_canonical("IPv4 CIDR appears after IPv6"));
            }
            if pending.ipv6 == span.ipv6 {
                if span.first <= pending.last {
                    return Err(
                        self.non_canonical("CIDRs are duplicated, overlapping, or out of order")
                    );
                }
                if pending.last + 1 == span.first {
                    pending.last = span.last;
                    continue;
                }
            }
            return Ok(self.pending.replace(span));
        }
        Ok(self.pending.take())
    }

    fn next_net(&mut self) -> Result<Option<IpNet>> {
        loop {
            self.number += 1;
            self.line.clear();
            let read = self
                .reader
                .read_line(&mut self.line)
                .map_err(|source| ParseError::Io {
                    line: self.number,
                    source,
                })?;
            if read == 0 {
                return Ok(None);
            }
            let value = self.line.trim();
            if value.is_empty() || value.starts_with('#') {
                continue;
            }
            let net = value
                .parse::<IpNet>()
                .map_err(|source| ParseError::Invalid {
                    line: self.number,
                    text: value.to_owned(),
                    source,
                })?;
            if net != net.trunc() {
                return Err(self.non_canonical("CIDR has host bits set"));
            }
            self.cidrs += 1;
            return Ok(Some(net));
        }
    }

    fn non_canonical(&self, reason: &'static str) -> anyhow::Error {
        ParseError::NonCanonical {
            line: self.number,
            text: self.line.trim().to_owned(),
            reason,
        }
        .into()
    }
}

/// Read a list and emit complete intervals in bounded chunks of one address family.
pub fn stream_chunks(
    reader: impl BufRead,
    max_boundary_elements: usize,
    mut emit: impl FnMut(&[AddressInterval]) -> Result<()>,
) -> Result<StreamStats> {
    anyhow::ensure!(
        max_boundary_elements > 0,
        "max_boundary_elements must be positive"
    );
    let mut stats = StreamStats::default();
    let mut intervals = Intervals::new(reader);
    let mut chunk = Vec::new();
    let mut boundaries = 0usize;
    let mut ipv6 = false;
    while let Some(span) = intervals.next_span()? {
        let interval = span.interval();
        let elements = interval.boundary_elements();
        if !chunk.is_empty() && (span.ipv6 != ipv6 || boundaries + elements > max_boundary_elements)
        {
            emit(&chunk)?;
            chunk.clear();
            boundaries = 0;
        }
        ipv6 = span.ipv6;
        chunk.push(interval);
        boundaries += elements;
        if ipv6 {
            stats.ipv6_intervals += 1;
            stats.ipv6_boundaries += elements as u64;
        } else {
            stats.ipv4_intervals += 1;
            stats.ipv4_boundaries += elements as u64;
        }
        if boundaries >= max_boundary_elements {
            emit(&chunk)?;
            chunk.clear();
            boundaries = 0;
        }
    }
    if !chunk.is_empty() {
        emit(&chunk)?;
    }
    stats.cidrs = intervals.cidrs();
    Ok(stats)
}

/// One list taking part in [`merge`].
pub struct Source<R> {
    /// Named in errors.
    pub name: String,
    /// The bit that marks this list's addresses.
    pub mask: u8,
    pub intervals: Intervals<R>,
}

/// Split overlapping lists into disjoint intervals, each with the mask of every list that
/// contains it. A longest-prefix lookup returns one entry, so that entry has to name them all.
///
/// Holds one interval per list in memory. Neighbouring intervals always differ in their mask:
/// one only ends where some list starts or stops.
pub fn merge<R: BufRead>(
    sources: &mut [Source<R>],
    mut emit: impl FnMut(AddressInterval, u8) -> Result<()>,
) -> Result<()> {
    fn next<R: BufRead>(source: &mut Source<R>) -> Result<Option<Span>> {
        source
            .intervals
            .next_span()
            .with_context(|| format!("read list {}", source.name))
    }
    let mut current = Vec::with_capacity(sources.len());
    for source in sources.iter_mut() {
        current.push(next(source)?);
    }
    while let Some(start) = current.iter().flatten().min().copied() {
        let mut mask = 0;
        let mut last = u128::MAX;
        for (source, span) in sources.iter().zip(&current) {
            let Some(span) = span.filter(|span| span.ipv6 == start.ipv6) else {
                continue;
            };
            if span.first == start.first {
                mask |= source.mask;
                last = last.min(span.last);
            } else {
                last = last.min(span.first - 1);
            }
        }
        emit(Span { last, ..start }.interval(), mask)?;
        for (source, slot) in sources.iter_mut().zip(&mut current) {
            let Some(span) = slot else { continue };
            if span.ipv6 != start.ipv6 || span.first != start.first {
                continue;
            }
            if span.last == last {
                *slot = next(source)?;
            } else {
                span.first = last + 1;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(text: &str, limit: usize) -> Result<(Vec<Vec<AddressInterval>>, StreamStats)> {
        let mut chunks = Vec::new();
        let stats = stream_chunks(Cursor::new(text), limit, |chunk| {
            chunks.push(chunk.to_vec());
            Ok(())
        })?;
        Ok((chunks, stats))
    }

    #[test]
    fn streams_canonical_mixed_lists_and_coalesces_adjacency() {
        let (chunks, stats) = parse(
            "# generated\n10.0.0.0/25\n10.0.0.128/25\n2001:db8::/127\n",
            100,
        )
        .unwrap();
        assert_eq!(stats.cidrs, 3);
        assert_eq!(stats.ipv4_intervals, 1);
        assert_eq!(stats.ipv6_intervals, 1);
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            chunks[0],
            vec![AddressInterval::V4 {
                first: "10.0.0.0".parse().unwrap(),
                after_last: Some("10.0.1.0".parse().unwrap()),
            }]
        );
    }

    #[test]
    fn respects_boundary_element_limit() {
        let (chunks, _) = parse("10.0.0.0/32\n10.0.0.2/32\n10.0.0.4/32\n", 2).unwrap();
        assert_eq!(chunks.len(), 3);
        assert!(chunks.iter().all(|chunk| {
            chunk
                .iter()
                .map(|interval| interval.boundary_elements())
                .sum::<usize>()
                <= 2
        }));
    }

    #[test]
    fn rejects_noncanonical_input() {
        for (text, line) in [
            ("10.0.0.7/24\n", 1),
            ("10.0.0.2/32\n10.0.0.0/32\n", 2),
            ("10.0.0.0/32\n10.0.0.0/32\n", 2),
            ("2001:db8::/128\n10.0.0.0/32\n", 2),
        ] {
            let error = parse(text, 100).unwrap_err().to_string();
            assert!(error.contains(&format!("line {line}")), "{error}");
        }
    }

    #[test]
    fn handles_address_space_end_with_one_boundary() {
        let (chunks, stats) = parse("255.255.255.255/32\n", 1).unwrap();
        assert_eq!(stats.ipv4_intervals, 1);
        assert_eq!(stats.ipv4_boundaries, 1);
        assert_eq!(chunks[0][0].boundary_elements(), 1);
    }

    #[test]
    fn decomposes_intervals_into_minimal_prefixes() {
        assert_eq!(
            interval_prefixes(AddressInterval::V4 {
                first: "10.0.0.0".parse().unwrap(),
                after_last: Some("10.0.1.0".parse().unwrap()),
            }),
            [AddressPrefix::V4 {
                address: "10.0.0.0".parse().unwrap(),
                prefix_len: 24
            }]
        );
        assert_eq!(
            interval_prefixes(AddressInterval::V6 {
                first: Ipv6Addr::UNSPECIFIED,
                after_last: None,
            }),
            [AddressPrefix::V6 {
                address: Ipv6Addr::UNSPECIFIED,
                prefix_len: 0
            }]
        );
    }

    fn merged(lists: &[&str]) -> Result<Vec<(AddressInterval, u8)>> {
        let mut sources: Vec<_> = lists
            .iter()
            .enumerate()
            .map(|(index, text)| Source {
                name: format!("list{index}"),
                mask: 1 << index,
                intervals: Intervals::new(Cursor::new(*text)),
            })
            .collect();
        let mut out = Vec::new();
        merge(&mut sources, |interval, mask| {
            out.push((interval, mask));
            Ok(())
        })?;
        Ok(out)
    }

    #[test]
    fn merging_splits_overlaps_and_keeps_every_owner() {
        let v4 = |first: &str, after: &str| AddressInterval::V4 {
            first: first.parse().unwrap(),
            after_last: Some(after.parse().unwrap()),
        };
        assert_eq!(
            merged(&["10.0.0.0/24\n", "10.0.0.128/32\n10.0.1.0/24\n", ""]).unwrap(),
            [
                (v4("10.0.0.0", "10.0.0.128"), 1),
                (v4("10.0.0.128", "10.0.0.129"), 3),
                (v4("10.0.0.129", "10.0.1.0"), 1),
                (v4("10.0.1.0", "10.0.2.0"), 2),
            ]
        );
        // Both ends of both address spaces, where bounds could overflow.
        assert_eq!(
            merged(&["0.0.0.0/0\n::/0\n", "0.0.0.0/0\n::/0\n"]).unwrap(),
            [
                (
                    AddressInterval::V4 {
                        first: Ipv4Addr::UNSPECIFIED,
                        after_last: None
                    },
                    3
                ),
                (
                    AddressInterval::V6 {
                        first: Ipv6Addr::UNSPECIFIED,
                        after_last: None
                    },
                    3
                ),
            ]
        );
    }

    #[test]
    fn merging_names_the_list_that_is_invalid() {
        let error = merged(&["10.0.0.0/24\n", "10.0.0.0/24\nnope\n"]).unwrap_err();
        let error = format!("{error:#}");
        assert!(
            error.contains("list1") && error.contains("line 2"),
            "{error}"
        );
    }

    /// Compare with looking each address up in each list, for many random overlapping lists.
    #[test]
    fn merging_agrees_with_checking_every_list() {
        // A fixed xorshift sequence keeps failures reproducible.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        const V4: u32 = 0xffff_ff00;
        const V6: u128 = u128::MAX - 0xff;
        for _ in 0..2_000 {
            let mut texts = Vec::new();
            let mut members = Vec::new();
            for _ in 0..=random(8) {
                let mut text = String::new();
                let mut member = [[false; 256]; 2];
                for (family, member) in member.iter_mut().enumerate() {
                    let mut at = 0u64;
                    loop {
                        at += random(24);
                        let bits = random(6);
                        at = at.next_multiple_of(1 << bits);
                        if at >= 256 {
                            break;
                        }
                        let (low, size) = (at as usize, 1usize << bits);
                        text += &if family == 0 {
                            format!("{}/{}\n", Ipv4Addr::from(V4 + low as u32), 32 - bits)
                        } else {
                            format!("{}/{}\n", Ipv6Addr::from(V6 + low as u128), 128 - bits)
                        };
                        member[low..low + size].fill(true);
                        at += size as u64;
                    }
                }
                texts.push(text);
                members.push(member);
            }
            let texts: Vec<_> = texts.iter().map(String::as_str).collect();
            let mut found = [[0u8; 256]; 2];
            let mut previous = None;
            for (interval, mask) in merged(&texts).unwrap() {
                assert_ne!(mask, 0);
                let (family, first, end) = match interval {
                    AddressInterval::V4 { first, after_last } => (
                        0,
                        (u32::from(first) - V4) as usize,
                        after_last.map_or(256, |after| (u32::from(after) - V4) as usize),
                    ),
                    AddressInterval::V6 { first, after_last } => (
                        1,
                        (u128::from(first) - V6) as usize,
                        after_last.map_or(256, |after| (u128::from(after) - V6) as usize),
                    ),
                };
                assert_ne!(previous, Some((family, first, mask)), "not joined");
                previous = Some((family, end, mask));
                for slot in &mut found[family][first..end] {
                    assert_eq!(*slot, 0, "intervals overlap");
                    *slot = mask;
                }
            }
            for (family, found) in found.iter().enumerate() {
                for (address, found) in found.iter().enumerate() {
                    let expected = members
                        .iter()
                        .enumerate()
                        .filter(|(_, member)| member[family][address])
                        .fold(0, |mask, (list, _)| mask | 1 << list);
                    assert_eq!(*found, expected, "{texts:?} at {family}/{address}");
                }
            }
        }
    }
}
