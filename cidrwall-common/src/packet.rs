//! Packet parsing and the "new connections only" verdict, shared by the eBPF programs and host
//! tests. Everything reads through [`Packet`], so the same code runs on an XDP frame, a TC skb
//! and a byte slice.

use crate::Family;

const ETHERNET: usize = 14;
/// Tags the programs look behind. Frames with more are dropped.
pub const MAX_VLAN_TAGS: usize = 2;
const MAX_IPV6_EXTENSIONS: usize = 8;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const DCCP: u8 = 33;
const ICMPV6: u8 = 58;
const SCTP: u8 = 132;
const UDP_LITE: u8 = 136;

const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

/// Bounds-checked access to a packet that starts at its Ethernet header.
pub trait Packet {
    fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]>;
}

impl Packet for [u8] {
    fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        self.get(offset..offset.checked_add(N)?)?.try_into().ok()
    }
}

/// An IPv4 or IPv6 header with its fixed part present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Ipv4 { offset: usize, header: usize },
    Ipv6 { offset: usize },
}

/// Why a frame has no [`Network`] header to look at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unparsed {
    /// Not well-formed IP, which the kernel does not accept as IP either.
    NotIp,
    /// More than [`MAX_VLAN_TAGS`]. The kernel strips any number of tags with VLAN ID 0, so a
    /// listed address could be behind them.
    TooManyTags,
}

/// 802.1Q or 802.1ad.
#[inline(always)]
pub const fn is_vlan(ether_type: u16) -> bool {
    matches!(ether_type, 0x8100 | 0x88a8)
}

/// Skip Ethernet and the VLAN tags.
#[inline(always)]
pub fn network<P: Packet + ?Sized>(packet: &P) -> Result<Network, Unparsed> {
    let mut offset = ETHERNET;
    let mut ether_type = u16::from_be_bytes(packet.read(12).ok_or(Unparsed::NotIp)?);
    for _ in 0..MAX_VLAN_TAGS {
        if !is_vlan(ether_type) {
            break;
        }
        ether_type = u16::from_be_bytes(packet.read(offset + 2).ok_or(Unparsed::NotIp)?);
        offset += 4;
    }
    if is_vlan(ether_type) {
        return Err(Unparsed::TooManyTags);
    }
    ip_header(packet, ether_type, offset).ok_or(Unparsed::NotIp)
}

#[inline(always)]
fn ip_header<P: Packet + ?Sized>(packet: &P, ether_type: u16, offset: usize) -> Option<Network> {
    let [first] = packet.read(offset)?;
    match ether_type {
        0x0800 if first >> 4 == 4 && first & 0x0f >= 5 => {
            packet.read::<1>(offset + 19)?;
            Some(Network::Ipv4 {
                offset,
                header: (first & 0x0f) as usize * 4,
            })
        }
        0x86dd if first >> 4 == 6 => {
            packet.read::<1>(offset + 39)?;
            Some(Network::Ipv6 { offset })
        }
        _ => None,
    }
}

/// What follows the network header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Header {
        protocol: u8,
        offset: usize,
    },
    /// A fragment other than the first, which carries no transport header.
    LaterFragment,
    /// The header chain is truncated or longer than cidrwall follows.
    Unreadable,
}

#[inline(always)]
pub fn transport<P: Packet + ?Sized>(packet: &P, network: Network) -> Transport {
    match network {
        Network::Ipv4 { offset, header } => {
            let (Some(fragment), Some([protocol])) =
                (packet.read::<2>(offset + 6), packet.read(offset + 9))
            else {
                return Transport::Unreadable;
            };
            if u16::from_be_bytes(fragment) & 0x1fff != 0 {
                return Transport::LaterFragment;
            }
            Transport::Header {
                protocol,
                offset: offset + header,
            }
        }
        Network::Ipv6 { offset } => ipv6_transport(packet, offset),
    }
}

#[inline(always)]
fn ipv6_transport<P: Packet + ?Sized>(packet: &P, start: usize) -> Transport {
    let Some([mut protocol]) = packet.read(start + 6) else {
        return Transport::Unreadable;
    };
    let mut offset = start + 40;
    for _ in 0..MAX_IPV6_EXTENSIONS {
        // Hop-by-hop, routing, fragment, authentication and destination options.
        if !matches!(protocol, 0 | 43 | 44 | 51 | 60) {
            return Transport::Header { protocol, offset };
        }
        let Some([next, length, high, low]) = packet.read(offset) else {
            return Transport::Unreadable;
        };
        offset += match protocol {
            44 => {
                if u16::from_be_bytes([high, low]) & 0xfff8 != 0 {
                    return Transport::LaterFragment;
                }
                8
            }
            51 => (length as usize + 2) * 4,
            _ => (length as usize + 1) * 8,
        };
        protocol = next;
    }
    Transport::Unreadable
}

/// Verdict on a packet from a listed source when only new connections are blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Drop,
    Pass,
    /// The packet alone does not say whether it starts a connection.
    NeedsState,
}

#[inline(always)]
pub fn judge<P: Packet + ?Sized>(packet: &P, network: Network, transport: Transport) -> Verdict {
    let (protocol, offset) = match transport {
        Transport::Header { protocol, offset } => (protocol, offset),
        // Harmless without the first fragment, which is judged on its own.
        Transport::LaterFragment => return Verdict::Pass,
        Transport::Unreadable => return Verdict::Drop,
    };
    let passes = match (network, protocol) {
        (_, TCP) => packet
            .read(offset + 13)
            .is_some_and(|[flags]: [u8; 1]| flags & (TCP_SYN | TCP_ACK) != TCP_SYN),
        (Network::Ipv4 { .. }, ICMP) => packet
            .read(offset)
            .is_some_and(|[kind]: [u8; 1]| !is_icmp_request(kind)),
        (Network::Ipv6 { .. }, ICMPV6) => packet
            .read(offset)
            .is_some_and(|[kind]: [u8; 1]| !is_icmpv6_request(kind)),
        _ if has_ports(protocol) && packet.read::<4>(offset).is_none() => false,
        _ => return Verdict::NeedsState,
    };
    if passes { Verdict::Pass } else { Verdict::Drop }
}

/// Echo, timestamp, information and address mask requests: the types conntrack starts a
/// connection for.
#[inline(always)]
const fn is_icmp_request(kind: u8) -> bool {
    matches!(kind, 8 | 13 | 15 | 17)
}

/// Echo requests and node information queries.
#[inline(always)]
const fn is_icmpv6_request(kind: u8) -> bool {
    matches!(kind, 128 | 139)
}

#[inline(always)]
const fn has_ports(protocol: u8) -> bool {
    matches!(protocol, UDP | DCCP | SCTP | UDP_LITE)
}

/// Which end of the packet is ours: the source when sending, the destination when receiving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Travel {
    Out,
    In,
}

/// One flow, seen from our side, so a packet and its reply produce the same key.
/// IPv4 addresses occupy the first four bytes. Protocols without ports use zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub local: [u8; 16],
    pub remote: [u8; 16],
    pub local_port: [u8; 2],
    pub remote_port: [u8; 2],
    pub protocol: u8,
    pub family: u8,
    /// Keeps the key free of uninitialized padding, which the kernel would hash.
    pub reserved: [u8; 2],
}

/// Key for a packet whose connection needs state; `None` for TCP, ICMP, later fragments and
/// packets without a readable header.
#[inline(always)]
pub fn flow_key<P: Packet + ?Sized>(
    packet: &P,
    network: Network,
    transport: Transport,
    travel: Travel,
) -> Option<FlowKey> {
    let Transport::Header { protocol, offset } = transport else {
        return None;
    };
    let (family, source, destination) = match network {
        Network::Ipv4 { offset, .. } => {
            if protocol == ICMP {
                return None;
            }
            (
                Family::Ipv4,
                widen(packet.read(offset + 12)?),
                widen(packet.read(offset + 16)?),
            )
        }
        Network::Ipv6 { offset } => {
            if protocol == ICMPV6 {
                return None;
            }
            (
                Family::Ipv6,
                packet.read(offset + 8)?,
                packet.read(offset + 24)?,
            )
        }
    };
    if protocol == TCP {
        return None;
    }
    let [s0, s1, d0, d1] = if has_ports(protocol) {
        packet.read(offset)?
    } else {
        [0; 4]
    };
    let (local, remote, local_port, remote_port) = match travel {
        Travel::Out => (source, destination, [s0, s1], [d0, d1]),
        Travel::In => (destination, source, [d0, d1], [s0, s1]),
    };
    Some(FlowKey {
        local,
        remote,
        local_port,
        remote_port,
        protocol,
        family: family as u8,
        reserved: [0; 2],
    })
}

#[inline(always)]
const fn widen([a, b, c, d]: [u8; 4]) -> [u8; 16] {
    [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{collection::vec as bytes, prelude::*};
    extern crate std;
    use std::{vec, vec::Vec};

    fn ethernet(tags: usize, ether_type: u16) -> Vec<u8> {
        let mut frame = [0u8; 12].to_vec();
        for _ in 0..tags {
            frame.extend([0x81, 0x00, 0x00, 0x05]);
        }
        frame.extend(ether_type.to_be_bytes());
        frame
    }

    fn ipv4(tags: usize, protocol: u8, options: usize, fragment: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = ethernet(tags, 0x0800);
        let mut header = [0u8; 20];
        header[0] = 0x45 + options as u8;
        header[6..8].copy_from_slice(&fragment.to_be_bytes());
        header[9] = protocol;
        header[12..16].copy_from_slice(&[192, 0, 2, 2]);
        header[16..20].copy_from_slice(&[192, 0, 2, 1]);
        frame.extend(header);
        frame.extend(vec![1u8; options * 4]);
        frame.extend(payload);
        frame
    }

    /// `extensions` holds (type, bytes) pairs; the next-header byte of each is filled in.
    fn ipv6(protocol: u8, extensions: &[(u8, Vec<u8>)], payload: &[u8]) -> Vec<u8> {
        let mut frame = ethernet(0, 0x86dd);
        let mut header = [0u8; 40];
        header[0] = 0x60;
        header[6] = extensions.first().map_or(protocol, |(kind, _)| *kind);
        header[8] = 0x20;
        header[24] = 0xfd;
        frame.extend(header);
        for (index, (_, bytes)) in extensions.iter().enumerate() {
            let mut bytes = bytes.clone();
            bytes[0] = extensions
                .get(index + 1)
                .map_or(protocol, |(kind, _)| *kind);
            frame.extend(bytes);
        }
        frame.extend(payload);
        frame
    }

    fn tcp(flags: u8) -> [u8; 20] {
        let mut header = [0; 20];
        header[13] = flags;
        header
    }

    fn verdict(frame: &[u8]) -> Verdict {
        let network = network(frame).unwrap();
        judge(frame, network, transport(frame, network))
    }

    #[test]
    fn tcp_is_judged_by_syn_without_ack() {
        for (flags, expected) in [
            (0x02, Verdict::Drop),
            (0x03, Verdict::Drop),
            (0xc2, Verdict::Drop),
            (0x12, Verdict::Pass),
            (0x10, Verdict::Pass),
            (0x04, Verdict::Pass),
            (0x00, Verdict::Pass),
        ] {
            assert_eq!(verdict(&ipv4(0, TCP, 0, 0, &tcp(flags))), expected);
            assert_eq!(verdict(&ipv6(TCP, &[], &tcp(flags))), expected);
        }
    }

    #[test]
    fn only_requests_are_new_icmp() {
        for kind in 0..=u8::MAX {
            let expected = |requests: &[u8]| {
                if requests.contains(&kind) {
                    Verdict::Drop
                } else {
                    Verdict::Pass
                }
            };
            assert_eq!(
                verdict(&ipv4(0, ICMP, 0, 0, &[kind, 0])),
                expected(&[8, 13, 15, 17]),
                "ICMP type {kind}"
            );
            assert_eq!(
                verdict(&ipv6(ICMPV6, &[], &[kind, 0])),
                expected(&[128, 139]),
                "ICMPv6 type {kind}"
            );
        }
    }

    #[test]
    fn other_protocols_need_state() {
        assert_eq!(verdict(&ipv4(0, UDP, 0, 0, &[0; 8])), Verdict::NeedsState);
        assert_eq!(verdict(&ipv4(0, 47, 0, 0, &[])), Verdict::NeedsState);
        assert_eq!(verdict(&ipv6(UDP, &[], &[0; 8])), Verdict::NeedsState);
    }

    #[test]
    fn truncated_transport_headers_drop() {
        assert_eq!(
            verdict(&ipv4(0, TCP, 0, 0, &tcp(0x10)[..13])),
            Verdict::Drop
        );
        assert_eq!(verdict(&ipv4(0, ICMP, 0, 0, &[])), Verdict::Drop);
        assert_eq!(verdict(&ipv4(0, UDP, 0, 0, &[0; 3])), Verdict::Drop);
        assert_eq!(verdict(&ipv6(TCP, &[(0, vec![0; 8])], &[])), Verdict::Drop);
    }

    #[test]
    fn options_tags_and_extensions_are_skipped() {
        for tags in 0..=2 {
            assert_eq!(verdict(&ipv4(tags, TCP, 10, 0, &tcp(2))), Verdict::Drop);
            assert_eq!(verdict(&ipv4(tags, TCP, 10, 0, &tcp(16))), Verdict::Pass);
        }
        for tags in 3..6 {
            assert_eq!(
                network(&ipv4(tags, TCP, 0, 0, &tcp(2))[..]),
                Err(Unparsed::TooManyTags)
            );
        }
        assert_eq!(network(&ethernet(0, 0x0806)[..]), Err(Unparsed::NotIp));
        let mut long = vec![0; 24];
        long[1] = 2;
        let mut authentication = vec![0; 24];
        authentication[1] = 4;
        let chain = [
            (0, long),
            (43, vec![0; 8]),
            (44, vec![0; 8]),
            (51, authentication),
            (60, vec![0; 8]),
        ];
        assert_eq!(verdict(&ipv6(TCP, &chain, &tcp(2))), Verdict::Drop);
        assert_eq!(verdict(&ipv6(TCP, &chain, &tcp(16))), Verdict::Pass);
        let endless = vec![(60, vec![0; 8]); MAX_IPV6_EXTENSIONS];
        assert_eq!(verdict(&ipv6(TCP, &endless, &tcp(16))), Verdict::Drop);
    }

    #[test]
    fn only_later_fragments_skip_judgement() {
        assert_eq!(verdict(&ipv4(0, TCP, 0, 0x2000, &tcp(2))), Verdict::Drop);
        assert_eq!(verdict(&ipv4(0, TCP, 0, 0x2001, &tcp(2))), Verdict::Pass);
        let mut first = vec![0; 8];
        first[3] = 1;
        let mut later = vec![0; 8];
        later[3] = 8;
        assert_eq!(verdict(&ipv6(TCP, &[(44, first)], &tcp(2))), Verdict::Drop);
        assert_eq!(verdict(&ipv6(TCP, &[(44, later)], &tcp(2))), Verdict::Pass);
    }

    fn key(frame: &[u8], travel: Travel) -> Option<FlowKey> {
        let network = network(frame).ok()?;
        flow_key(frame, network, transport(frame, network), travel)
    }

    fn reversed(frame: &[u8]) -> Vec<u8> {
        let mut reply = frame.to_vec();
        reply[26..30].copy_from_slice(&frame[30..34]);
        reply[30..34].copy_from_slice(&frame[26..30]);
        reply[34..36].copy_from_slice(&frame[36..38]);
        reply[36..38].copy_from_slice(&frame[34..36]);
        reply
    }

    #[test]
    fn a_reply_has_the_key_of_the_packet_it_answers() {
        let sent = ipv4(0, UDP, 0, 0, &[1, 2, 3, 4, 0, 0, 0, 0]);
        let expected = key(&sent, Travel::Out).unwrap();
        assert_eq!(key(&reversed(&sent), Travel::In), Some(expected));
        assert_ne!(key(&sent, Travel::In), Some(expected));
        assert_eq!(key(&ipv4(0, TCP, 0, 0, &tcp(16)), Travel::Out), None);
        assert_eq!(key(&ipv4(0, ICMP, 0, 0, &[8, 0, 0, 0]), Travel::Out), None);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(frame in bytes(any::<u8>(), 0..200), ether in 0usize..4) {
            let mut frame = frame;
            // Steer random input past the EtherType check most of the time.
            let ether_type = [None, Some((0x0800u16, 0x45)), Some((0x86dd, 0x60)), Some((0x8100, 0))][ether];
            if let (Some((kind, first)), true) = (ether_type, frame.len() > 14) {
                frame[12..14].copy_from_slice(&kind.to_be_bytes());
                frame[14] = first;
            }
            if let Ok(network) = network(&frame[..]) {
                let transport = transport(&frame[..], network);
                judge(&frame[..], network, transport);
                flow_key(&frame[..], network, transport, Travel::In);
            }
        }

        #[test]
        fn a_new_tcp_connection_never_passes(
            tags in 0usize..3,
            options in 0usize..11,
            flags in any::<u8>(),
            payload in bytes(any::<u8>(), 0..32),
            extensions in bytes((prop::sample::select(vec![0u8, 43, 60]), 0u8..4), 0..10),
        ) {
            let mut segment = tcp((flags | TCP_SYN) & !TCP_ACK).to_vec();
            segment.extend(payload);
            prop_assert_eq!(verdict(&ipv4(tags, TCP, options, 0, &segment)), Verdict::Drop);
            let extensions: Vec<_> = extensions
                .into_iter()
                .map(|(kind, length)| {
                    let mut bytes = vec![0; (length as usize + 1) * 8];
                    bytes[1] = length;
                    (kind, bytes)
                })
                .collect();
            prop_assert_eq!(verdict(&ipv6(TCP, &extensions, &segment)), Verdict::Drop);
        }
    }
}
