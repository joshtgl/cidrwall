//! Runs the compiled XDP and flow-tracking programs on crafted packets with `BPF_PROG_TEST_RUN`.
//!
//! These need root and a bpffs at `/sys/fs/bpf`, so they are ignored by default:
//!
//! ```console
//! CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test --test ebpf -- --ignored
//! ```
#![cfg(feature = "xdp")]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use aya::{
    Ebpf, EbpfLoader, TestRun, TestRunOptions,
    maps::{Array, HashMap, LpmTrie, PerCpuArray, PerCpuHashMap, PerCpuValues, lpm_trie::Key},
    programs::{SchedClassifier, Xdp},
    util::nr_cpus,
};
use cidrwall_common::{
    Control, Counters, Family, FlowEvent, LAYOUT_VERSION, MAX_LISTS, Policy, PolicyKey,
    counter_index, packet::FlowKey,
};
use std::{fs, path::PathBuf, sync::atomic::AtomicU32, thread, time::Duration};

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/cidrwall-xdp"));
/// Test runs without a context arrive on loopback.
const LOOPBACK: u32 = 1;
const XDP_DROP: u32 = 1;
const XDP_PASS: u32 = 2;

/// Policies for the list with bit 1, which contains the `LISTED` addresses.
const ALL: Policy = policy(1, 0, 0);
const TRACK: Policy = policy(0, 1, 0);
const NFTABLES: Policy = policy(0, 0, 1);

const fn policy(all: u8, track: u8, nftables: u8) -> Policy {
    Policy {
        all,
        track,
        nftables,
        reserved: 0,
    }
}

const LISTED: [u8; 4] = [192, 0, 2, 2];
const UNLISTED: [u8; 4] = [198, 51, 100, 2];
const OURS: [u8; 4] = [203, 0, 113, 1];
const LISTED6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const UNLISTED6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const OURS6: [u8; 16] = [0x20, 1, 0xd, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const GRE: u8 = 47;
const ICMPV6: u8 = 58;

struct Programs {
    ebpf: Ebpf,
    pins: PathBuf,
}

impl Programs {
    fn load(policy: Policy, timeout: Duration, unreplied: Duration) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let pins = PathBuf::from(format!(
            "/sys/fs/bpf/cidrwall-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir(&pins).unwrap();
        let mut loader = EbpfLoader::new();
        for trie in ["IPV4_A", "IPV4_B", "IPV6_A", "IPV6_B"] {
            loader.map_max_entries(trie, 16);
        }
        let ebpf = loader
            .default_map_pin_directory(&pins)
            .override_global("FLOW_TIMEOUT_NS", &(timeout.as_nanos() as u64), true)
            .override_global(
                "FLOW_UNREPLIED_TIMEOUT_NS",
                &(unreplied.as_nanos() as u64),
                true,
            )
            .load(OBJECT)
            .unwrap();
        let mut programs = Self { ebpf, pins };
        let xdp: &mut Xdp = programs.program("cidrwall");
        xdp.load().unwrap();
        let tracker: &mut SchedClassifier = programs.program("cidrwall_track");
        tracker.load().unwrap();

        programs.set_lists(1);
        programs.set_policy(0, policy);
        let mut counters: PerCpuHashMap<_, u32, Counters> = programs.map("COUNTERS");
        let zeroed = vec![Counters::default(); nr_cpus().unwrap().get() as usize];
        counters
            .insert(&LOOPBACK, PerCpuValues::try_from(zeroed).unwrap(), 0)
            .unwrap();
        programs
    }

    fn set_policy(&mut self, slot: u32, policy: Policy) {
        let mut policies: HashMap<_, PolicyKey, Policy> = self.map("POLICY");
        let ifindex = LOOPBACK;
        policies
            .insert(&PolicyKey { ifindex, slot }, &policy, 0)
            .unwrap();
    }

    /// Put the listed addresses on these lists, in slot A.
    fn set_lists(&mut self, lists: u8) {
        let mut trie: LpmTrie<_, [u8; 4], u8> = self.map("IPV4_A");
        trie.insert(&Key::new(32, LISTED), &lists, 0).unwrap();
        let mut trie: LpmTrie<_, [u8; 16], u8> = self.map("IPV6_A");
        trie.insert(&Key::new(128, LISTED6), &lists, 0).unwrap();
    }

    /// Dropped packets counted for each list.
    fn list_drops(&mut self, family: Family) -> Vec<u64> {
        let drops: PerCpuArray<_, Counters> = self.map("LIST_DROPS");
        let index = counter_index(family, true);
        (0..MAX_LISTS)
            .map(|list| {
                let cpus = drops.get(&list, 0).unwrap();
                cpus.iter().map(|cpu| cpu.slots[index].packets).sum()
            })
            .collect()
    }

    fn new(policy: Policy) -> Self {
        Self::load(policy, Duration::from_secs(180), Duration::from_secs(30))
    }

    fn program<'a, T>(&'a mut self, name: &str) -> &'a mut T
    where
        &'a mut T: TryFrom<&'a mut aya::programs::Program, Error: std::fmt::Debug>,
    {
        self.ebpf.program_mut(name).unwrap().try_into().unwrap()
    }

    fn map<'a, T>(&'a mut self, name: &str) -> T
    where
        T: TryFrom<&'a mut aya::maps::Map, Error: std::fmt::Debug>,
    {
        self.ebpf.map_mut(name).unwrap().try_into().unwrap()
    }

    fn receive(&mut self, frame: &[u8]) -> u32 {
        let program: &mut Xdp = self.program("cidrwall");
        run(program, frame)
    }

    fn send(&mut self, frame: &[u8]) {
        let program: &mut SchedClassifier = self.program("cidrwall_track");
        assert_eq!(run(program, frame) as i32, -1, "the tracker must not judge");
    }

    fn flows(&mut self) -> Vec<FlowKey> {
        let flows: HashMap<_, FlowKey, u64> = self.map("FLOWS");
        flows.keys().map(Result::unwrap).collect()
    }

    fn events(&mut self, event: FlowEvent) -> u64 {
        let events: PerCpuArray<_, u64> = self.map("FLOW_EVENTS");
        events.get(&(event as u32), 0).unwrap().iter().sum()
    }

    fn packets(&mut self, family: Family, dropped: bool) -> u64 {
        let counters: PerCpuHashMap<_, u32, Counters> = self.map("COUNTERS");
        counters
            .get(&LOOPBACK, 0)
            .unwrap()
            .iter()
            .map(|cpu| cpu.slots[counter_index(family, dropped)].packets)
            .sum()
    }
}

impl Drop for Programs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.pins);
    }
}

fn run<T>(program: &T, frame: &[u8]) -> u32
where
    T: for<'a> TestRun<Opts<'a> = TestRunOptions<'a>, Result = aya::TestRunResult>,
{
    let mut options = TestRunOptions::new();
    options.data_in = Some(frame);
    program
        .test_run(options)
        .unwrap_or_else(|error| panic!("test run of a {} byte frame: {error:?}", frame.len()))
        .return_value
}

#[derive(Clone)]
struct Ip {
    source: Vec<u8>,
    destination: Vec<u8>,
    protocol: u8,
    tags: usize,
    /// IPv4 fragment field: 0x2000 is "more fragments", the low bits are the offset.
    fragment: u16,
    /// IPv4 options, or IPv6 extension headers as (type, bytes).
    options: usize,
    extensions: Vec<(u8, Vec<u8>)>,
}

fn v4(source: [u8; 4], destination: [u8; 4], protocol: u8) -> Ip {
    Ip {
        source: source.to_vec(),
        destination: destination.to_vec(),
        protocol,
        tags: 0,
        fragment: 0,
        options: 0,
        extensions: Vec::new(),
    }
}

fn v6(source: [u8; 16], destination: [u8; 16], protocol: u8) -> Ip {
    Ip {
        source: source.to_vec(),
        destination: destination.to_vec(),
        ..v4([0; 4], [0; 4], protocol)
    }
}

impl Ip {
    fn frame(&self, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![2; 12];
        for tag in 0..self.tags {
            let kind: u16 = if tag == 0 && self.tags == 2 {
                0x88a8
            } else {
                0x8100
            };
            frame.extend(kind.to_be_bytes());
            frame.extend([0, 7]);
        }
        if self.source.len() == 4 {
            let header = 20 + self.options * 4;
            frame.extend([0x08, 0x00, 0x40 | (header / 4) as u8, 0]);
            frame.extend(((header + payload.len()) as u16).to_be_bytes());
            frame.extend([0, 1]);
            frame.extend(self.fragment.to_be_bytes());
            frame.extend([64, self.protocol, 0, 0]);
            frame.extend(&self.source);
            frame.extend(&self.destination);
            frame.extend(vec![1; self.options * 4]);
        } else {
            let length: usize = self.extensions.iter().map(|(_, bytes)| bytes.len()).sum();
            let next = |index: usize| {
                self.extensions
                    .get(index)
                    .map_or(self.protocol, |(kind, _)| *kind)
            };
            frame.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
            frame.extend(((length + payload.len()) as u16).to_be_bytes());
            frame.extend([next(0), 64]);
            frame.extend(&self.source);
            frame.extend(&self.destination);
            for (index, (_, bytes)) in self.extensions.iter().enumerate() {
                frame.push(next(index + 1));
                frame.extend(&bytes[1..]);
            }
        }
        frame.extend(payload);
        frame
    }
}

fn tcp(flags: u8) -> Vec<u8> {
    let mut header = vec![0x1f, 0x90, 0x9c, 0x40, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0];
    header[13] = flags;
    header.extend([0xff, 0xff, 0, 0, 0, 0]);
    header
}

fn udp(source: u16, destination: u16) -> Vec<u8> {
    let mut header = source.to_be_bytes().to_vec();
    header.extend(destination.to_be_bytes());
    header.extend([0, 12, 0, 0, 1, 2, 3, 4]);
    header
}

const SYN: u8 = 0x02;
const SYN_ACK: u8 = 0x12;
const ACK: u8 = 0x10;

/// Packets from the listed address, and whether each is dropped while no flow is open.
/// `None` depends on how the policy handles UDP.
fn packets() -> Vec<(String, Vec<u8>, Option<bool>)> {
    let mut packets = Vec::new();
    let mut add = |name: String, frame: Vec<u8>, dropped| packets.push((name, frame, dropped));
    let from4 = |protocol| v4(LISTED, OURS, protocol);
    let from6 = |protocol| v6(LISTED6, OURS6, protocol);
    for (family, ip, icmp, request, reply) in [
        ("IPv4", from4 as fn(u8) -> Ip, ICMP, 8, 0),
        ("IPv6", from6 as fn(u8) -> Ip, ICMPV6, 128, 129),
    ] {
        for (name, flags, dropped) in [
            ("SYN", SYN, true),
            ("SYN with ECN bits", SYN | 0xc0, true),
            ("SYN-ACK", SYN_ACK, false),
            ("ACK", ACK, false),
            ("RST", 0x04, false),
            ("FIN-ACK", 0x11, false),
        ] {
            add(
                format!("{family} {name}"),
                ip(TCP).frame(&tcp(flags)),
                Some(dropped),
            );
        }
        for tags in 1..=2 {
            let tagged = Ip { tags, ..ip(TCP) };
            add(
                format!("{family} SYN, {tags} tags"),
                tagged.frame(&tcp(SYN)),
                Some(true),
            );
            add(
                format!("{family} ACK, {tags} tags"),
                tagged.frame(&tcp(ACK)),
                Some(false),
            );
        }
        add(
            format!("{family} echo request"),
            ip(icmp).frame(&[request, 0, 0, 0, 0, 1, 0, 1]),
            Some(true),
        );
        add(
            format!("{family} echo reply"),
            ip(icmp).frame(&[reply, 0, 0, 0, 0, 1, 0, 1]),
            Some(false),
        );
        let requests: &[u8] = if icmp == ICMP { &[13, 15, 17] } else { &[139] };
        for kind in requests {
            add(
                format!("{family} ICMP request type {kind}"),
                ip(icmp).frame(&[*kind, 0, 0, 0, 0, 1, 0, 1]),
                Some(true),
            );
        }
        add(format!("{family} UDP"), ip(UDP).frame(&udp(53, 4000)), None);
        add(format!("{family} GRE"), ip(GRE).frame(&[0; 8]), None);
        add(
            format!("{family} truncated TCP"),
            ip(TCP).frame(&tcp(ACK)[..12]),
            Some(true),
        );
        add(
            format!("{family} truncated UDP"),
            ip(UDP).frame(&[0; 3]),
            Some(true),
        );
    }
    let options = Ip {
        options: 10,
        ..from4(TCP)
    };
    add(
        "IPv4 SYN, options".into(),
        options.frame(&tcp(SYN)),
        Some(true),
    );
    add(
        "IPv4 ACK, options".into(),
        options.frame(&tcp(ACK)),
        Some(false),
    );
    let first = Ip {
        fragment: 0x2000,
        ..from4(TCP)
    };
    add(
        "IPv4 first fragment".into(),
        first.frame(&tcp(SYN)),
        Some(true),
    );
    let later = Ip {
        fragment: 0x0010,
        ..from4(TCP)
    };
    add(
        "IPv4 later fragment".into(),
        later.frame(&tcp(SYN)),
        Some(false),
    );

    let mut long = vec![0; 32];
    long[1] = 3;
    let mut authentication = vec![0; 24];
    authentication[1] = 4;
    let fragment = |offset: u8| (44, vec![0, 0, offset, 1, 0, 0, 0, 1]);
    let extended = |extensions| Ip {
        extensions,
        ..from6(TCP)
    };
    let chain = extended(vec![
        (0, long),
        (43, vec![0; 8]),
        fragment(0),
        (51, authentication),
        (60, vec![0; 8]),
    ]);
    add(
        "IPv6 SYN, extensions".into(),
        chain.frame(&tcp(SYN)),
        Some(true),
    );
    add(
        "IPv6 ACK, extensions".into(),
        chain.frame(&tcp(ACK)),
        Some(false),
    );
    add(
        "IPv6 later fragment".into(),
        extended(vec![fragment(1)]).frame(&tcp(SYN)),
        Some(false),
    );
    add(
        "IPv6 endless extensions".into(),
        extended(vec![(60, vec![0; 8]); 9]).frame(&tcp(ACK)),
        Some(true),
    );
    add(
        "IPv6 truncated extension".into(),
        extended(vec![(0, vec![0; 8])]).frame(&[])[..56].to_vec(),
        Some(true),
    );
    packets
}

fn judge_everything(policy: Policy, expected: impl Fn(Option<bool>) -> bool) {
    let mut programs = Programs::new(policy);
    let mut wrong = Vec::new();
    for (name, frame, dropped) in packets() {
        let want = if expected(dropped) {
            XDP_DROP
        } else {
            XDP_PASS
        };
        let got = programs.receive(&frame);
        if got != want {
            wrong.push(format!("{name}: got {got}, want {want}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
#[ignore = "requires root"]
fn all_mode_drops_every_listed_packet() {
    judge_everything(ALL, |_| true);
}

#[test]
#[ignore = "requires root"]
fn tracking_mode_drops_new_connections_and_unknown_flows() {
    judge_everything(TRACK, |dropped| dropped.unwrap_or(true));
}

#[test]
#[ignore = "requires root"]
fn nftables_mode_passes_what_it_cannot_judge() {
    judge_everything(NFTABLES, |dropped| dropped.unwrap_or(false));
}

#[test]
#[ignore = "requires root"]
fn unlisted_and_foreign_frames_pass_under_every_policy() {
    for policy in [ALL, TRACK, NFTABLES] {
        let mut programs = Programs::new(policy);
        let arp = [vec![0xff; 12], vec![0x08, 0x06], vec![0; 28]].concat();
        for frame in [
            v4(UNLISTED, OURS, TCP).frame(&tcp(SYN)),
            v4(UNLISTED, OURS, UDP).frame(&udp(1, 2)),
            v6(UNLISTED6, OURS6, TCP).frame(&tcp(SYN)),
            // Listed as the destination only.
            v4(OURS, LISTED, TCP).frame(&tcp(SYN)),
            arp,
            v4(LISTED, OURS, TCP).frame(&[])[..24].to_vec(),
        ] {
            assert_eq!(programs.receive(&frame), XDP_PASS, "{policy:?}");
        }
        assert_eq!(programs.packets(Family::Ipv4, false), 3);
        assert_eq!(programs.packets(Family::Ipv6, false), 1);
        assert_eq!(programs.packets(Family::Other, false), 2);
        assert_eq!(programs.packets(Family::Ipv4, true), 0);
    }
}

#[test]
#[ignore = "requires root"]
fn an_interface_without_a_policy_drops_everything_listed() {
    let mut programs = Programs::new(TRACK);
    let mut policies: HashMap<_, PolicyKey, Policy> = programs.map("POLICY");
    let ifindex = LOOPBACK;
    policies.remove(&PolicyKey { ifindex, slot: 0 }).unwrap();
    let ack = v4(LISTED, OURS, TCP).frame(&tcp(ACK));
    assert_eq!(programs.receive(&ack), XDP_DROP);
    assert_eq!(programs.packets(Family::Ipv4, true), 1);
}

/// Each of two lists gets each possible setting, and the address is on every combination of them.
#[test]
#[ignore = "requires root"]
fn the_strictest_list_decides_and_is_counted() {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
    enum Rule {
        None,
        Nftables,
        Track,
        All,
    }
    let rules = [Rule::None, Rule::Nftables, Rule::Track, Rule::All];
    let mut programs = Programs::new(Policy::default());
    // For each packet, the weakest rule that drops it.
    let frames = [
        (tcp(SYN), TCP, Rule::Nftables),
        (udp(53, 4000), UDP, Rule::Track),
        (tcp(ACK), TCP, Rule::All),
    ];
    for first in rules {
        for second in rules {
            let mut policy = Policy::default();
            for (bit, rule) in [(1, first), (2, second)] {
                match rule {
                    Rule::None => {}
                    Rule::Nftables => policy.nftables |= bit,
                    Rule::Track => policy.track |= bit,
                    Rule::All => policy.all |= bit,
                }
            }
            programs.set_policy(0, policy);
            for lists in 1..=3u8 {
                programs.set_lists(lists);
                let on: Vec<_> = [(0, first), (1, second)]
                    .into_iter()
                    .filter(|(list, _)| lists & 1 << list != 0)
                    .collect();
                let strictest = on.iter().map(|(_, rule)| *rule).max().unwrap();
                for (payload, protocol, needs) in &frames {
                    let case = format!("{first:?} {second:?} lists={lists} needs {needs:?}");
                    for (family, frame) in [
                        (Family::Ipv4, v4(LISTED, OURS, *protocol).frame(payload)),
                        (Family::Ipv6, v6(LISTED6, OURS6, *protocol).frame(payload)),
                    ] {
                        let mut expected = programs.list_drops(family);
                        let verdict = programs.receive(&frame);
                        if strictest < *needs {
                            assert_eq!(verdict, XDP_PASS, "{case}");
                        } else {
                            assert_eq!(verdict, XDP_DROP, "{case}");
                            // `all` takes the packet before any other rule looks at it.
                            let blamed = on
                                .iter()
                                .find(|(_, rule)| {
                                    rule >= needs && (strictest < Rule::All || *rule == Rule::All)
                                })
                                .unwrap();
                            expected[blamed.0] += 1;
                        }
                        assert_eq!(programs.list_drops(family), expected, "{case}");
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "requires root"]
fn a_slot_uses_its_own_policy() {
    let mut programs = Programs::new(TRACK);
    // Slot B marks the same address with another bit, which its own policy knows.
    let mut trie: LpmTrie<_, [u8; 4], u8> = programs.map("IPV4_B");
    trie.insert(&Key::new(32, LISTED), &2, 0).unwrap();
    programs.set_policy(1, policy(2, 0, 0));
    let ack = v4(LISTED, OURS, TCP).frame(&tcp(ACK));
    assert_eq!(programs.receive(&ack), XDP_PASS);
    let mut control: Array<_, Control> = programs.map("CONTROL");
    let state = Control {
        layout_version: LAYOUT_VERSION,
        active_slot: 1,
    };
    control.set(0, &state, 0).unwrap();
    assert_eq!(programs.receive(&ack), XDP_DROP);
    assert_eq!(programs.list_drops(Family::Ipv4)[..2], [0, 1]);
}

#[test]
#[ignore = "requires root"]
fn flows_are_recorded_only_where_they_decide() {
    let out = v4(OURS, LISTED, UDP).frame(&udp(4000, 53));
    for (policy, recorded) in [
        (ALL, 0),
        (NFTABLES, 0),
        (Policy::default(), 0),
        (TRACK, 1),
        // Another list drops the replies anyway.
        (policy(2, 1, 0), 0),
        (policy(0, 1, 2), 1),
    ] {
        let mut programs = Programs::new(policy);
        programs.set_lists(3);
        programs.send(&out);
        assert_eq!(programs.flows().len(), recorded, "{policy:?}");
    }
}

#[test]
#[ignore = "requires root"]
fn tracked_flows_admit_only_their_own_replies() {
    let mut programs = Programs::new(TRACK);
    for (out, reply, other_host) in [
        (
            v4(OURS, LISTED, UDP),
            v4(LISTED, OURS, UDP),
            v4(LISTED, UNLISTED, UDP),
        ),
        (
            v6(OURS6, LISTED6, UDP),
            v6(LISTED6, OURS6, UDP),
            v6(LISTED6, UNLISTED6, UDP),
        ),
    ] {
        assert_eq!(programs.receive(&reply.frame(&udp(53, 4000))), XDP_DROP);
        programs.send(&out.frame(&udp(4000, 53)));
        assert_eq!(programs.receive(&reply.frame(&udp(53, 4000))), XDP_PASS);
        for (source, destination) in [(53, 4001), (54, 4000), (4000, 53)] {
            let frame = reply.frame(&udp(source, destination));
            assert_eq!(programs.receive(&frame), XDP_DROP);
        }
        assert_eq!(
            programs.receive(&other_host.frame(&udp(53, 4000))),
            XDP_DROP
        );
    }
    // Protocols without ports are matched by address.
    programs.send(&v4(OURS, LISTED, GRE).frame(&[0; 8]));
    assert_eq!(
        programs.receive(&v4(LISTED, OURS, GRE).frame(&[0; 8])),
        XDP_PASS
    );
    assert_eq!(programs.events(FlowEvent::Created), 3);
    assert_eq!(programs.events(FlowEvent::Matched), 3);
    assert_eq!(programs.events(FlowEvent::Unmatched), 10);
    assert_eq!(programs.events(FlowEvent::CreateFailed), 0);
}

#[test]
#[ignore = "requires root"]
fn only_stateful_flows_to_listed_addresses_are_recorded() {
    let mut programs = Programs::new(TRACK);
    let later = Ip {
        fragment: 0x0010,
        ..v4(OURS, LISTED, UDP)
    };
    for frame in [
        v4(OURS, UNLISTED, UDP).frame(&udp(4000, 53)),
        v6(OURS6, UNLISTED6, UDP).frame(&udp(4000, 53)),
        v4(OURS, LISTED, TCP).frame(&tcp(SYN)),
        v4(OURS, LISTED, ICMP).frame(&[8, 0, 0, 0, 0, 1, 0, 1]),
        v6(OURS6, LISTED6, ICMPV6).frame(&[128, 0, 0, 0, 0, 1, 0, 1]),
        later.frame(&udp(4000, 53)),
        // Receiving from a listed address must not open a flow.
        v4(LISTED, OURS, UDP).frame(&udp(53, 4000)),
    ] {
        programs.send(&frame);
    }
    assert!(programs.flows().is_empty());
    let tagged = Ip {
        tags: 1,
        ..v4(OURS, LISTED, UDP)
    };
    programs.send(&tagged.frame(&udp(4000, 53)));
    let flows = programs.flows();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].local[..4], OURS);
    assert_eq!(flows[0].remote[..4], LISTED);
    assert_eq!(flows[0].local_port, 4000u16.to_be_bytes());
}

#[test]
#[ignore = "requires root"]
fn expired_flows_are_closed_until_our_side_sends_again() {
    let timeout = Duration::from_millis(400);
    let mut programs = Programs::load(TRACK, timeout, timeout);
    let out = v4(OURS, LISTED, UDP).frame(&udp(4000, 53));
    let reply = v4(LISTED, OURS, UDP).frame(&udp(53, 4000));
    programs.send(&out);
    for _ in 0..6 {
        thread::sleep(Duration::from_millis(150));
        assert_eq!(programs.receive(&reply), XDP_PASS, "busy flow expired");
    }
    thread::sleep(Duration::from_millis(500));
    assert_eq!(programs.receive(&reply), XDP_DROP);
    // A dropped packet must not revive the flow.
    assert_eq!(programs.receive(&reply), XDP_DROP);
    programs.send(&out);
    assert_eq!(programs.receive(&reply), XDP_PASS);
    assert_eq!(programs.events(FlowEvent::Created), 2);
}

#[test]
#[ignore = "requires root"]
fn unanswered_flows_expire_sooner() {
    let unreplied = Duration::from_millis(400);
    let mut programs = Programs::load(TRACK, Duration::from_secs(60), unreplied);
    let out = |port| v4(OURS, LISTED, UDP).frame(&udp(port, 53));
    let reply = |port| v4(LISTED, OURS, UDP).frame(&udp(53, port));
    for port in [4000, 4001] {
        programs.send(&out(port));
    }
    assert_eq!(programs.receive(&reply(4000)), XDP_PASS);
    // Sending again must not forget that the flow was answered.
    programs.send(&out(4000));
    thread::sleep(Duration::from_millis(600));
    assert_eq!(programs.receive(&reply(4000)), XDP_PASS);
    assert_eq!(programs.receive(&reply(4001)), XDP_DROP);
    // Our side keeps an unanswered flow open by sending.
    for _ in 0..4 {
        programs.send(&out(4002));
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(programs.receive(&reply(4002)), XDP_PASS);
    assert_eq!(programs.events(FlowEvent::Created), 3);
}

/// The kernel strips any number of tags with VLAN ID 0, so their sender could be a listed address.
#[test]
#[ignore = "requires root"]
fn frames_with_more_than_two_tags_are_dropped() {
    for policy in [ALL, TRACK, NFTABLES] {
        let mut programs = Programs::new(policy);
        for source in [LISTED, UNLISTED] {
            for tags in 3..=5 {
                let tagged = Ip {
                    tags,
                    ..v4(source, OURS, TCP)
                };
                assert_eq!(programs.receive(&tagged.frame(&tcp(ACK))), XDP_DROP);
            }
        }
        assert_eq!(programs.packets(Family::Other, true), 6);
        assert_eq!(programs.list_drops(Family::Other), [0; MAX_LISTS as usize]);
        let tagged = Ip {
            tags: 2,
            ..v4(UNLISTED, OURS, TCP)
        };
        assert_eq!(programs.receive(&tagged.frame(&tcp(SYN))), XDP_PASS);
    }
}
