//! Sends the same packets through XDP with `udp = "track"` and through nftables, and compares what
//! each drops. nftables uses the kernel's conntrack, so it is the reference. Every case where XDP
//! decides otherwise says why; a new difference, or one that is gone, fails the test.

use crate::harness::*;
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, SockaddrIn6, sendto,
    socket,
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    os::fd::AsRawFd,
    thread,
    time::Duration,
};

const TCP: u8 = 6;
const UDP: u8 = 17;
const GRE: u8 = 47;
const ESP: u8 = 50;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

const OUR_PORT: u16 = 40_000;
const THEIR_PORT: u16 = 53;

/// Idle times in seconds, given to both backends. Conntrack counts a UDP flow as answered only
/// once it has carried traffic for more than two seconds.
const UNREPLIED: u64 = 2;
const REPLIED: u64 = 6;

const NO_TCP_STATE: &str = "XDP keeps no TCP state and drops only SYN without ACK";
const NO_ICMP_STATE: &str = "XDP keeps no ICMP state and drops only requests";
const LONG_CHAIN: &str = "XDP follows at most seven IPv6 extension headers and drops the rest";
const LISTED_LATE: &str = "XDP records flows to listed addresses only, conntrack records all";

/// The last packet of a case is the one that is judged.
#[derive(Clone)]
enum Step {
    /// From our side to the listed address.
    Out(Body),
    /// From the listed address to us.
    In(Body),
    Wait(Duration),
    /// Put the address on the list. It starts out unlisted in cases that use this.
    List,
}
use Step::{In, List, Out, Wait};

#[derive(Clone)]
enum Body {
    Tcp(u8, u32, u32),
    /// Source and destination port.
    Udp(u16, u16),
    /// The same, in two fragments.
    FragmentedUdp(u16, u16),
    Echo {
        reply: bool,
    },
    /// Another ICMP type, with the body of an echo.
    Icmp(u8),
    /// "Fragmentation needed" or "packet too big" about our datagram to `THEIR_PORT`.
    TooBig,
    Raw(u8, Vec<u8>),
    /// Another body behind this many IPv4 option words or IPv6 extension headers.
    Behind(usize, Box<Body>),
    /// Another body behind an IPv6 fragment header, though it is whole.
    AtomicFragment(Box<Body>),
}
use Body::{AtomicFragment, Behind, Echo as Ping, FragmentedUdp, Icmp, Raw, Tcp, TooBig, Udp};

struct Case {
    name: &'static str,
    steps: Vec<Step>,
    /// Whether nftables drops the last packet.
    dropped: bool,
    /// Why XDP does the opposite, if it does.
    differs: Option<&'static str>,
}

fn case(name: &'static str, steps: impl Into<Vec<Step>>, dropped: bool) -> Case {
    Case {
        name,
        steps: steps.into(),
        dropped,
        differs: None,
    }
}

impl Case {
    fn differs(self, why: &'static str) -> Self {
        Self {
            differs: Some(why),
            ..self
        }
    }
}

fn wait(milliseconds: u64) -> Step {
    Wait(Duration::from_millis(milliseconds))
}

fn cases(v6: bool) -> Vec<Case> {
    const PASS: bool = false;
    const DROP: bool = true;
    let ask = || Out(Udp(OUR_PORT, THEIR_PORT));
    let answer = || In(Udp(THEIR_PORT, OUR_PORT));
    let syn = || Out(Tcp(SYN, 100, 0));
    let accept = || In(Tcp(SYN | ACK, 500, 101));
    // A flow both sides use for longer than two seconds.
    let conversation = || vec![ask(), answer(), wait(1300), ask(), wait(1300), answer()];
    let after = |mut steps: Vec<Step>, more: Vec<Step>| {
        steps.extend(more);
        steps
    };
    let mut cases = vec![
        case("SYN", [In(Tcp(SYN, 1, 0))], DROP),
        case("SYN with ECN bits", [In(Tcp(SYN | 0xc0, 1, 0))], DROP),
        case("SYN-ACK to our SYN", [syn(), accept()], PASS),
        case("RST to our SYN", [syn(), In(Tcp(RST | ACK, 0, 101))], PASS),
        case(
            "data on our connection",
            [
                syn(),
                accept(),
                Out(Tcp(ACK, 101, 501)),
                In(Tcp(ACK, 501, 101)),
            ],
            PASS,
        ),
        case(
            "FIN on our connection",
            [
                syn(),
                accept(),
                Out(Tcp(ACK, 101, 501)),
                In(Tcp(FIN | ACK, 501, 101)),
            ],
            PASS,
        ),
        case(
            "our connection after its state was lost, our side first",
            [Out(Tcp(ACK, 101, 501)), In(Tcp(ACK, 501, 101))],
            PASS,
        ),
        case(
            "our connection after its state was lost, their side first",
            [In(Tcp(ACK, 501, 101))],
            DROP,
        )
        .differs(NO_TCP_STATE),
        case("simultaneous open", [syn(), In(Tcp(SYN, 500, 0))], PASS).differs(NO_TCP_STATE),
        case("stray SYN-ACK", [In(Tcp(SYN | ACK, 1, 1))], DROP).differs(NO_TCP_STATE),
        case("stray RST", [In(Tcp(RST, 1, 0))], DROP).differs(NO_TCP_STATE),
        case("stray FIN", [In(Tcp(FIN | ACK, 1, 1))], DROP).differs(NO_TCP_STATE),
        case("TCP without flags", [In(Tcp(0, 1, 0))], DROP).differs(NO_TCP_STATE),
        case(
            "their TCP connection, listed while open",
            [
                In(Tcp(SYN, 100, 0)),
                Out(Tcp(SYN | ACK, 500, 101)),
                In(Tcp(ACK, 101, 501)),
                List,
                In(Tcp(ACK, 101, 501)),
            ],
            PASS,
        ),
        case("ping", [In(Ping { reply: false })], DROP),
        case(
            "answer to our ping",
            [Out(Ping { reply: false }), In(Ping { reply: true })],
            PASS,
        ),
        case("stray ping answer", [In(Ping { reply: true })], DROP).differs(NO_ICMP_STATE),
        case("ICMP error about our flow", [ask(), In(TooBig)], PASS),
        case("ICMP error about no flow", [In(TooBig)], DROP).differs(NO_ICMP_STATE),
        case("UDP", [answer()], DROP),
        case("UDP answer", [ask(), answer()], PASS),
        case(
            "UDP answer from another port",
            [ask(), In(Udp(THEIR_PORT + 1, OUR_PORT))],
            DROP,
        ),
        case(
            "UDP answer to another port",
            [ask(), In(Udp(THEIR_PORT, OUR_PORT + 1))],
            DROP,
        ),
        case(
            "fragmented UDP",
            [In(FragmentedUdp(THEIR_PORT, OUR_PORT))],
            DROP,
        ),
        case(
            "fragmented UDP answer",
            [ask(), In(FragmentedUdp(THEIR_PORT, OUR_PORT))],
            PASS,
        ),
        case(
            "UDP answer after the unanswered timeout",
            [ask(), wait(UNREPLIED * 1000 + 1200), answer()],
            DROP,
        ),
        case(
            "UDP in a conversation after the unanswered timeout",
            after(
                conversation(),
                vec![wait(UNREPLIED * 1000 + 1200), answer()],
            ),
            PASS,
        ),
        case(
            "UDP in a conversation after the answered timeout",
            after(conversation(), vec![wait(REPLIED * 1000 + 1200), answer()]),
            DROP,
        ),
        case(
            "their UDP flow, listed while open",
            [answer(), ask(), List, answer()],
            PASS,
        )
        .differs(LISTED_LATE),
        case(
            "their UDP flow, listed while open, after our side sent again",
            [answer(), ask(), List, ask(), answer()],
            PASS,
        ),
        case("GRE", [In(Raw(GRE, vec![0; 8]))], DROP),
        case(
            "GRE answer",
            [Out(Raw(GRE, vec![0; 8])), In(Raw(GRE, vec![0; 8]))],
            PASS,
        ),
        case("ESP", [In(Raw(ESP, vec![1; 16]))], DROP),
        case(
            "ESP answer",
            [Out(Raw(ESP, vec![1; 16])), In(Raw(ESP, vec![2; 16]))],
            PASS,
        ),
    ];
    let behind = |count, body| Behind(count, Box::new(body));
    let most = if v6 { 7 } else { 10 };
    for count in [1, most] {
        cases.push(case(
            "SYN behind options or extension headers",
            [In(behind(count, Tcp(SYN, 1, 0)))],
            DROP,
        ));
        cases.push(case(
            "ping behind options or extension headers",
            [In(behind(count, Ping { reply: false }))],
            DROP,
        ));
        cases.push(case(
            "UDP behind options or extension headers",
            [In(behind(count, Udp(THEIR_PORT, OUR_PORT)))],
            DROP,
        ));
        cases.push(case(
            "UDP answer behind options or extension headers",
            [ask(), In(behind(count, Udp(THEIR_PORT, OUR_PORT)))],
            PASS,
        ));
    }
    if v6 {
        let atomic = |body| AtomicFragment(Box::new(body));
        cases.push(case(
            "SYN in an atomic fragment",
            [In(atomic(Tcp(SYN, 1, 0)))],
            DROP,
        ));
        cases.push(case(
            "UDP answer in an atomic fragment",
            [ask(), In(atomic(Udp(THEIR_PORT, OUR_PORT)))],
            PASS,
        ));
        cases.push(case(
            "SYN behind too many extension headers",
            [In(behind(8, Tcp(SYN, 1, 0)))],
            DROP,
        ));
        cases.push(
            case(
                "UDP answer behind too many extension headers",
                [ask(), In(behind(8, Udp(THEIR_PORT, OUR_PORT)))],
                PASS,
            )
            .differs(LONG_CHAIN),
        );
        cases.push(case("node information query", [In(Icmp(139))], DROP));
        cases.push(case("neighbour advertisement", [In(Icmp(136))], PASS));
    } else {
        cases.push(case("timestamp request", [In(Icmp(13))], DROP));
        cases.push(case("information request", [In(Icmp(15))], DROP));
        cases.push(case("address mask request", [In(Icmp(17))], DROP));
    }
    cases
}

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|pair| (u32::from(pair[0]) << 8) | u32::from(*pair.get(1).unwrap_or(&0)))
        .sum()
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

/// Fill in a checksum. Conntrack ignores packets with a wrong one.
fn checksummed(from: IpAddr, to: IpAddr, protocol: u8, at: usize, mut payload: Vec<u8>) -> Vec<u8> {
    let pseudo = if protocol == 1 {
        0
    } else {
        sum(&bytes(from)) + sum(&bytes(to)) + u32::from(protocol) + payload.len() as u32
    };
    let checksum = fold(pseudo + sum(&payload));
    payload[at..at + 2].copy_from_slice(&checksum.to_be_bytes());
    payload
}

/// An IP packet, or a fragment of one: `fragment` is the offset in bytes and whether more follow.
fn ip(
    from: IpAddr,
    to: IpAddr,
    protocol: u8,
    fragment: Option<(u16, bool)>,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet;
    if from.is_ipv4() {
        let field = fragment.map_or(0, |(offset, more)| (offset / 8) | (u16::from(more) << 13));
        packet = vec![0x45, 0];
        packet.extend((20 + payload.len() as u16).to_be_bytes());
        packet.extend([0x12, 0x34]);
        packet.extend(field.to_be_bytes());
        // The kernel fills in the header checksum.
        packet.extend([64, protocol, 0, 0]);
    } else {
        let extension = if fragment.is_some() { 8 } else { 0 };
        packet = vec![0x60, 0, 0, 0];
        packet.extend((extension + payload.len() as u16).to_be_bytes());
        // Neighbour discovery is valid only with this hop limit.
        packet.extend([if fragment.is_some() { 44 } else { protocol }, 255]);
    }
    packet.extend(bytes(from));
    packet.extend(bytes(to));
    if let (IpAddr::V6(_), Some((offset, more))) = (from, fragment) {
        packet.extend([protocol, 0]);
        packet.extend((offset | u16::from(more)).to_be_bytes());
        packet.extend([0, 0, 0x12, 0x34]);
    }
    packet.extend(payload);
    packet
}

/// Add IPv4 options, or IPv6 destination options headers, that ask for nothing.
fn lengthened(mut packet: Vec<u8>, count: usize) -> Vec<u8> {
    if packet[0] >> 4 == 4 {
        packet[0] += count as u8;
        packet.splice(20..20, vec![1; count * 4]);
        let length = packet.len() as u16;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        return packet;
    }
    for _ in 0..count {
        let next = std::mem::replace(&mut packet[6], 60);
        packet.splice(40..40, [next, 0, 1, 4, 0, 0, 0, 0]);
    }
    let length = packet.len() as u16 - 40;
    packet[4..6].copy_from_slice(&length.to_be_bytes());
    packet
}

fn udp(from: IpAddr, to: IpAddr, source: u16, destination: u16) -> Vec<u8> {
    let mut datagram = Vec::new();
    datagram.extend(source.to_be_bytes());
    datagram.extend(destination.to_be_bytes());
    datagram.extend([0, 24, 0, 0]);
    datagram.extend([7; 16]);
    checksummed(from, to, UDP, 6, datagram)
}

/// The IP packets that carry `body`.
fn packets(from: IpAddr, to: IpAddr, body: &Body) -> Vec<Vec<u8>> {
    let v4 = from.is_ipv4();
    let icmp = if v4 { 1 } else { 58 };
    let whole = |protocol, payload: &[u8]| vec![ip(from, to, protocol, None, payload)];
    let icmp_message = |kind: u8, code: u8, rest: &[u8]| {
        let message = [&[kind, code, 0, 0], rest].concat();
        whole(icmp, &checksummed(from, to, icmp, 2, message))
    };
    match body {
        Tcp(flags, sequence, acknowledged) => {
            // Whichever side is ours uses the same port in every packet.
            let ours = from == router(v4);
            let (source, destination) = if ours {
                (OUR_PORT, THEIR_PORT)
            } else {
                (THEIR_PORT, OUR_PORT)
            };
            let mut segment = Vec::new();
            segment.extend(source.to_be_bytes());
            segment.extend(destination.to_be_bytes());
            segment.extend(sequence.to_be_bytes());
            segment.extend(acknowledged.to_be_bytes());
            segment.extend([0x50, *flags, 0xff, 0xff, 0, 0, 0, 0]);
            whole(TCP, &checksummed(from, to, TCP, 16, segment))
        }
        Udp(source, destination) => whole(UDP, &udp(from, to, *source, *destination)),
        FragmentedUdp(source, destination) => {
            let datagram = udp(from, to, *source, *destination);
            vec![
                ip(from, to, UDP, Some((0, true)), &datagram[..16]),
                ip(from, to, UDP, Some((16, false)), &datagram[16..]),
            ]
        }
        Ping { reply } => {
            let kind = match (v4, reply) {
                (true, false) => 8,
                (true, true) => 0,
                (false, false) => 128,
                (false, true) => 129,
            };
            icmp_message(kind, 0, &[0, 9, 0, 1, 1, 2, 3, 4])
        }
        Icmp(kind) => icmp_message(*kind, 0, &[0; 20]),
        TooBig => {
            let inner = ip(to, from, UDP, None, &udp(to, from, OUR_PORT, THEIR_PORT));
            let (kind, code, mtu) = if v4 { (3, 4, 1400u32) } else { (2, 0, 1400) };
            icmp_message(kind, code, &[&mtu.to_be_bytes(), &inner[..]].concat())
        }
        Raw(protocol, payload) => whole(*protocol, payload),
        Behind(count, body) => packets(from, to, body)
            .into_iter()
            .map(|packet| lengthened(packet, *count))
            .collect(),
        AtomicFragment(body) => packets(from, to, body)
            .into_iter()
            .map(|packet| ip(from, to, packet[6], Some((0, false)), &packet[40..]))
            .collect(),
    }
}

fn router(v4: bool) -> IpAddr {
    if v4 { ROUTER_WAN } else { ROUTER_WAN6 }.parse().unwrap()
}

fn send(namespace: &Namespace, to: IpAddr, packets: &[Vec<u8>]) {
    let family = if to.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    namespace.enter(|| {
        let flags = SockFlag::empty();
        // This protocol number means that the packets include their IP header.
        let socket = socket(family, SockType::Raw, flags, SockProtocol::Raw).unwrap();
        for packet in packets {
            let descriptor = socket.as_raw_fd();
            match to {
                IpAddr::V4(to) => {
                    let to = SockaddrIn::from(SocketAddrV4::new(to, 0));
                    sendto(descriptor, packet, &to, MsgFlags::empty())
                }
                IpAddr::V6(to) => {
                    let to = SockaddrIn6::from(SocketAddrV6::new(to, 0, 0, 0));
                    sendto(descriptor, packet, &to, MsgFlags::empty())
                }
            }
            .unwrap();
        }
    });
}

/// Each case has its own remote address, so cases cannot disturb each other. The `late` subnet starts
/// out unlisted.
fn remote(v4: bool, index: usize, late: bool) -> IpAddr {
    let host = 100 + index as u8;
    let subnet = if late { 1 } else { 0 };
    if v4 {
        Ipv4Addr::new(10, 66, subnet, host).into()
    } else {
        Ipv6Addr::new(0x2001, 0xdb8, 0x66, subnet.into(), 0, 0, 0, host.into()).into()
    }
}

struct Bench {
    net: Topology,
    backend: &'static str,
    listed: Vec<String>,
}

impl Bench {
    fn new(backend: &'static str) -> Self {
        let net = Topology::new();
        // The remote addresses exist nowhere, so nothing but the test answers for them.
        let mac = net.wan.output("cat", &["/sys/class/net/eth0/address"]);
        let mac = mac.trim();
        for (gateway, prefix) in [
            ("192.0.2.250", "10.66.0.0/16"),
            ("2001:db8:100::fa", "2001:db8:66::/48"),
        ] {
            net.router.ip(&format!(
                "neigh replace {gateway} lladdr {mac} dev wan0 nud permanent"
            ));
            net.router.ip(&format!("route add {prefix} via {gateway}"));
        }
        for setting in ["net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0"] {
            net.wan.sysctl(setting);
        }
        // Nor may the router's own stack take part: it knows none of these connections.
        net.router.nft(
            "table inet quiet { chain out { type filter hook output priority -400; \
             tcp flags & rst == rst drop; icmp type { destination-unreachable, echo-reply } drop; \
             icmpv6 type { destination-unreachable, echo-reply } drop; }; }",
        );
        Self {
            net,
            backend,
            listed: vec!["10.66.0.0/24".into(), "2001:db8:66::/64".into()],
        }
    }

    fn drops(&self, v4: bool) -> u64 {
        let family = if v4 { "ipv4" } else { "ipv6" };
        self.net.list_drops(self.backend, "inbound", family)
    }

    /// Send from a remote address, and tell whether the packets were dropped. A ping from a listed
    /// address follows, which both backends drop, so its drop shows that the packets were judged.
    fn receive(&self, from: IpAddr, body: &Body) -> bool {
        let v4 = from.is_ipv4();
        let to = router(v4);
        let marker = remote(v4, 0, false);
        let before = self.drops(v4);
        let mut sent = packets(from, to, body);
        sent.extend(packets(marker, to, &Ping { reply: false }));
        send(&self.net.wan, to, &sent);
        eventually("the marker to be dropped", || self.drops(v4) > before);
        // The marker can overtake the packets when the sending thread changes its CPU.
        thread::sleep(Duration::from_millis(30));
        self.drops(v4) - before > 1
    }

    fn list_address(&mut self, address: IpAddr) {
        let length = if address.is_ipv4() { 32 } else { 128 };
        self.listed.push(format!("{address}/{length}"));
        self.write_list();
        eventually("the address to be listed", || {
            self.receive(address, &Ping { reply: false })
        });
    }

    fn write_list(&mut self) {
        // Lists are sorted, with IPv4 first.
        self.listed.sort_by_key(|entry| {
            let (address, _) = entry.split_once('/').unwrap();
            address.parse::<IpAddr>().unwrap()
        });
        let entries: Vec<_> = self.listed.iter().map(String::as_str).collect();
        self.net.list("inbound", &entries);
    }

    /// Whether the backend drops the last packet of each case.
    fn judge(&mut self, v4: bool) -> Vec<bool> {
        let us = router(v4);
        let mut verdicts = Vec::new();
        for (index, case) in cases(!v4).into_iter().enumerate() {
            let late = case.steps.iter().any(|step| matches!(step, List));
            // The first address belongs to the marker.
            let them = remote(v4, index + 1, late);
            let mut dropped = false;
            for step in &case.steps {
                match step {
                    Out(body) => send(&self.net.router, them, &packets(us, them, body)),
                    In(body) => dropped = self.receive(them, body),
                    Wait(duration) => thread::sleep(*duration),
                    List => self.list_address(them),
                }
            }
            verdicts.push(dropped);
        }
        verdicts
    }
}

fn nftables() -> (Bench, Daemon) {
    let mut bench = Bench::new("nftables");
    bench.write_list();
    let rules = "[runtime]\ndebounce_ms = 50\n\
                 [[rules.input]]\nlist = \"inbound\"\ningress_zones = [\"WAN\"]\nconnections = \"new\"\n";
    let config = bench.net.config("nft", rules);
    let daemon = bench
        .net
        .start(&config, "activated all nftables lists: reason=startup");
    for (setting, seconds) in [("udp_timeout", UNREPLIED), ("udp_timeout_stream", REPLIED)] {
        bench
            .net
            .router
            .sysctl(&format!("net.netfilter.nf_conntrack_{setting}={seconds}"));
    }
    (bench, daemon)
}

fn xdp() -> (Bench, Daemon) {
    let mut bench = Bench::new("xdp");
    bench.write_list();
    let rules = format!(
        "[runtime]\ndebounce_ms = 50\n\
         [xdp]\nmode = \"generic\"\npin_path = \"$BPF/xdp\"\n\
         ipv4_max_entries = 1024\nipv6_max_entries = 1024\n\
         flow_timeout_secs = {REPLIED}\nflow_unreplied_timeout_secs = {UNREPLIED}\n\
         [[xdp.rules]]\nlist = \"inbound\"\ningress_zones = [\"WAN\"]\n\
         connections = \"new\"\nudp = \"track\"\n"
    );
    let config = bench.net.config("xdp", &rules);
    let daemon = bench
        .net
        .start(&config, "activated XDP lists: reason=startup");
    (bench, daemon)
}

#[test]
#[ignore = "requires root"]
fn xdp_decides_like_conntrack_except_where_documented() {
    // Most of the time is spent waiting for timeouts, so everything runs at once.
    let [reference, actual] = thread::scope(|scope| {
        [nftables as fn() -> (Bench, Daemon), xdp]
            .map(|start| {
                [true, false].map(|v4| {
                    scope.spawn(move || {
                        let (mut bench, _daemon) = start();
                        bench.judge(v4)
                    })
                })
            })
            .map(|families| families.map(|family| family.join().unwrap()))
    });
    let word = |dropped| if dropped { "drop" } else { "pass" };
    let mut wrong = Vec::new();
    for (v4, (reference, actual)) in [true, false].into_iter().zip(reference.iter().zip(&actual)) {
        for (case, (nftables, xdp)) in cases(!v4).iter().zip(reference.iter().zip(actual)) {
            let expected = case.dropped != case.differs.is_some();
            let line = format!(
                "{} {}: nftables {} (expected {}), XDP {} (expected {}){}",
                if v4 { "IPv4" } else { "IPv6" },
                case.name,
                word(*nftables),
                word(case.dropped),
                word(*xdp),
                word(expected),
                case.differs
                    .map(|why| format!("; {why}"))
                    .unwrap_or_default(),
            );
            println!("{line}");
            if (*nftables, *xdp) != (case.dropped, expected) {
                wrong.push(line);
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
