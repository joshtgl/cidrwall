//! `connections = "new"`: a listed address may answer us but not start anything.

use crate::harness::*;
use std::{thread, time::Duration};

const XDP_READY: &str = "activated XDP lists: reason=startup";
const NFT_READY: &str = "activated all nftables lists: reason=startup";
const ATTACHED: &str = "attached TCX: interface=wan0";

const NFT_RULES: &str = r#"
[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
connections = "new"
[[rules.forward]]
list = "inbound"
match = "source"
ingress_zones = ["WAN"]
egress_zones = ["LAN"]
connections = "new"
"#;

fn xdp(settings: &str, udp: &str) -> String {
    format!(
        r#"
[xdp]
mode = "generic"
pin_path = "$BPF/xdp"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
{settings}
[[xdp.rules]]
list = "inbound"
ingress_zones = ["WAN"]
connections = "new"
udp = "{udp}"
"#
    )
}

/// The WAN host's A addresses are listed; its B addresses are the unlisted control.
fn listed() -> Topology {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32", "2001:db8:100::2/128"]);
    net
}

fn event(net: &Topology, name: &str) -> u64 {
    net.metric(&format!(
        "cidrwall_xdp_flow_events_total{{event=\"{name}\"}}"
    ))
    .unwrap_or_else(|| panic!("no {name} flow metric"))
}

/// Our side can open connections to the listed host; it can open none to us.
fn assert_one_way(net: &Topology) {
    // Neighbours must also resolve from scratch, not only from entries cached beforehand.
    for namespace in [&net.router, &net.wan] {
        namespace.ip("neigh flush all");
    }
    for (remote, router, lan) in [
        (WAN_A, ROUTER_WAN, LAN_HOST),
        (WAN_A6, ROUTER_WAN6, LAN_HOST6),
    ] {
        let theirs = Echo::new(&net.wan, remote, 7000);
        for (name, client) in [("router", &net.router), ("LAN", &net.lan)] {
            assert!(theirs.tcp_from(client), "{name} TCP to {remote}");
            assert!(theirs.udp_from(client), "{name} UDP to {remote}");
            client.assert_ping(remote);
        }
        for (namespace, address) in [(&net.router, router), (&net.lan, lan)] {
            let ours = Echo::new(namespace, address, 7001);
            assert!(!ours.tcp_from(&net.wan), "{remote} opened TCP to {address}");
            assert!(!ours.udp_from(&net.wan), "{remote} opened UDP to {address}");
            net.wan.assert_no_ping(address);
        }
    }
}

/// The unlisted host still reaches us, so the blocks above came from the list.
fn assert_unlisted_host_is_unaffected(net: &Topology) {
    let ours = Echo::new(&net.router, "198.51.100.1", 7002);
    assert!(ours.tcp_from(&net.wan));
    assert!(ours.udp_from(&net.wan));
    net.wan.assert_ping("198.51.100.1");
}

/// Replies must survive source NAT, where the tracked flow has the router's address.
fn assert_works_behind_masquerade(net: &Topology) {
    net.router.nft(
        "table ip nat { chain post { type nat hook postrouting priority 100; oifname wan0 masquerade; }; }",
    );
    let theirs = Echo::new(&net.wan, WAN_A, 7003);
    assert!(theirs.udp_from(&net.lan), "masqueraded UDP got no reply");
    assert!(theirs.tcp_from(&net.lan), "masqueraded TCP got no reply");
}

#[test]
#[ignore = "requires root"]
fn nftables_alone() {
    let net = listed();
    let _daemon = net.start(&net.config("nft", NFT_RULES), NFT_READY);
    let table = net.router.nft("list table inet cidrwall");
    assert!(
        table.contains("ct state ! established,related")
            || table.contains("ct state != established,related")
            || table.contains("ct state & (established | related) == 0x0"),
        "{table}"
    );
    assert_one_way(&net);
    assert_unlisted_host_is_unaffected(&net);
    assert_works_behind_masquerade(&net);
}

#[test]
#[ignore = "requires root"]
fn xdp_with_flow_tracking() {
    let net = listed();
    let daemon = net.start(&net.config("track", &xdp("", "track")), XDP_READY);
    assert!(daemon.log().contains(ATTACHED));
    assert_one_way(&net);
    assert_unlisted_host_is_unaffected(&net);
    assert_works_behind_masquerade(&net);
    assert!(event(&net, "created") > 0);
    assert!(event(&net, "matched") > 0);
    assert!(event(&net, "unmatched") > 0);
    assert_eq!(event(&net, "create_failed"), 0);
}

#[test]
#[ignore = "requires root"]
fn xdp_leaving_udp_to_nftables() {
    let net = listed();
    let config = net.config("handoff", &(xdp("", "nftables") + NFT_RULES));
    let daemon = net.start(&config, XDP_READY);
    assert!(!daemon.log().contains(ATTACHED), "tracker is not needed");
    assert_one_way(&net);
    assert_unlisted_host_is_unaffected(&net);
    assert_works_behind_masquerade(&net);
    // XDP takes TCP and ping, so what nftables dropped is the UDP it was left.
    assert!(net.packets("xdp", "wan0", "ipv4", "drop") > 0);
    assert!(net.list_drops("nftables", "inbound", "ipv4") > 0);
}

#[test]
#[ignore = "requires root"]
fn only_flows_to_listed_addresses_are_recorded() {
    let net = listed();
    let rules = xdp("", "track") + "[runtime]\nreconcile_secs = 1\n";
    let _daemon = net.start(&net.config("track", &rules), XDP_READY);
    assert_eq!(net.metric("cidrwall_xdp_flows"), Some(0));
    assert_eq!(net.metric("cidrwall_xdp_flow_capacity"), Some(65_536));
    assert!(Echo::new(&net.wan, WAN_B, 7000).udp_from(&net.lan));
    assert_eq!(event(&net, "created"), 0);
    let theirs = Echo::new(&net.wan, WAN_A, 7000);
    let client = udp_client(&net.lan, theirs.address);
    for _ in 0..5 {
        assert!(theirs.exchange(&client));
    }
    assert_eq!(event(&net, "created"), 1, "one flow is recorded once");
    assert_eq!(event(&net, "matched"), 5);
    eventually("the flow to be counted", || {
        net.metric("cidrwall_xdp_flows") == Some(1)
    });
}

#[test]
#[ignore = "requires root"]
fn idle_flows_expire_and_busy_flows_do_not() {
    let net = listed();
    let config = net.config("track", &xdp("flow_timeout_secs = 2", "track"));
    let _daemon = net.start(&config, XDP_READY);
    let theirs = net
        .wan
        .enter(|| std::net::UdpSocket::bind((WAN_A, 7000)).unwrap());
    theirs
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let client = udp_client(&net.lan, theirs.local_addr().unwrap());
    client.send(b"open").unwrap();
    let (_, peer) = theirs.recv_from(&mut [0; 8]).unwrap();
    // Incoming packets alone keep the flow alive well past the timeout.
    for _ in 0..8 {
        thread::sleep(Duration::from_millis(500));
        theirs.send_to(b"busy", peer).unwrap();
        client.recv(&mut [0; 8]).expect("busy flow expired");
    }
    thread::sleep(Duration::from_millis(2500));
    theirs.send_to(b"late", peer).unwrap();
    assert!(client.recv(&mut [0; 8]).is_err(), "idle flow stayed open");
    // The next outgoing packet reopens it.
    client.send(b"open").unwrap();
    theirs.recv_from(&mut [0; 8]).unwrap();
    theirs.send_to(b"back", peer).unwrap();
    client.recv(&mut [0; 8]).expect("flow was not reopened");
}

#[test]
#[ignore = "requires root"]
fn flows_survive_a_restart_and_cleanup_removes_every_pin() {
    let net = listed();
    let config = net.config("track", &xdp("", "track"));
    let daemon = net.start(&config, XDP_READY);
    let theirs = net
        .wan
        .enter(|| std::net::UdpSocket::bind((WAN_A, 7005)).unwrap());
    let client = udp_client(&net.lan, theirs.local_addr().unwrap());
    client.send(b"open").unwrap();
    let (_, peer) = theirs.recv_from(&mut [0; 8]).unwrap();
    daemon.stop();
    theirs.send_to(b"down", peer).unwrap();
    client.recv(&mut [0; 8]).expect("flow was lost at shutdown");
    let daemon = net.start(&config, XDP_READY);
    theirs.send_to(b"back", peer).unwrap();
    client.recv(&mut [0; 8]).expect("flow was lost at restart");
    assert_one_way(&net);
    daemon.stop();
    net.cleanup(&config, "xdp");
    assert!(!net.pins("xdp").exists(), "cleanup left pins");
    net.wan.assert_ping(ROUTER_WAN);
}

#[test]
#[ignore = "requires root"]
fn changing_the_filter_takes_effect_on_restart() {
    let net = listed();
    let tracked = xdp("", "track");
    let all = tracked.replace("connections = \"new\"\nudp = \"track\"\n", "");
    assert_ne!(tracked, all);
    let theirs = Echo::new(&net.wan, WAN_A, 7000);

    let daemon = net.start(&net.config("all", &all), XDP_READY);
    assert!(!theirs.udp_from(&net.router));
    assert!(!theirs.tcp_from(&net.router));
    daemon.stop();

    let daemon = net.start(&net.config("track", &tracked), XDP_READY);
    assert!(theirs.udp_from(&net.router));
    assert!(theirs.tcp_from(&net.router));
    daemon.stop();

    let _daemon = net.start(&net.config("all", &all), XDP_READY);
    assert!(!theirs.udp_from(&net.router));
    assert!(!theirs.tcp_from(&net.router));
    let links = std::fs::read_dir(net.pins("xdp/track-links")).unwrap();
    assert_eq!(links.count(), 0, "the tracker is still attached");
}

#[test]
#[ignore = "requires root"]
fn interfaces_keep_their_own_filter() {
    let net = Topology::new();
    net.list("inbound", &["10.0.0.2/32", "192.0.2.2/32"]);
    let rules = xdp("", "track")
        + r#"
[[xdp.rules]]
list = "inbound"
ingress_zones = ["LAN"]
"#;
    let _daemon = net.start(&net.config("mixed", &rules), XDP_READY);
    assert!(Echo::new(&net.wan, WAN_A, 7000).udp_from(&net.router));
    // The LAN interface keeps the default filter, which drops replies too.
    let lan = Echo::new(&net.lan, LAN_HOST, 7000);
    assert!(!lan.udp_from(&net.router));
    assert!(!lan.tcp_from(&net.router));
}

#[test]
#[ignore = "requires root"]
fn a_recreated_interface_is_filtered_and_tracked_again() {
    let net = listed();
    let rules = xdp("", "track") + "[runtime]\nreconcile_secs = 1\n";
    let _daemon = net.start(&net.config("track", &rules), XDP_READY);
    assert!(Echo::new(&net.wan, WAN_A, 7000).udp_from(&net.router));
    let before = net.router.ifindex("wan0");

    net.recreate_wan();
    let after = net.router.ifindex("wan0");
    assert_ne!(before, after);
    let links = net.pins("xdp/links");
    eventually("the new interface to be filtered", || {
        links.join(after.to_string()).exists()
    });
    let theirs = Echo::new(&net.wan, WAN_A, 7000);
    eventually("replies to be tracked", || theirs.udp_from(&net.router));
    net.wan.assert_no_ping(ROUTER_WAN);
    for directory in [links, net.pins("xdp/track-links")] {
        assert!(!directory.join(before.to_string()).exists(), "stale link");
    }
}

/// Without an Ethernet header the programs would let everything pass.
#[test]
#[ignore = "requires root"]
fn interfaces_without_ethernet_headers_are_refused() {
    let net = listed();
    net.list("outbound", &["192.0.2.2/32"]);
    net.router.ip("link del wan0");
    net.router
        .ip("link add wan0 type ipip local 10.0.0.1 remote 10.0.0.2");
    let tc = "[tc]\npin_path = \"$BPF/tc\"\nipv4_max_entries = 16\nipv6_max_entries = 16\n\
              [[tc.rules]]\nlist = \"outbound\"\negress_zones = [\"WAN\"]\n";
    for (name, rules) in [("xdp", xdp("", "track")), ("tc", tc.to_owned())] {
        let (success, log) = net.cidrwall_once(&net.config(name, &rules), &[]);
        assert!(!success, "{name} accepted the interface");
        assert!(log.contains("no Ethernet header"), "{log}");
    }
    let _daemon = net.start(&net.config("nft", NFT_RULES), NFT_READY);
}
