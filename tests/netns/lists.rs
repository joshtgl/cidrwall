//! Several named lists, each used in its own way.

use crate::harness::*;

const XDP_READY: &str = "activated XDP lists: reason=startup";
const NFT_READY: &str = "activated all nftables lists: reason=startup";

const XDP: &str = r#"
[xdp]
mode = "generic"
pin_path = "$BPF/xdp"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
"#;

fn xdp_rule(list: &str, zone: &str, filter: &str) -> String {
    format!("[[xdp.rules]]\nlist = \"{list}\"\ningress_zones = [\"{zone}\"]\n{filter}\n")
}

const TRACK: &str = "connections = \"new\"\nudp = \"track\"";

/// Whether the router can open a connection to this WAN address and get an answer.
fn answers(net: &Topology, address: &str) -> bool {
    let theirs = Echo::new(&net.wan, address, 7000);
    let tcp = theirs.tcp_from(&net.router);
    assert_eq!(theirs.udp_from(&net.router), tcp, "TCP and UDP differ");
    tcp
}

fn activations(daemon: &Daemon, backend: &str) -> usize {
    daemon
        .log()
        .matches(&format!("activated {backend} lists: reason=filesystem"))
        .count()
}

#[test]
#[ignore = "requires root"]
fn one_list_is_cut_off_and_another_may_only_answer() {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32", "2001:db8:100::/64"]);
    // Covers B, and overlaps nothing else yet.
    net.list("outbound", &["198.51.100.0/24", "2001:db8:200::2/128"]);
    let rules =
        XDP.to_owned() + &xdp_rule("inbound", "WAN", TRACK) + &xdp_rule("outbound", "WAN", "");
    let _daemon = net.start(&net.config("both", &rules), XDP_READY);
    for (new_only, cut_off) in [(WAN_A, WAN_B), (WAN_A6, WAN_B6)] {
        assert!(answers(&net, new_only), "{new_only}");
        assert!(!answers(&net, cut_off), "{cut_off}");
    }
    net.wan.assert_no_ping(ROUTER_WAN);
    assert!(net.list_drops("xdp", "inbound", "ipv4") > 0);
    assert!(net.list_drops("xdp", "outbound", "ipv4") > 0);
    assert!(net.list_drops("xdp", "outbound", "ipv6") > 0);
    assert_eq!(
        net.list_drops("xdp", "inbound", "ipv4") + net.list_drops("xdp", "outbound", "ipv4"),
        net.packets("xdp", "wan0", "ipv4", "drop"),
        "each drop belongs to one list"
    );

    // An address on both lists is cut off, whichever of the two has the longer prefix.
    net.list("outbound", &["192.0.0.0/16"]);
    eventually("the broad overlap", || !answers(&net, WAN_A));
    assert!(answers(&net, WAN_B));
    net.list("inbound", &["192.0.0.0/16"]);
    net.list("outbound", &["192.0.2.2/32"]);
    eventually("the narrow overlap", || {
        net.metric("cidrwall_source_cidrs{backend=\"xdp\",list=\"inbound\"}") == Some(1)
    });
    assert!(!answers(&net, WAN_A));
}

#[test]
#[ignore = "requires root"]
fn networks_can_have_different_lists() {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32"]);
    net.list("extra", &["10.0.0.2/32"]);
    let rules = XDP.to_owned() + &xdp_rule("inbound", "WAN", "") + &xdp_rule("extra", "LAN", "");
    let config = net.config("zones", &rules);
    let daemon = net.start(&config, XDP_READY);
    net.wan.assert_no_ping(ROUTER_WAN);
    net.lan.assert_no_ping("10.0.0.1");
    daemon.stop();

    // Swapped, neither address is listed where it arrives.
    let rules = XDP.to_owned() + &xdp_rule("extra", "WAN", "") + &xdp_rule("inbound", "LAN", "");
    let _daemon = net.start(&net.config("swapped", &rules), XDP_READY);
    net.wan.assert_ping(ROUTER_WAN);
    net.lan.assert_ping("10.0.0.1");
}

#[test]
#[ignore = "requires root"]
fn tc_drops_every_list_it_is_given() {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32"]);
    net.list("extra", &["198.51.100.2/32"]);
    let config = net.config(
        "tc",
        r#"
[tc]
pin_path = "$BPF/tc"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[[tc.rules]]
list = "inbound"
egress_zones = ["WAN"]
[[tc.rules]]
list = "extra"
egress_zones = ["WAN"]
"#,
    );
    let _daemon = net.start(&config, "attached TCX:");
    net.router.assert_no_ping(WAN_A);
    net.lan.assert_no_ping(WAN_B);
    net.router.assert_ping(WAN_A6);
    assert!(net.list_drops("tc", "inbound", "ipv4") > 0);
    assert!(net.list_drops("tc", "extra", "ipv4") > 0);
}

/// Restarts change the lists' bits, so stale bits or policies would block the wrong addresses.
#[test]
#[ignore = "requires root"]
fn lists_can_be_added_renamed_and_removed() {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32"]);
    net.list("outbound", &["198.51.100.2/32"]);
    net.list("extra", &["2001:db8:200::2/128"]);
    let expect = |rules: &str, open: [bool; 3], drops: &[&str]| {
        let daemon = net.start(
            &net.config("changing", &(XDP.to_owned() + rules)),
            XDP_READY,
        );
        for (address, open) in [WAN_A, WAN_B, WAN_B6].into_iter().zip(open) {
            assert_eq!(answers(&net, address), open, "{address} with {rules}");
        }
        let metrics = net.metrics_from(METRICS);
        for list in ["inbound", "outbound", "extra"] {
            let family = if list == "extra" { "ipv6" } else { "ipv4" };
            let counted = net.list_drops("xdp", list, family) > 0;
            assert_eq!(counted, drops.contains(&list), "{list}: {metrics}");
        }
        daemon.stop();
    };
    let inbound = xdp_rule("inbound", "WAN", TRACK);
    let outbound = xdp_rule("outbound", "WAN", "");
    expect(&inbound, [true, true, true], &[]);
    expect(
        &(inbound.clone() + &outbound),
        [true, false, true],
        &["outbound"],
    );
    // "extra" sorts first and takes over the first bit.
    let extra = xdp_rule("extra", "WAN", "");
    expect(
        &(inbound + &outbound + &extra),
        [true, false, false],
        &["extra", "outbound"],
    );
    expect(&extra, [true, true, false], &["extra"]);
}

#[test]
#[ignore = "requires root"]
fn a_bad_list_keeps_every_list_in_its_map_until_it_is_fixed() {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32"]);
    net.list("outbound", &["203.0.113.0/24"]);
    let rules = XDP.to_owned() + &xdp_rule("inbound", "WAN", "") + &xdp_rule("outbound", "WAN", "");
    let daemon = net.start(&net.config("bad", &rules), XDP_READY);
    net.list("outbound", &["nonsense"]);
    let failures = "cidrwall_apply_failures_total{backend=\"xdp\"}";
    eventually("the rejected reload", || net.metric(failures) == Some(1));
    assert!(daemon.log().contains("read list outbound"));
    net.list("inbound", &["198.51.100.2/32"]);
    eventually("the second rejection", || net.metric(failures) == Some(2));
    net.wan.assert_no_ping(ROUTER_WAN);
    net.router.assert_ping(WAN_B);
    net.list("outbound", &[]);
    eventually("both updates", || net.wan.can_ping(ROUTER_WAN));
    net.router.assert_no_ping(WAN_B);
}

#[test]
#[ignore = "requires root"]
fn files_changed_together_rebuild_the_map_once() {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32"]);
    net.list("outbound", &["203.0.113.0/24"]);
    let rules = XDP.to_owned() + &xdp_rule("inbound", "WAN", "") + &xdp_rule("outbound", "WAN", "");
    let daemon = net.start(&net.config("once", &rules), XDP_READY);
    net.list("inbound", &["203.0.113.0/24"]);
    net.list("outbound", &["198.51.100.2/32"]);
    eventually("the reload", || activations(&daemon, "XDP") > 0);
    net.wan.assert_ping(ROUTER_WAN);
    net.router.assert_no_ping(WAN_B);
    assert_eq!(activations(&daemon, "XDP"), 1);
}

#[test]
#[ignore = "requires root"]
fn nftables_matches_either_address_of_a_forwarded_packet() {
    let net = Topology::new();
    net.list("extra", &["192.0.2.2/32"]);
    let rule = |address: &str| {
        format!(
            "[[rules.forward]]\nlist = \"extra\"\nmatch = \"{address}\"\ningress_zones = [\"WAN\"]\negress_zones = [\"LAN\"]\n"
        )
    };
    let daemon = net.start(&net.config("source", &rule("source")), NFT_READY);
    net.wan.assert_no_ping(LAN_HOST);
    net.lan.assert_ping(WAN_B);
    daemon.stop();
    let source_drops = net
        .router
        .nft("list chain inet cidrwall extra_source")
        .contains("drop");
    assert!(source_drops);

    // The same list as the destination matches nothing in this direction, and the chain and
    // counters of the old rule are removed.
    let _daemon = net.start(&net.config("destination", &rule("destination")), NFT_READY);
    net.wan.assert_ping(LAN_HOST);
    let table = net.router.nft("list table inet cidrwall");
    assert!(table.contains("chain extra_destination"), "{table}");
    assert!(!table.contains("extra_source"), "{table}");
}

/// `new` rules accept neighbour discovery, but not from a list that is cut off entirely.
#[test]
#[ignore = "requires root"]
fn nftables_cuts_off_neighbours_despite_a_new_rule() {
    let net = Topology::new();
    net.list("inbound", &["2001:db8:200::2/128"]);
    net.list("extra", &["2001:db8:100::2/128"]);
    let config = net.config(
        "neighbours",
        r#"
[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
connections = "new"
[[rules.input]]
list = "extra"
ingress_zones = ["WAN"]
"#,
    );
    let _daemon = net.start(&config, NFT_READY);
    net.router.ip("neigh flush all");
    net.router.assert_ping(WAN_B6);
    net.router.assert_no_ping(WAN_A6);
    let neighbours = net.router.output("ip", &["-6", "neigh", "show", WAN_A6]);
    assert!(!neighbours.contains("lladdr"), "{neighbours}");
}
