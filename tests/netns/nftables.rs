use crate::harness::*;

const READY: &str = "activated all nftables lists: reason=startup";
const EVERY_CHAIN: &str = r#"
[nftables]
populate_batch_elements = 2
[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
[[rules.forward]]
list = "inbound"
match = "source"
ingress_zones = ["WAN"]
egress_zones = ["LAN"]
[[rules.output]]
list = "outbound"
egress_zones = ["WAN"]
[[rules.forward]]
list = "outbound"
match = "destination"
ingress_zones = ["LAN"]
egress_zones = ["WAN"]
"#;

fn listed() -> Topology {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32", "2001:db8:1::/48"]);
    net.list("outbound", &["198.51.100.2/32", "2001:db8:2::/48"]);
    net
}

fn drops(net: &Topology, list: &str) -> u64 {
    net.list_drops("nftables", list, "ipv4")
}

#[test]
#[ignore = "requires root"]
fn blocks_in_every_chain_and_counts_drops() {
    let net = listed();
    let daemon = net.start(&net.config("nft", EVERY_CHAIN), READY);
    net.wan.assert_no_ping(ROUTER_WAN);
    net.wan.assert_no_ping(LAN_HOST);
    net.router.assert_no_ping(WAN_B);
    net.lan.assert_no_ping(WAN_B);
    assert!(drops(&net, "inbound") > 0);
    assert!(drops(&net, "outbound") > 0);
    assert!(
        net.metric(
            r#"cidrwall_last_apply_success_timestamp_seconds{backend="nftables",list="inbound"}"#
        )
        .is_some_and(|value| value > 0)
    );
    assert!(
        net.metrics_from("[::1]:9737")
            .contains("cidrwall_build_info")
    );
    assert!(
        net.router
            .nft("list counters table inet cidrwall")
            .contains("counter inbound_source_ipv4_drops")
    );
    daemon.stop();
    // Shutdown preserves enforcement unless cleanup is requested.
    net.router.nft("list table inet cidrwall");
    net.wan.assert_no_ping(ROUTER_WAN);
}

#[test]
#[ignore = "requires root"]
fn invalid_reload_keeps_the_active_generation() {
    let net = listed();
    let _daemon = net.start(&net.config("nft", EVERY_CHAIN), READY);
    net.list("inbound", &["192.0.2.2/32", "192.0.2.4/32", "not-a-cidr"]);
    eventually("the rejected reload to be counted", || {
        net.metric(r#"cidrwall_apply_failures_total{backend="nftables",list="inbound"}"#)
            .is_some_and(|value| value > 0)
    });
    assert_eq!(
        net.metric(r#"cidrwall_last_apply_ok{backend="nftables",list="inbound"}"#),
        Some(0)
    );
    net.wan.assert_no_ping(ROUTER_WAN);
}

#[test]
#[ignore = "requires root"]
fn valid_reload_replaces_one_list_and_keeps_counters() {
    let net = listed();
    let _daemon = net.start(&net.config("nft", EVERY_CHAIN), READY);
    net.wan.assert_no_ping(ROUTER_WAN);
    let before = drops(&net, "inbound");
    assert!(before > 0);
    net.list("inbound", &["203.0.113.0/24"]);
    eventually("the inbound reload", || net.wan.can_ping(ROUTER_WAN));
    assert!(
        drops(&net, "inbound") >= before,
        "reload reset the drop counter"
    );
    net.router.assert_no_ping(WAN_B);
}

const INBOUND_ONLY: &str = r#"
[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
"#;

#[test]
#[ignore = "requires root"]
fn unused_list_creates_no_sets() {
    let net = listed();
    let config = net.config("inbound-only", INBOUND_ONLY);
    let _daemon = net.start(&config, READY);
    net.wan.assert_no_ping(ROUTER_WAN);
    net.router.assert_ping(WAN_B);
    let table = net.router.nft("list table inet cidrwall");
    assert!(table.contains("set inbound_"), "{table}");
    assert!(!table.contains("set outbound_"), "{table}");
}

#[test]
#[ignore = "requires root"]
fn refuses_a_pre_generation_table() {
    let net = listed();
    net.router.nft("add table inet cidrwall");
    net.router
        .nft("add set inet cidrwall inbound_v4 { type ipv4_addr; flags interval; }");
    let (started, log) = net.cidrwall_once(&net.config("nft", EVERY_CHAIN), &[]);
    assert!(!started);
    assert!(log.contains("unsupported pre-generation layout"), "{log}");
    net.router.nft("list set inet cidrwall inbound_v4");
}

#[test]
#[ignore = "requires root"]
fn refuses_a_flowtable_on_a_protected_interface() {
    let net = listed();
    net.router.nft("add table inet flowtest");
    net.router
        .nft("add flowtable inet flowtest fast { hook ingress priority 0; devices = { wan0 }; }");
    let (started, log) = net.cidrwall_once(&net.config("nft", EVERY_CHAIN), &[]);
    assert!(!started);
    assert!(
        log.contains("flowtable offload uses protected interface"),
        "{log}"
    );
}
