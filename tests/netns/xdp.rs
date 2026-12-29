use crate::harness::*;

const READY: &str = "activated XDP blocklist: reason=startup";

fn hybrid(cleanup_on_exit: bool) -> String {
    format!(
        r#"
[xdp]
mode = "generic"
pin_path = "$BPF/xdp"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
populate_batch_elements = 2
cleanup_on_exit = {cleanup_on_exit}
[[xdp.rules]]
blocklist = "inbound"
ingress_zones = ["WAN"]
[[rules.output]]
blocklist = "outbound"
egress_zones = ["WAN"]
"#
    )
}

fn listed() -> Topology {
    let net = Topology::new();
    net.list("inbound", &["192.0.2.2/32"]);
    net.list("outbound", &["198.51.100.2/32"]);
    net
}

#[test]
#[ignore = "requires root"]
fn runs_beside_nftables_output_and_reloads_independently() {
    let net = listed();
    let daemon = net.start(&net.config("xdp", &hybrid(true)), READY);
    let link = net
        .pins("xdp/links")
        .join(net.router.ifindex("wan0").to_string());
    assert!(link.exists(), "XDP link was not pinned");
    net.wan.assert_no_ping(ROUTER_WAN);
    assert!(net.packets("xdp", "inbound", "wan0", "ipv4", "drop") > 0);
    assert!(
        net.metric(r#"cidrwall_active_slot{backend="xdp",direction="inbound"}"#)
            .is_some()
    );
    net.router.assert_no_ping(WAN_B);

    net.list("inbound", &["203.0.113.0/24"]);
    eventually("the XDP reload", || net.wan.can_ping(ROUTER_WAN));
    net.router.assert_no_ping(WAN_B);

    daemon.stop();
    assert!(!net.pins("xdp").exists(), "cleanup_on_exit left pins");
    net.router.nft("list table inet cidrwall");
}

#[test]
#[ignore = "requires root"]
fn restart_swaps_the_program_and_keeps_counters() {
    let net = listed();
    let config = net.config("xdp", &hybrid(false));
    let daemon = net.start(&config, READY);
    net.wan.assert_no_ping(ROUTER_WAN);
    let drops = || net.packets("xdp", "inbound", "wan0", "ipv4", "drop");
    let before = drops();
    assert!(before > 0);
    daemon.stop();
    net.wan.assert_no_ping(ROUTER_WAN);

    let daemon = net.start(&config, READY);
    let log = daemon.log();
    let (old, new) = log
        .lines()
        .find(|line| line.contains("replaced XDP program: interface=wan0"))
        .and_then(|line| line.split_once("program="))
        .and_then(|(_, ids)| ids.trim().split_once("->"))
        .expect("restart did not replace the program on the existing link");
    assert_ne!(old, new);
    net.wan.assert_no_ping(ROUTER_WAN);
    assert!(drops() > before, "pinned counters did not survive restart");
    daemon.stop();
    net.cleanup(&config, "xdp");
    assert!(!net.pins("xdp").exists(), "cleanup left pins");
}
