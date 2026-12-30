use crate::harness::*;

const READY: &str = "activated XDP lists: reason=startup";

fn hybrid(cleanup_on_exit: bool) -> String {
    format!(
        r#"
[xdp]
mode = "generic"
pin_path = "$BPF/xdp"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
cleanup_on_exit = {cleanup_on_exit}
[[xdp.rules]]
list = "inbound"
ingress_zones = ["WAN"]
[[rules.output]]
list = "outbound"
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
    assert!(net.packets("xdp", "wan0", "ipv4", "drop") > 0);
    assert!(
        net.metric(r#"cidrwall_active_slot{backend="xdp"}"#)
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
    let drops = || net.packets("xdp", "wan0", "ipv4", "drop");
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

/// The outermost tag travels beside the frame, not in it, so the programs see one tag less here.
#[test]
#[ignore = "requires root"]
fn stacked_vlan_tags_do_not_hide_an_address() {
    let net = listed();
    net.nest_vlans();
    net.list("inbound", &["198.18.2.2/32", "198.18.3.2/32"]);
    let _daemon = net.start(&net.config("xdp", &hybrid(false)), READY);
    net.wan.assert_ping("198.18.1.1");
    for depth in 2..=4 {
        net.wan.assert_no_ping(&format!("198.18.{depth}.1"));
    }
    // The deepest address is not listed: its frames have too many tags.
    assert!(net.packets("xdp", "wan0", "other", "drop") > 0);
    assert!(net.list_drops("xdp", "inbound", "ipv4") > 0);
}
