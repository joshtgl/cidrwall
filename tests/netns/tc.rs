use crate::harness::*;

const READY: &str = "activated TC lists: reason=startup";
const ATTACHED: &str = "attached TCX:";
const EGRESS: &str = r#"
[tc]
pin_path = "$BPF/tc"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[[tc.rules]]
list = "outbound"
egress_zones = ["WAN"]
"#;

fn listed() -> Topology {
    let net = Topology::new();
    net.list("outbound", &["198.51.100.2/32", "2001:db8:200::2/128"]);
    net
}

fn drops(net: &Topology, family: &str) -> u64 {
    net.packets("tc", "wan0", family, "drop")
}

#[test]
#[ignore = "requires root"]
fn blocks_local_and_forwarded_egress_beside_a_software_flowtable() {
    let net = listed();
    net.router.nft("add table inet tcflow");
    net.router
        .nft("add flowtable inet tcflow fast { hook ingress priority 0; devices = { wan0 }; }");
    let _daemon = net.start(&net.config("tc", EGRESS), ATTACHED);
    let link = net
        .pins("tc/links")
        .join(net.router.ifindex("wan0").to_string());
    assert!(link.exists(), "TCX link was not pinned");
    for source in [&net.router, &net.lan] {
        source.assert_no_ping(WAN_B);
        source.assert_no_ping(WAN_B6);
        source.assert_ping(WAN_A);
        source.assert_ping(WAN_A6);
    }
    assert!(drops(&net, "ipv4") > 0);
    assert!(drops(&net, "ipv6") > 0);
    assert!(net.packets("tc", "wan0", "ipv4", "pass") > 0);
}

#[test]
#[ignore = "requires root"]
fn reload_is_atomic_and_rejects_bad_lists() {
    let net = listed();
    let _daemon = net.start(&net.config("tc", EGRESS), ATTACHED);
    net.list(
        "outbound",
        &["198.51.100.2/32", "2001:db8:200::2/128", "not-a-cidr"],
    );
    eventually("the rejected reload to be counted", || {
        net.metric(r#"cidrwall_apply_failures_total{backend="tc"}"#)
            .is_some_and(|value| value > 0)
    });
    net.router.assert_no_ping(WAN_B);

    net.list("outbound", &["192.0.2.2/32", "2001:db8:100::2/128"]);
    eventually("the TC reload", || net.router.can_ping(WAN_B));
    net.router.assert_no_ping(WAN_A);
    net.router.assert_no_ping(WAN_A6);
}

#[test]
#[ignore = "requires root"]
fn enforcement_and_counters_survive_a_restart() {
    let net = listed();
    let config = net.config("tc", EGRESS);
    let daemon = net.start(&config, ATTACHED);
    net.router.assert_no_ping(WAN_B);
    let before = drops(&net, "ipv4");
    assert!(before > 0);
    daemon.stop();
    net.router.assert_no_ping(WAN_B);

    let daemon = net.start(&config, ATTACHED);
    assert!(daemon.log().contains(READY));
    net.router.assert_no_ping(WAN_B);
    assert!(
        drops(&net, "ipv4") > before,
        "pinned counters did not survive restart"
    );
    daemon.stop();
    net.cleanup(&config, "tc");
    assert!(!net.pins("tc").exists(), "cleanup left pins");
    net.router.assert_ping(WAN_B);
}

#[test]
#[ignore = "requires root"]
fn refuses_a_hardware_flowtable_without_the_override() {
    let net = listed();
    net.router.nft("add table inet hardware");
    if !net.router.try_nft(
        "add flowtable inet hardware fast { hook ingress priority 0; devices = { wan0 }; flags offload; }",
    ) {
        eprintln!("SKIPPED: this interface does not support flowtable offload");
        return;
    }
    let (started, log) = net.cidrwall_once(&net.config("tc", EGRESS), &[]);
    assert!(!started);
    assert!(
        log.contains("hardware-offloaded flowtable uses TC-protected interface"),
        "{log}"
    );
    let allowed = EGRESS.replace("[tc]", "[tc]\nallow_hardware_flowtable_bypass = true");
    net.start(&net.config("allowed", &allowed), ATTACHED).stop();
}

/// The outermost tag travels beside the frame, not in it, so the programs see one tag less here.
#[test]
#[ignore = "requires root"]
fn stacked_vlan_tags_do_not_hide_an_address() {
    let net = listed();
    net.nest_vlans();
    net.list("outbound", &["198.18.2.2/32", "198.18.3.2/32"]);
    let _daemon = net.start(&net.config("tc", EGRESS), ATTACHED);
    net.wan.assert_ping("198.18.1.1");
    for depth in 2..=4 {
        net.wan.assert_no_ping(&format!("198.18.{depth}.1"));
    }
    // The deepest address is not listed: its frames have too many tags.
    assert!(net.packets("tc", "wan0", "other", "drop") > 0);
    assert!(net.list_drops("tc", "outbound", "ipv4") > 0);
}
