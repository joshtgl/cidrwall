boot()


def xdp(settings="", rule="", mode="generic"):
    return f"""
[xdp]
mode = "{mode}"
ipv4_max_entries = 4096
ipv6_max_entries = 4096
{settings}
[[xdp.rules]]
list = "inbound"
ingress_zones = ["WAN"]
{rule}
"""


TRACK = 'connections = "new"\nudp = "track"'
HANDOFF = 'connections = "new"\nudp = "nftables"'
NFT_NEW = """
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
"""

with subtest("connections = all cuts a listed address off in both directions"):
    start(xdp() + METRICS, XDP_READY)
    cut_off()
    assert metric("cidrwall_packets_total", backend="xdp", interface="eth1", family="ipv4", verdict="drop") > 0
    assert metric("cidrwall_packets_total", backend="xdp", interface="eth1", family="ipv6", verdict="drop") > 0
    assert "cidrwall_xdp_flow_events_total" not in metrics()

with subtest("udp = track lets our side talk to a listed address"):
    start(xdp(rule=TRACK) + METRICS, XDP_READY)
    one_way()
    assert metric("cidrwall_xdp_flow_events_total", event="matched") > 0
    assert metric("cidrwall_xdp_flow_events_total", event="unmatched") > 0

with subtest("VLAN-tagged packets are filtered on the parent interface"):
    for machine, last in [(router, 1), (attacker, 2)]:
        machine.succeed(
            "ip link add link eth1 name wan5 type vlan id 5",
            f"ip addr add 198.18.0.{last}/24 dev wan5",
            "ip link set wan5 up",
        )
    attacker.wait_until_succeeds("ping -c1 -W1 198.18.0.1", timeout=20)
    lists(inbound=[f"{ATTACKER}/32", "198.18.0.2/32", f"{ATTACKER6}/128"])
    attacker.wait_until_fails("ping -c1 -W1 198.18.0.1", timeout=20)
    blocked(attacker, "198.18.0.1")
    reaches(router, "198.18.0.2")
    lists()

with subtest("udp = nftables hands UDP to conntrack"):
    start(xdp(rule=HANDOFF) + NFT_NEW + METRICS, XDP_READY)
    one_way()
    assert metric("cidrwall_list_dropped_packets_total", backend="nftables", list="inbound", family="ipv4") > 0
    links = router.succeed("ls /sys/fs/bpf/cidrwall")
    assert "track-links" not in links or not router.succeed("ls /sys/fs/bpf/cidrwall/track-links").strip()
    cleanup()

with subtest("the flow table holds flow_max_entries and evicts the oldest"):
    start(xdp("flow_max_entries = 16\nflow_timeout_secs = 60", TRACK) + METRICS, XDP_READY)
    router.succeed(f"probe flood {ATTACKER} 7000 400")
    entries = json.loads(router.succeed("bpftool -j map dump pinned /sys/fs/bpf/cidrwall/FLOWS"))
    assert 0 < len(entries) <= 16, len(entries)
    reaches(router, ATTACKER)
    # Capacity is part of the pinned map, so changing it needs a cleanup.
    refuse(xdp("flow_max_entries = 32", TRACK), "max_entries")
    status, output = cleanup("xdp")
    # The configuration on disk still names the same pin path.
    assert status == 0, output
    router.fail("test -e /sys/fs/bpf/cidrwall")

with subtest("flow_timeout_secs and flow_unreplied_timeout_secs close idle flows"):
    # The attacker answers for the first time after a while. The shorter setting applies.
    for settings, delay, answered in [
        ("flow_timeout_secs = 2", 1, True),
        ("flow_timeout_secs = 2", 4, False),
        ("flow_unreplied_timeout_secs = 2", 4, False),
        ("flow_unreplied_timeout_secs = 60", 4, True),
    ]:
        start(xdp(settings, TRACK), XDP_READY)
        attacker.succeed(f"systemd-run --collect $(command -v probe) late 7100 {delay}")
        attacker.wait_until_succeeds("ss -lun | grep -q :7100", timeout=10)
        (router.succeed if answered else router.fail)(f"probe ask {ATTACKER} 7100 6")
    cleanup("xdp")

with subtest("a hardware flowtable is refused when it would hide flows, unless allowed"):
    hardware_flowtable(
        lambda settings="": xdp(settings, TRACK),
        "allow_hardware_flowtable_bypass = true",
        "hardware-offloaded flowtable",
        XDP_READY,
    )

with subtest("the pin path is configurable"):
    cleanup("xdp")
    start(xdp('pin_path = "/sys/fs/bpf/elsewhere"'), XDP_READY)
    router.succeed("test -e /sys/fs/bpf/elsewhere/CONTROL")
    router.fail("test -e /sys/fs/bpf/cidrwall")
    cleanup("xdp")
    router.fail("test -e /sys/fs/bpf/elsewhere")

with subtest("a list larger than the map is refused and the active one kept"):
    small = xdp().replace("= 4096", "= 3") + "[runtime]\ndebounce_ms = 50\n" + METRICS
    start(small, XDP_READY)
    for entries in [
        ["10.9.0.0/32", "10.9.0.2/32", "10.9.0.4/32", "10.9.0.6/32"],
        ["2001:db8:9::/128", "2001:db8:9::2/128", "2001:db8:9::4/128", "2001:db8:9::6/128"],
    ]:
        before = metric("cidrwall_apply_failures_total", backend="xdp")
        lists(inbound=entries)
        router.wait_until_succeeds(
            f"curl -sf http://127.0.0.1:9737/metrics | grep 'apply_failures_total.*xdp.* {before + 1}$'", timeout=30
        )
        wait_log("map capacity exceeded (3)")
        blocked(attacker, ROUTER)
    lists()
    cleanup("xdp")

with subtest("mode = auto attaches natively or falls back"):
    start(xdp(mode="auto"), XDP_READY)
    attached = router.succeed("ip -d link show eth1")
    assert "xdp" in attached, attached
    print("auto mode chose", "native" if "xdpgeneric" not in attached else "generic")
    cut_off()
    native = "xdpgeneric" not in attached
    cleanup("xdp")

with subtest("mode = native works or says why not"):
    if native:
        start(xdp(mode="native", rule=TRACK), XDP_READY)
        assert "xdpgeneric" not in router.succeed("ip -d link show eth1")
        one_way()
        cleanup("xdp")
    else:
        refuse(xdp(mode="native"), "attach XDP to eth1")

with subtest("another program's XDP attachment is left alone"):
    start(xdp(), XDP_READY)
    program = json.loads(router.succeed("bpftool -j net show"))[0]["xdp"]
    router.succeed("cp /etc/cw.toml /etc/other.toml; sed -i 's|^ipv4_max|pin_path = \"/sys/fs/bpf/second\"\\n&|' /etc/other.toml")
    status, output = router.execute("timeout 30 cidrwall --config /etc/other.toml 2>&1")
    assert status not in (0, 124), output
    assert json.loads(router.succeed("bpftool -j net show"))[0]["xdp"] == program
    blocked(attacker, ROUTER)
