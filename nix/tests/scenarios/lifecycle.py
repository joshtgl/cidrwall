boot()

ALL = """
[nftables]
cleanup_on_exit = CLEAN
[xdp]
mode = "generic"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
allow_nftables_overlap = true
cleanup_on_exit = CLEAN
[tc]
ipv4_max_entries = 1024
ipv6_max_entries = 1024
allow_nftables_overlap = true
cleanup_on_exit = CLEAN
[[xdp.rules]]
blocklist = "inbound"
ingress_zones = ["WAN"]
[[tc.rules]]
blocklist = "outbound"
egress_zones = ["WAN"]
[[rules.input]]
blocklist = "inbound"
ingress_zones = ["WAN"]
"""
KEEP = ALL.replace("CLEAN", "false")
NFT = '[[rules.input]]\nblocklist = "inbound"\ningress_zones = ["WAN"]\n'
FAST = "[runtime]\ndebounce_ms = 50\nreconcile_secs = 1\n"
STATE = {
    "nftables": "nft list table inet cidrwall",
    "xdp": "test -e /sys/fs/bpf/cidrwall",
    "tc": "test -e /sys/fs/bpf/cidrwall-tc",
}


def present():
    return {name for name, command in STATE.items() if router.execute(command)[0] == 0}


with subtest("lists reload, bad lists are rejected, and an empty list is valid"):
    start(KEEP + FAST + METRICS, TC_READY)
    blocked(attacker, ROUTER)
    lists(inbound=[f"{PEER}/32"], outbound=[])
    eventually(reaches, attacker, ROUTER)
    eventually(blocked, peer, ROUTER)
    # Out of order, overlapping, host bits set, not a CIDR.
    for bad in [["10.0.9.0/24", "10.0.8.0/24"], ["10.0.0.0/8", "10.1.0.0/16"], ["10.0.0.1/8"], ["nonsense"]]:
        before = metric("cidrwall_apply_failures_total", backend="nftables", direction="inbound")
        lists(inbound=[f"{ATTACKER}/32"] + bad if bad[0][0] == "n" else bad, outbound=[])
        router.wait_until_succeeds(
            f"curl -sf http://127.0.0.1:9737/metrics | grep 'apply_failures_total.*nftables.*inbound.* {before + 1}$'",
            timeout=20,
        )
        reaches(attacker, ROUTER)
        blocked(peer, ROUTER)
    lists(inbound=[], outbound=[])
    eventually(reaches, peer, ROUTER)
    lists()
    eventually(blocked, attacker, ROUTER)

with subtest("debounce_ms merges a burst of updates"):
    cleanup()
    start(NFT + "[runtime]\ndebounce_ms = 3000\n", NFT_READY)
    for _ in range(3):
        lists(inbound=[f"{PEER}/32"])
        time.sleep(0.5)
    assert "reason=filesystem change" not in log()
    wait_log("reason=filesystem change")
    eventually(blocked, peer, ROUTER)
    time.sleep(3.5)
    assert log().count("staging blocklist: reason=filesystem change") == 1
    lists()

with subtest("reconcile_secs restores deleted nftables state"):
    start(NFT + FAST, NFT_READY)
    router.succeed("nft delete table inet cidrwall")
    eventually(blocked, attacker, ROUTER)
    router.succeed("nft flush chain inet cidrwall input")
    eventually(blocked, attacker, ROUTER)
    cleanup("nftables")

with subtest("a recreated interface is protected again"):
    for machine, last in [(router, 1), (attacker, 2)]:
        machine.succeed(
            "ip link add link eth1 name wan5 type vlan id 5",
            f"ip addr add 198.18.0.{last}/24 dev wan5",
            "ip link set wan5 up",
        )
    lists(inbound=["198.18.0.2/32"], outbound=["198.18.0.2/32"])
    for section, ready in [("xdp", XDP_READY), ("tc", TC_READY)]:
        rules = KEEP[KEEP.index("[xdp]") : KEEP.index("[[rules.input]]")]
        other = {"xdp": "[[tc.rules]]", "tc": "[[xdp.rules]]"}[section]
        head, tail = rules.split(other)
        rules = head + (tail[tail.index("[[tc.rules]]") :] if section == "tc" else "")
        start(rules + FAST, ready, base=BASE.replace('WAN = ["eth1"]', 'WAN = ["wan5"]'))
        blocked(router, "198.18.0.2")
        router.succeed(
            "ip link del wan5",
            "ip link add link eth1 name wan5 type vlan id 5",
            "ip addr add 198.18.0.1/24 dev wan5",
            "ip link set wan5 up",
        )
        eventually(blocked, router, "198.18.0.2")
        cleanup()
        reaches(router, "198.18.0.2")
    lists()

with subtest("enforcement continues while the daemon is down, and a new configuration replaces it"):
    start(KEEP, TC_READY)
    stop()
    assert present() == set(STATE)
    cut_off()
    new = 'connections = "new"\n'
    forward = '[[rules.forward]]\nblocklist = "inbound"\ningress_zones = ["WAN"]\negress_zones = ["LAN"]\n'
    start(NFT + new + forward + new, NFT_READY)
    # Backends that are no longer configured keep their state until it is cleaned up.
    assert present() == set(STATE)
    router.succeed("cidrwall --config /etc/cw.toml --cleanup xdp", "cidrwall --config /etc/cw.toml --cleanup tc")
    one_way()

with subtest("--cleanup removes exactly what it names"):
    for target in ["xdp", "tc", "nftables", "all"]:
        start(KEEP, TC_READY)
        status, output = cleanup(target)
        assert status == 0, output
        assert present() == (set() if target == "all" else set(STATE) - {target}), (target, present())
    # Nothing is left to clean, which the eBPF backends report.
    status, output = cleanup("xdp")
    assert status != 0 and "no cidrwall XDP state exists" in output, output

with subtest("--cleanup leaves tables it does not recognize"):
    router.succeed("nft add table inet cidrwall")
    status, output = cleanup("nftables")
    assert status != 0 and "incompatible" in output, output
    router.succeed("nft list table inet cidrwall", "nft delete table inet cidrwall")

with subtest("cleanup_on_exit removes state at shutdown"):
    start(ALL.replace("CLEAN", "true"), TC_READY)
    assert present() == set(STATE)
    stop()
    assert present() == set()
    reaches(attacker, ROUTER)
