boot()

CONFIG = """
[xdp]
mode = "generic"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[tc]
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[[xdp.rules]]
blocklist = "inbound"
ingress_zones = ["WAN"]
XDP_EXTRA
[[tc.rules]]
blocklist = "outbound"
egress_zones = ["WAN"]
[[rules.input]]
blocklist = "inbound"
ingress_zones = ["LAN"]
"""
OLD = CONFIG.replace("XDP_EXTRA\n", "")
lists(inbound=[f"{CLIENT}/32", f"{ATTACKER}/32", f"{ATTACKER6}/128"], outbound=[f"{PEER}/32"])


def drops(backend, direction, interface):
    return metric(
        "cidrwall_packets_total", backend=backend, direction=direction, interface=interface, family="ipv4", verdict="drop"
    )


def enforced():
    blocked(attacker, [ROUTER, ROUTER6])
    blocked(router, [ATTACKER, PEER])
    blocked(client, "10.0.0.1")


with subtest("the previous version enforces the shared configuration"):
    start(OLD + METRICS, TC_READY, binary="cidrwall-released")
    enforced()
    paths = [("xdp", "inbound", "eth1"), ("tc", "outbound", "eth1"), ("nftables", "inbound", "")]
    before = [drops(*path) for path in paths]
    assert all(before), before

with subtest("the new version adopts its state without a gap"):
    # The attacker keeps trying throughout; not one packet may get an answer.
    attacker.succeed(f"systemd-run --unit trying -p KillSignal=SIGINT $(command -v ping) -i0.01 {ROUTER}")
    start(OLD + METRICS, TC_READY)
    after = [drops(*path) for path in paths]
    assert all(new >= old for new, old in zip(after, before)), (before, after)
    enforced()
    attacker.succeed("systemctl stop trying")
    summary = attacker.wait_until_succeeds("journalctl -u trying -o cat | grep 'packets transmitted'", timeout=10)
    sent, received = [int(part.split()[0]) for part in summary.split(",")[:2]]
    assert sent > 100 and received == 0, summary

with subtest("the new options work on adopted state"):
    start(CONFIG.replace("XDP_EXTRA", 'connections = "new"\nudp = "track"'), TC_READY)
    reaches(router, ATTACKER)
    blocked(attacker, [ROUTER, ROUTER6])
    blocked(router, PEER)
    status, output = cleanup()
    assert status == 0, output
    router.fail("test -e /sys/fs/bpf/cidrwall")
