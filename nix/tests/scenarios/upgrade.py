boot()

RULES = """
[xdp]
mode = "generic"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[tc]
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[[xdp.rules]]
list = "inbound"
ingress_zones = ["WAN"]
XDP_EXTRA
[[tc.rules]]
list = "outbound"
egress_zones = ["WAN"]
[[rules.input]]
list = "inbound"
ingress_zones = ["LAN"]
"""
NEW = RULES.replace("XDP_EXTRA\n", "")
# The same policy as the previous version spells it.
OLD = NEW.replace("list = ", "blocklist = ")
OLD_BASE = BASE.replace("[lists]", "[files]")
OLD_LOG = "activated blocklist generations: reason=startup"
lists(inbound=[f"{CLIENT}/32", f"{ATTACKER}/32", f"{ATTACKER6}/128"], outbound=[f"{PEER}/32"])


def drops(backend):
    return metric("cidrwall_packets_total", backend=backend, interface="eth1", family="ipv4", verdict="drop")


def enforced():
    blocked(attacker, [ROUTER, ROUTER6])
    blocked(router, [ATTACKER, PEER])
    blocked(client, "10.0.0.1")


with subtest("the previous version enforces the shared configuration"):
    start(OLD + METRICS, TC_READY, base=OLD_BASE, binary="cidrwall-released")
    wait_log(OLD_LOG)
    enforced()
    before = [drops(backend) for backend in ["xdp", "tc"]]
    assert all(before), before

with subtest("the old configuration is refused, and enforcement goes on"):
    refuse(OLD, "predates named lists", base=OLD_BASE)
    enforced()

with subtest("the new version takes over every backend's state without a gap"):
    # Listed addresses keep trying throughout; not one packet may get an answer. The attacker is
    # stopped by XDP and the client by nftables.
    trying = [(attacker, ROUTER), (client, "10.0.0.1")]
    for machine, target in trying:
        machine.succeed(f"systemd-run --unit trying -p KillSignal=SIGINT $(command -v ping) -i0.01 {target}")
    start(NEW + METRICS, TC_READY)
    wait_log("from an earlier version")
    wait_log("obsolete generation cleanup complete")
    after = [drops(backend) for backend in ["xdp", "tc"]]
    assert all(new >= old for new, old in zip(after, before)), (before, after)
    enforced()
    for machine, _ in trying:
        machine.succeed("systemctl stop trying")
        summary = machine.wait_until_succeeds("journalctl -u trying -o cat | grep 'packets transmitted'", timeout=10)
        sent, received = [int(part.split()[0]) for part in summary.split(",")[:2]]
        assert sent > 100 and received == 0, (machine.name, summary)
    # Nothing of the old layout is left.
    table = router.succeed("nft list table inet cidrwall")
    for old in ["in_v4", "out_v4", "layout_v2", "counter inbound_ipv4_drops"]:
        assert old not in table, (old, table)

with subtest("another start finds nothing to convert"):
    start(NEW, TC_READY)
    enforced()
    assert "from an earlier version" not in log()

with subtest("the new options work on adopted state"):
    start(RULES.replace("XDP_EXTRA", 'connections = "new"\nudp = "track"'), TC_READY)
    reaches(router, ATTACKER)
    blocked(attacker, [ROUTER, ROUTER6])
    blocked(router, PEER)
    status, output = cleanup()
    assert status == 0, output
    router.fail("test -e /sys/fs/bpf/cidrwall")
