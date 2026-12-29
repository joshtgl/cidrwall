boot()


def tc(settings=""):
    return f"""
[tc]
ipv4_max_entries = 1024
ipv6_max_entries = 1024
populate_batch_elements = 2
{settings}
[[tc.rules]]
blocklist = "outbound"
egress_zones = ["WAN"]
"""


def blocks_egress():
    for source in [router, client]:
        blocked(source, [ATTACKER, ATTACKER6])
    # Without our replies, the listed address cannot hold a conversation either.
    blocked(attacker, [ROUTER, CLIENT])
    for source in [router, client]:
        reaches(source, [PEER, PEER6])


def egress_programs():
    return [entry["name"] for entry in json.loads(router.succeed("bpftool -j net show"))[0]["tc"]]


with subtest("local and forwarded egress to a listed address is blocked"):
    start(tc() + METRICS, TC_READY)
    blocks_egress()
    for family in ["ipv4", "ipv6"]:
        for verdict in ["drop", "pass"]:
            assert metric("cidrwall_packets_total", backend="tc", interface="eth1", family=family, verdict=verdict) > 0
    cleanup("tc")

with subtest("attach_order places the program before or after others"):
    # Flow tracking from an XDP rule is a second, independent TCX program on the interface.
    both = """
[[xdp.rules]]
blocklist = "inbound"
ingress_zones = ["WAN"]
connections = "new"
udp = "track"
[xdp]
mode = "generic"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
"""
    for order, position in [("first", 0), ("last", -1)]:
        start(both + tc(f'attach_order = "{order}"'), TC_READY)
        wait_log("program=cidrwall_tc")
        programs = egress_programs()
        assert len(programs) == 2 and programs[position] == "cidrwall_tc", (order, programs)
        blocked(router, ATTACKER)
        reaches(router, PEER)
        cleanup()

with subtest("software flowtables do not bypass TCX"):
    router.succeed(
        "nft add table inet flows",
        "nft 'add flowtable inet flows fast { hook ingress priority 0; devices = { eth1, eth2 }; }'",
        "nft 'add chain inet flows forward { type filter hook forward priority 0; }'",
        "nft add rule inet flows forward flow add @fast",
    )
    start(tc(), TC_READY)
    blocks_egress()
    router.succeed("nft delete table inet flows")
    cleanup("tc")

with subtest("a hardware flowtable is refused unless allowed"):
    hardware_flowtable(
        tc,
        "allow_hardware_flowtable_bypass = true",
        "hardware-offloaded flowtable uses TC-protected interface",
        TC_READY,
    )

with subtest("capacity and pin path"):
    lists(outbound=["10.9.0.0/32", "10.9.0.2/32", "10.9.0.4/32"])
    refuse(tc().replace("ipv4_max_entries = 1024", "ipv4_max_entries = 2"), "TC IPv4 map capacity exceeded (2)")
    cleanup("tc")
    lists(outbound=["2001:db8:9::/128", "2001:db8:9::2/128", "2001:db8:9::4/128"])
    refuse(tc().replace("ipv6_max_entries = 1024", "ipv6_max_entries = 2"), "TC IPv6 map capacity exceeded (2)")
    cleanup("tc")
    lists()
    start(tc('pin_path = "/sys/fs/bpf/elsewhere"'), TC_READY)
    router.succeed("test -e /sys/fs/bpf/elsewhere/links")
    router.fail("test -e /sys/fs/bpf/cidrwall-tc")
    blocked(router, ATTACKER)
    cleanup("tc")
    router.fail("test -e /sys/fs/bpf/elsewhere")
    reaches(router, ATTACKER)
