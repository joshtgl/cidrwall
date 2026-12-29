boot()


def rules(connections="all"):
    return f"""
[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
connections = "{connections}"
[[rules.forward]]
list = "inbound"
match = "source"
ingress_zones = ["WAN"]
egress_zones = ["LAN"]
connections = "{connections}"
"""


OUTBOUND = """
[[rules.output]]
list = "outbound"
egress_zones = ["WAN"]
[[rules.forward]]
list = "outbound"
match = "destination"
ingress_zones = ["LAN"]
egress_zones = ["WAN"]
"""

with subtest("connections = all cuts a listed address off in both directions"):
    start(rules(), NFT_READY)
    cut_off()

with subtest("connections = new lets our side talk to a listed address"):
    start(rules("new"), NFT_READY)
    one_way()

with subtest("each chain filters only its own traffic"):
    start('[[rules.input]]\nlist = "inbound"\ningress_zones = ["WAN"]\n', NFT_READY)
    blocked(attacker, ROUTER)
    reaches(attacker, CLIENT)
    start(
        '[[rules.forward]]\nlist = "inbound"\nmatch = "source"\ningress_zones = ["WAN"]\negress_zones = ["LAN"]\n',
        NFT_READY,
    )
    reaches(attacker, ROUTER)
    blocked(attacker, CLIENT)

with subtest("the outbound list filters output and forwarded traffic by destination"):
    lists(outbound=[f"{PEER}/32", f"{PEER6}/128"])
    start(OUTBOUND, NFT_READY)
    for source in [router, client]:
        blocked(source, [PEER, PEER6])
    for source in [router, client]:
        reaches(source, [ATTACKER, ATTACKER6])
    lists()

with subtest("table, priority and batch settings are applied"):
    cleanup("nftables")
    # Enough disjoint entries to need many small batches.
    many = [f"100.{64 + i // 256}.{i % 256}.0/25" for i in range(2000)]
    lists(inbound=many + [f"{ATTACKER}/32", f"{ATTACKER6}/128"])
    start(
        """
[nftables]
table = "custom-table"
priority = 7
batch_page_bytes = 65536
populate_batch_elements = 3
"""
        + METRICS
        + rules(),
        NFT_READY,
    )
    table = router.succeed("nft list table inet custom-table")
    assert "priority 7;" in table or "priority filter + 7;" in table, table[:2000]
    assert metric("cidrwall_source_cidrs", backend="nftables", list="inbound") == 2002
    router.succeed("nft get element inet custom-table $(nft list sets inet | grep -o 'inbound_v4_g[0-9a-f]*' | tail -1) '{ 100.71.207.1 }'")
    blocked(attacker, ROUTER)
    router.fail("nft list table inet cidrwall")
    lists()
    cleanup("nftables")
    router.fail("nft list table inet custom-table")

with subtest("a flowtable on a protected interface is refused unless allowed"):
    router.succeed(
        "nft add table inet flows",
        "nft 'add flowtable inet flows fast { hook ingress priority 0; devices = { eth1, eth2 }; }'",
        "nft 'add chain inet flows forward { type filter hook forward priority 0; }'",
        "nft add rule inet flows forward ct state established flow add @fast",
    )
    refuse(rules("new"), "flowtable offload uses protected interface")
    start("[nftables]\nallow_flowtable_bypass = true\n" + rules("new"), NFT_READY)
    # Only established flows are offloaded, so blocking new ones still works.
    one_way()
    router.succeed("nft delete table inet flows")

with subtest("a local zone matches every interface"):
    cleanup("nftables")
    lists(inbound=[f"{CLIENT}/32", f"{ATTACKER}/32"])
    start('[[rules.input]]\nlist = "inbound"\ningress_zones = ["LOCAL"]\n', NFT_READY)
    blocked(attacker, ROUTER)
    blocked(client, "10.0.0.1")
