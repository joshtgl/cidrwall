boot()

# The attacker may only answer us, the peer may not talk to us at all.
NAMED = """
[lists]
scanners = "/lists/scanners.txt"
hostile = "/lists/hostile.txt"
other-2 = "/lists/other.txt"
unused = "/lists/does-not-exist.txt"
""" + BASE[BASE.index("[zones]") :]
MAPS = """
[xdp]
mode = "generic"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[tc]
ipv4_max_entries = 1024
ipv6_max_entries = 1024
[runtime]
debounce_ms = 200
"""
SCANNERS = [f"{ATTACKER}/32", f"{ATTACKER6}/128"]
HOSTILE = [f"{PEER}/32", f"{PEER6}/128"]


def put(name, entries):
    write(f"/lists/{name}.txt", "".join(f"{entry}\n" for entry in entries))


def rule(kind, name, zones, extra=""):
    zones = "\n".join(f'{side}_zones = ["{zone}"]' for side, zone in zones.items())
    return f'[[{kind}]]\nlist = "{name}"\n{zones}\n{extra}\n'


def separated():
    """The attacker answers but opens nothing; the peer is cut off in both directions."""
    for source in [router, client]:
        reaches(source, [ATTACKER, ATTACKER6])
        blocked(source, [PEER, PEER6])
    for source in [attacker, peer]:
        blocked(source, [ROUTER, ROUTER6, CLIENT, CLIENT6])


put("scanners", SCANNERS)
put("hostile", HOSTILE)
put("other", [])
WAN = {"ingress": "WAN"}
XDP_SCANNERS = rule("xdp.rules", "scanners", WAN, 'connections = "new"\nudp = "track"')
XDP_HOSTILE = rule("xdp.rules", "hostile", WAN)
TC_HOSTILE = rule("tc.rules", "hostile", {"egress": "WAN"})

with subtest("one list is cut off and another may only answer, with XDP and TCX"):
    start(MAPS + XDP_SCANNERS + XDP_HOSTILE + TC_HOSTILE + METRICS, TC_READY, base=NAMED)
    separated()
    for backend, name in [("xdp", "scanners"), ("xdp", "hostile"), ("tc", "hostile")]:
        for family in ["ipv4", "ipv6"]:
            assert metric("cidrwall_list_dropped_packets_total", backend=backend, list=name, family=family) > 0

with subtest("an address on both lists is cut off, whichever entry is narrower"):
    put("hostile", ["192.0.2.2/31", "2001:db8:1::2/127"])
    eventually(blocked, router, [ATTACKER, ATTACKER6])
    blocked(router, [PEER, PEER6])
    put("scanners", ["192.0.2.0/30", "2001:db8:1::/126"])
    put("hostile", SCANNERS)
    eventually(reaches, router, [PEER, PEER6])
    blocked(router, [ATTACKER, ATTACKER6])
    blocked(peer, ROUTER)
    put("scanners", SCANNERS)
    put("hostile", HOSTILE)
    eventually(separated)

with subtest("a restart that renumbers the lists leaks nothing"):
    peer.succeed(f"systemd-run --unit trying -p KillSignal=SIGINT $(command -v ping) -i0.01 {ROUTER}")
    # "hostile" alone, then behind "other-2" and "scanners" in the configuration, then with one.
    more = rule("xdp.rules", "other-2", WAN)
    for rules in [XDP_HOSTILE, more + XDP_SCANNERS + XDP_HOSTILE, XDP_SCANNERS + XDP_HOSTILE]:
        start(MAPS + rules + TC_HOSTILE, TC_READY, base=NAMED)
    peer.succeed("systemctl stop trying")
    summary = peer.wait_until_succeeds("journalctl -u trying -o cat | grep 'packets transmitted'", timeout=10)
    sent, received = [int(part.split()[0]) for part in summary.split(",")[:2]]
    assert sent > 100 and received == 0, summary
    separated()

with subtest("each network has its own lists"):
    put("other", [f"{CLIENT}/32", f"{CLIENT6}/128"])
    start(MAPS + XDP_HOSTILE + rule("xdp.rules", "other-2", {"ingress": "LAN"}), XDP_READY, base=NAMED)
    blocked(peer, ROUTER)
    blocked(client, ["10.0.0.1", "fd00::1"])
    reaches(attacker, ROUTER)
    cleanup()

with subtest("the same policy with nftables alone"):
    start(
        rule("rules.input", "scanners", WAN, 'connections = "new"')
        + rule("rules.input", "hostile", WAN)
        + rule("rules.output", "hostile", {"egress": "WAN"})
        + rule("rules.forward", "scanners", {"ingress": "WAN", "egress": "LAN"}, 'match = "source"\nconnections = "new"')
        + rule("rules.forward", "hostile", {"ingress": "WAN", "egress": "LAN"}, 'match = "source"')
        + rule("rules.forward", "hostile", {"ingress": "LAN", "egress": "WAN"}, 'match = "destination"'),
        NFT_READY,
        base=NAMED,
    )
    for machine in machines:
        machine.succeed("ip neigh flush all")
    separated()
    # Names may contain hyphens, which nft must accept.
    start(rule("rules.input", "other-2", {"ingress": "LAN"}), NFT_READY, base=NAMED)
    blocked(client, "10.0.0.1")
    reaches(peer, ROUTER)
    table = router.succeed("nft list table inet cidrwall")
    assert "hostile" not in table and "scanners" not in table, table
    router.succeed("nft list chain inet cidrwall other-2_source")
    cleanup()

with subtest("match picks the address that is looked up"):
    # Our own address: the destination of what arrives and the source of what leaves.
    put("other", [f"{ROUTER}/32"])
    start(rule("rules.input", "other-2", WAN, 'match = "destination"'), NFT_READY, base=NAMED)
    blocked(peer, ROUTER)
    reaches(peer, [ROUTER6, CLIENT])
    start(rule("rules.output", "other-2", {"egress": "WAN"}, 'match = "source"'), NFT_READY, base=NAMED)
    blocked(router, PEER)
    reaches(router, PEER6)
    reaches(client, PEER)
    # The defaults look at the other side.
    start(
        rule("rules.input", "other-2", WAN) + rule("rules.output", "other-2", {"egress": "WAN"}),
        NFT_READY,
        base=NAMED,
    )
    reaches(peer, ROUTER)
    reaches(router, PEER)
