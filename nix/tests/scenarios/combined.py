boot()

WAN2 = BASE.replace('WAN = ["eth1"]', 'WAN = ["eth1", "eth3"]')
for machine, last in [(router, 1), (attacker, 2)]:
    interface = "eth3" if machine is router else "eth2"
    machine.succeed(
        f"ip addr flush dev {interface}",
        f"ip addr add 198.51.100.{last}/24 dev {interface}",
        f"ip link set {interface} up",
    )
    # Replies may legitimately arrive on the other WAN.
    machine.succeed("for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done")
attacker.wait_until_succeeds("ping -c1 -W1 198.51.100.1", timeout=20)

XDP = """
[xdp]
mode = "generic"
ipv4_max_entries = 1024
ipv6_max_entries = 1024
OVERLAP
[[xdp.rules]]
blocklist = "inbound"
ingress_zones = ["WAN"]
"""
TRACK = XDP + 'connections = "new"\nudp = "track"\n'
TC = """
[tc]
ipv4_max_entries = 1024
ipv6_max_entries = 1024
OVERLAP
[[tc.rules]]
blocklist = "outbound"
egress_zones = ["WAN"]
"""


def nft(chain, blocklist, zones, extra=""):
    return f'[[rules.{chain}]]\nblocklist = "{blocklist}"\n{zones}\n{extra}\n'


NFT_IN = nft("input", "inbound", 'ingress_zones = ["WAN"]')
NFT_OUT = nft("output", "outbound", 'egress_zones = ["WAN"]')


def plain(text):
    return text.replace("OVERLAP\n", "")


def overlap(text):
    return text.replace("OVERLAP", "allow_nftables_overlap = true")


with subtest("recommended setup: XDP for new inbound, TCX for outbound, a firewall behind them"):
    router.succeed(
        "nft add table inet fw",
        "nft 'add chain inet fw input { type filter hook input priority 0; policy drop; }'",
        "nft 'add chain inet fw forward { type filter hook forward priority 0; policy drop; }'",
        "nft add rule inet fw input ct state established,related accept",
        "nft add rule inet fw input iifname != eth1 accept",
        "nft add rule inet fw input udp dport 7000 accept",
        "nft add rule inet fw input meta l4proto ipv6-icmp accept",
        "nft add rule inet fw forward ct state established,related accept",
        "nft add rule inet fw forward iifname eth2 accept",
        "nft add table ip nat",
        "nft 'add chain ip nat post { type nat hook postrouting priority 100; }'",
        "nft add rule ip nat post oifname eth1 masquerade",
    )
    lists(outbound=[f"{PEER}/32"])
    start(plain(TRACK + TC), TC_READY)
    for source in [router, client]:
        reaches(source, ATTACKER)
        blocked(source, PEER)
    # The exposed service is open to the world except listed addresses.
    blocked(attacker, ROUTER)
    lists(outbound=[])
    eventually(reaches, peer, ROUTER, ["udp"])
    blocked(peer, ROUTER, ["tcp"])
    blocked(peer, CLIENT)
    router.succeed("nft delete table inet fw; nft delete table ip nat")
    lists()
    cleanup()

with subtest("every WAN interface is filtered, and replies may use another one"):
    lists(inbound=[f"{ATTACKER}/32", "198.51.100.2/32", f"{ATTACKER6}/128"])
    start(plain(TRACK), XDP_READY, base=WAN2)
    for target in [ATTACKER, "198.51.100.2"]:
        reaches(router, target)
        reaches(client, target)
    blocked(attacker, ROUTER)
    blocked(attacker, "198.51.100.1")
    # Send out of eth1 to the address behind eth3; the reply comes back on eth3.
    router.succeed(f"ip route replace 198.51.100.2/32 via {ATTACKER} dev eth1 src 198.51.100.1")
    reaches(router, "198.51.100.2", ["udp", "tcp"])
    router.succeed("ip route del 198.51.100.2/32")
    lists()
    cleanup()

with subtest("overlapping backends are refused unless allowed"):
    refuse(plain(XDP) + NFT_IN, "xdp.allow_nftables_overlap = true")
    refuse(plain(TC) + NFT_OUT, "tc.allow_nftables_overlap = true")
    refuse(overlap(TRACK) + NFT_IN, 'set connections = "new" on both')
    start(overlap(XDP + TC) + NFT_IN + NFT_OUT, TC_READY)
    cut_off()
    cleanup()

with subtest("all three backends enforce and reload independently"):
    lan = nft("forward", "inbound", 'ingress_zones = ["LAN"]\negress_zones = ["WAN"]')
    lists(inbound=[f"{CLIENT}/32", f"{ATTACKER}/32"], outbound=[f"{PEER}/32"])
    start(plain(XDP + TC) + lan + METRICS + "[runtime]\ndebounce_ms = 50\n", TC_READY)
    blocked(attacker, ROUTER)
    blocked(router, PEER)
    blocked(client, PEER)
    for backend in ["xdp", "nftables"]:
        assert metric("cidrwall_last_apply_ok", backend=backend, direction="inbound") == 1
    # One update reaches both backends that use the inbound list, and leaves outbound alone.
    lists(inbound=[], outbound=[f"{PEER}/32"])
    eventually(reaches, attacker, ROUTER)
    eventually(reaches, client, ATTACKER)
    blocked(router, PEER)
