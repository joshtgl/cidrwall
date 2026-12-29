boot()

RULE = '[[rules.input]]\nlist = "inbound"\ningress_zones = ["WAN"]\n'
OUT = '[[rules.output]]\nlist = "outbound"\negress_zones = ["WAN"]\n'
LISTS = '[lists]\ninbound = "/lists/inbound.txt"\noutbound = "/lists/outbound.txt"\n'
ZONES = '[files]\nzones = "/etc/zones.json"\n'
write("/lists/other-in.txt", f"{PEER}/32\n")
write("/lists/other-out.txt", f"{PEER}/32\n")

with subtest("zones come from the configuration or from a file in either form"):
    for zones in [
        {"WAN": ["eth1"], "LOCAL": {"interfaces": [], "local": True}},
        {"zones": [{"name": "WAN", "interfaces": ["eth1"]}, {"name": "HERE", "local": True}]},
    ]:
        write("/etc/zones.json", json.dumps(zones))
        start(RULE, NFT_READY, base=ZONES + LISTS)
        blocked(attacker, ROUTER)
        cleanup()
    refuse(RULE, "only one", base=ZONES + BASE)
    refuse(RULE.replace("WAN", "NOWHERE"), "unknown zone")

# Every override, as (flag, value). The configuration file says something else for each.
OVERRIDES = {
    "zones": "/etc/zones.json",
    "list": "inbound=/lists/other-in.txt,outbound=/lists/other-out.txt",
    "table": "from-override",
    "priority": "9",
    "debounce-ms": "10",
    "reconcile-secs": "1",
    "allow-flowtable-bypass": "true",
    "populate-batch-elements": "5",
    "metrics-listen": "127.0.0.1:9801,127.0.0.1:9802",
    "status-file": "/run/override.json",
}
write("/etc/zones.json", json.dumps({"WAN": ["eth1"]}))
# These inline zones do not name the WAN interface, so only the override protects it.
WRONG = LISTS + '[zones]\nWAN = ["eth2"]\n[runtime]\ndebounce_ms = 60000\nreconcile_secs = 3600\n'
router.succeed(
    "nft add table inet flows",
    "nft 'add flowtable inet flows fast { hook ingress priority 0; devices = { eth1 }; }'",
)


def check_overrides():
    table = router.succeed("nft list table inet from-override")
    assert "priority 9;" in table or "priority filter + 9;" in table, table
    for address in ["127.0.0.1:9801", "127.0.0.1:9802"]:
        assert metric("cidrwall_source_cidrs", address, list="inbound") == 1
    router.wait_until_succeeds("test -s /run/override.json", timeout=15)
    blocked(peer, ROUTER)
    blocked(router, PEER)
    reaches(attacker, ROUTER)
    # Reconciliation every second and a short debounce are both visible in time.
    router.succeed("nft delete table inet from-override")
    eventually(blocked, peer, ROUTER)
    write("/lists/other-in.txt", "")
    write("/lists/other-out.txt", "")
    eventually(reaches, peer, ROUTER)
    write("/lists/other-in.txt", f"{PEER}/32\n")
    write("/lists/other-out.txt", f"{PEER}/32\n")
    stop()
    router.succeed("nft delete table inet from-override", "rm /run/override.json")


with subtest("every setting has a flag"):
    flags = " ".join(f"--{name} {value}" for name, value in OVERRIDES.items())
    start(RULE + OUT, NFT_READY, base=WRONG, arguments=flags)
    check_overrides()

with subtest("every setting has an environment variable"):
    environment = [f"CIDRWALL_{name.upper().replace('-', '_')}={value}" for name, value in OVERRIDES.items()]
    start(RULE + OUT, NFT_READY, base=WRONG, environment=environment)
    check_overrides()
    write("/etc/elsewhere.toml", BASE + RULE)
    router.succeed("CIDRWALL_CONFIG=/etc/elsewhere.toml CIDRWALL_ALLOW_FLOWTABLE_BYPASS=true cidrwall --check")

with subtest("overrides are validated like the file"):
    for flag, message in [
        ("--populate-batch-elements 0", "populate_batch_elements must be non-zero"),
        ("--debounce-ms 0", "must be non-zero"),
        ("--reconcile-secs 0", "must be non-zero"),
        ("--table 'a b'", "invalid nftables table name"),
        ("--status-file relative", "status.file must be an absolute path"),
        ("--allow-flowtable-bypass false", "flowtable offload uses protected interface"),
    ]:
        refuse(RULE, message, arguments=flag)
    router.succeed("nft delete table inet flows")

with subtest("--check prints the resolved rules and changes nothing"):
    cleanup()
    write(
        "/etc/check.toml",
        BASE
        + '[[xdp.rules]]\nlist = "inbound"\ningress_zones = ["WAN"]\nconnections = "new"\nudp = "track"\n'
        + '[[tc.rules]]\nlist = "outbound"\negress_zones = ["LAN"]\n'
        + RULE.replace("WAN", "LAN"),
    )
    output = router.succeed("cidrwall --config /etc/check.toml --check")
    assert "xdp: list=inbound ingress=eth1 connections=new udp=track" in output, output
    assert "tc: list=outbound egress=eth2" in output, output
    assert "nftables: " in output and "eth2" in output, output
    router.fail("nft list table inet cidrwall")
    router.fail("test -e /sys/fs/bpf/cidrwall")
    router.fail("cidrwall --config /etc/check.toml --check --cleanup all")

with subtest("invalid configurations are refused at startup"):
    XDP = '[[xdp.rules]]\nlist = "inbound"\ningress_zones = ["WAN"]\n'
    for config, message in [
        ("", "at least one rule mapping is required"),
        (RULE + "[nftables]\nunknown = 1\n", "unknown"),
        (XDP + 'connections = "new"\n', "must set udp"),
        (XDP + 'udp = "track"\n', "udp is only valid"),
        (XDP + 'connections = "new"\nudp = "nftables"\n', "no nftables input or forward rule"),
        (OUT + 'connections = "new"\n', "needs an input or forward rule that matches the source"),
        ("[xdp]\nflow_timeout_secs = 0\n" + XDP, "flow_timeout_secs must be between"),
        (
            '[[rules.forward]]\nlist = "inbound"\ningress_zones = ["WAN"]\negress_zones = ["LAN"]\n',
            'forward rules must set match',
        ),
        (RULE.replace('ingress_zones = ["WAN"]', 'egress_zones = ["WAN"]'), "input rule cannot have egress_zones"),
    ]:
        refuse(config, message)
    refuse(RULE, "a rule uses list inbound, which [lists] does not define", base='[zones]\nWAN = ["eth1"]\n')
    refuse(RULE, "expected NAME=PATH", arguments="--list /lists/inbound.txt")
    refuse(RULE + '[lists]\n"Bad Name" = "/lists/inbound.txt"\n', "invalid list name", base='[zones]\nWAN = ["eth1"]\n')
    # Configurations written for earlier versions say what to do.
    refuse(RULE.replace("list =", "blocklist ="), "predates named lists")
    refuse(RULE, "predates named lists", base=BASE.replace("[lists]", "[files]"))
    refuse(RULE, "No such file", base=BASE.replace("/lists/inbound.txt", "/lists/missing.txt"))
