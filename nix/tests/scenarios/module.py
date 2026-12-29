start_all()
for machine in machines:
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_open_port(7000)


def ready():
    router.wait_for_unit("cidrwall.service")
    router.wait_until_succeeds("journalctl -b -u cidrwall -o cat | grep -F 'attached TCX: interface=eth1'", timeout=60)


def enforces():
    for source in [router, client]:
        eventually(reaches, source, ATTACKER)
        blocked(source, PEER)
    blocked(attacker, [ROUTER, ROUTER6, CLIENT, CLIENT6])


def show(name):
    return router.succeed(f"systemctl show -P {name} cidrwall").strip()


with subtest("the service enforces both lists behind a stateful firewall"):
    ready()
    enforces()

with subtest("the exposed UDP service is open to unlisted hosts only"):
    lists_dir = "/var/lib/producer"
    router.succeed(f"printf '' > {lists_dir}/new && mv {lists_dir}/new {lists_dir}/outbound.txt")
    eventually(reaches, peer, [ROUTER, ROUTER6], ["udp"])
    blocked(peer, [ROUTER, ROUTER6], ["tcp"])
    blocked(attacker, [ROUTER, ROUTER6], ["udp"])

with subtest("module options reach the unit"):
    assert "cidrwall-chosen-package" in show("ExecStart")
    assert "--check" in show("ExecStartPre")
    assert "producer.service" in show("After") and "producer.service" in show("Wants")
    assert "/var/lib/producer" in show("ReadOnlyPaths")
    capabilities = show("CapabilityBoundingSet")
    assert "cap_bpf" in capabilities and "cap_net_admin" in capabilities, capabilities
    assert metric("cidrwall_build_info") == 1
    router.wait_until_succeeds("jq -e '.enforcement | length == 2' /run/cidrwall/status.json", timeout=15)
    # Status tools are unprivileged.
    router.succeed("setpriv --reuid 65534 --clear-groups cat /run/cidrwall/status.json")

with subtest("a crash is recovered without a gap in enforcement"):
    router.succeed("systemctl kill -s KILL cidrwall")
    blocked(attacker, ROUTER)
    router.wait_until_succeeds("test $(systemctl show -P NRestarts cidrwall) -ge 1", timeout=20)
    ready()
    blocked(attacker, ROUTER)

with subtest("enforcement returns after a reboot"):
    router.shutdown()
    router.start()
    ready()
    enforces()

with subtest("nftables alone runs with fewer capabilities"):
    router.succeed("mkdir -p /var/lib/status")
    router.succeed("systemctl stop cidrwall; rm -rf /sys/fs/bpf/cidrwall /sys/fs/bpf/cidrwall-tc")
    router.succeed("/run/booted-system/specialisation/nftables-only/bin/switch-to-configuration test")
    router.wait_until_succeeds(
        "journalctl -b -u cidrwall -o cat | grep -F 'activated blocklist generations: reason=startup'", timeout=60
    )
    capabilities = show("CapabilityBoundingSet")
    assert capabilities == "cap_net_admin", capabilities
    assert "AF_INET" not in show("RestrictAddressFamilies").split()
    router.wait_until_succeeds("test -s /var/lib/status/cidrwall.json", timeout=15)
    reaches(router, ATTACKER)
    reaches(client, ATTACKER)
    blocked(attacker, ROUTER)
