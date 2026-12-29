# Helpers shared by every scenario; default.nix puts this in front of each script.
import json
import shlex
import time

ATTACKER, ATTACKER6 = "192.0.2.2", "2001:db8:1::2"
PEER, PEER6 = "192.0.2.3", "2001:db8:1::3"
ROUTER, ROUTER6 = "192.0.2.1", "2001:db8:1::1"
CLIENT, CLIENT6 = "10.0.0.2", "fd00::2"

NFT_READY = "activated blocklist generations: reason=startup"
XDP_READY = "activated XDP blocklist: reason=startup"
TC_READY = "attached TCX:"

BASE = """
[files]
inbound = "/lists/inbound.txt"
outbound = "/lists/outbound.txt"
[zones]
WAN = ["eth1"]
LAN = ["eth2"]
LOCAL = { interfaces = [], local = true }
"""


def boot():
    start_all()
    for machine in machines:
        machine.wait_for_unit("multi-user.target")
        machine.wait_for_unit("echo.service")
        machine.wait_for_open_port(7000)
    # Prove the topology before any filter exists, so later failures mean filtering.
    for source, targets in [
        (router, [ATTACKER, ATTACKER6, PEER, PEER6, CLIENT, CLIENT6]),
        (attacker, [ROUTER, ROUTER6, CLIENT, CLIENT6]),
        (peer, [ROUTER, ROUTER6, CLIENT, CLIENT6]),
        (client, [ATTACKER, ATTACKER6, PEER, PEER6]),
    ]:
        for target in targets:
            source.wait_until_succeeds(f"ping -c1 -W1 {target}", timeout=30)
    lists()


def write(path, text):
    """Replace a file on the router the way Blockmerge does: write aside, then rename."""
    router.succeed(
        f"mkdir -p $(dirname {path}); printf %s {shlex.quote(text)} > {path}.tmp && mv {path}.tmp {path}"
    )


def lists(inbound=(f"{ATTACKER}/32", f"{ATTACKER6}/128"), outbound=(f"{ATTACKER}/32", f"{ATTACKER6}/128")):
    for name, entries in [("inbound", inbound), ("outbound", outbound)]:
        write(f"/lists/{name}.txt", "".join(f"{entry}\n" for entry in entries))


def log():
    return router.succeed("journalctl -o cat _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID cw)")


def wait_log(text, timeout=60):
    router.wait_until_succeeds(
        "journalctl -o cat _SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID cw)"
        f" | grep -F {shlex.quote(text)}",
        timeout=timeout,
    )


def start(config, ready, base=BASE, arguments="", environment=(), binary="cidrwall"):
    stop()
    write("/etc/cw.toml", base + config)
    settings = " ".join(f"-E {shlex.quote(value)}" for value in environment)
    router.succeed(
        f"systemd-run --unit cw {settings} $(command -v {binary}) --config /etc/cw.toml {arguments}"
    )
    wait_log(ready)


def stop():
    """Orderly shutdown; the daemon must not report failure."""
    if router.execute("systemctl is-active cw")[0] == 0:
        router.succeed("systemctl stop cw")
        router.fail("systemctl is-failed cw")
    router.execute("systemctl reset-failed cw")


def refuse(config, message, base=BASE, arguments=""):
    """cidrwall must exit with an error that contains the message."""
    stop()
    write("/etc/cw.toml", base + config)
    status, output = router.execute(f"timeout 30 cidrwall --config /etc/cw.toml {arguments} 2>&1")
    assert status not in (0, 124), f"expected a refusal, got status {status}: {output}"
    assert message in output, f"{message!r} not in: {output}"


def cleanup(target="all"):
    stop()
    return router.execute(f"cidrwall --config /etc/cw.toml --cleanup {target} 2>&1")


EVERY = ("tcp", "udp", "ping")


def answering(source, targets, how):
    """Which (address, kind) pairs answer the source."""
    addresses = [targets] if isinstance(targets, str) else targets
    wanted = [f"{kind},{address},7000" for address in addresses for kind in how]
    return wanted, json.loads(source.succeed(f"probe {' '.join(wanted)}"))


def reaches(source, targets, how=EVERY):
    wanted, found = answering(source, targets, how)
    assert found == wanted, f"{source.name} got no answer from {set(wanted) - set(found)}"


def blocked(source, targets, how=EVERY):
    _, found = answering(source, targets, how)
    assert not found, f"{source.name} should not have reached {found}"


def one_way():
    """The attacker answers our side but opens nothing; the peer is unaffected."""
    # Addresses must also resolve from scratch, not only from entries cached beforehand.
    for machine in [router, attacker]:
        machine.succeed("ip neigh flush all")
    for source in [router, client]:
        reaches(source, [ATTACKER, ATTACKER6, PEER, PEER6])
    blocked(attacker, [ROUTER, ROUTER6, CLIENT, CLIENT6])
    reaches(peer, [ROUTER, ROUTER6, CLIENT, CLIENT6])


def cut_off():
    """Nothing gets through between the attacker and our side, in either direction."""
    for source in [router, client]:
        blocked(source, [ATTACKER, ATTACKER6])
        reaches(source, [PEER, PEER6])
    blocked(attacker, [ROUTER, ROUTER6, CLIENT, CLIENT6])
    reaches(peer, [ROUTER, ROUTER6, CLIENT, CLIENT6])


def eventually(check, *arguments, timeout=20):
    """Retry a check such as `reaches` until it holds."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return check(*arguments)
        except AssertionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.3)


def metrics(address="127.0.0.1:9737"):
    return router.succeed(f"curl -sf http://{address}/metrics")


def metric(name, address="127.0.0.1:9737", **labels):
    """Value of the series with all of these labels; fails unless exactly one matches."""
    found = []
    for line in metrics(address).splitlines():
        if line.startswith("#"):
            continue
        series, value = line.rsplit(" ", 1)
        if series.split("{")[0] == name and all(f'{key}="{want}"' in series for key, want in labels.items()):
            found.append(int(value))
    assert len(found) == 1, f"{name} {labels}: {found}"
    return found[0]


METRICS = """
[metrics]
listen = "127.0.0.1:9737"
"""


def hardware_flowtable(rules, override, message, ready):
    """Rules on an interface with an offloaded flowtable need the override to start."""
    router.succeed("modprobe netdevsim", "echo '1 1' > /sys/bus/netdevsim/new_device", "udevadm settle")
    device = router.succeed("ls /sys/bus/netdevsim/devices/netdevsim1/net").strip()
    router.succeed(f"ip link set {device} down", f"ip link set {device} name nsim0", "ip link set nsim0 up")
    router.succeed("ethtool -K nsim0 hw-tc-offload on", "nft add table inet flows")
    status, output = router.execute(
        "nft 'add flowtable inet flows fast { hook ingress priority 0; devices = { nsim0 }; flags offload; }' 2>&1"
    )
    base = BASE.replace('WAN = ["eth1"]', 'WAN = ["eth1", "nsim0"]')
    if status == 0:
        refuse(rules(), message, base=base)
        cleanup()
        start(rules(override), ready, base=base)
        blocked(attacker, ROUTER)
        cleanup()
    else:
        # netdevsim gained this after Linux 6.18; the `latest` variant must not skip it.
        kernel = router.succeed("uname -r").strip()
        assert int(kernel.split(".")[0]) < 7, output
        print(f"SKIPPED: netdevsim on {kernel} has no flowtable offload")
    router.succeed("nft delete table inet flows", "echo 1 > /sys/bus/netdevsim/del_device")
