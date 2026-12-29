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
list = "inbound"
ingress_zones = ["WAN"]
connections = "new"
udp = "track"
[[tc.rules]]
list = "outbound"
egress_zones = ["WAN"]
[[rules.input]]
list = "inbound"
ingress_zones = ["LAN"]
[runtime]
debounce_ms = 50
reconcile_secs = 2
[metrics]
listen = ["127.0.0.1:9737", "[::1]:9737", "198.18.9.1:9737"]
[status]
file = "/run/status.json"
interval_secs = 1
"""
INBOUND = [f"{ATTACKER}/32", f"{ATTACKER6}/128"]
lists(inbound=[f"{CLIENT}/32"] + INBOUND, outbound=[f"{PEER}/32", f"{PEER6}/128"])
start(CONFIG, TC_READY)


def status():
    return json.loads(router.succeed("cat /run/status.json"))


def path(backend):
    [entry] = [e for e in status()["enforcement"] if e["backend"] == backend]
    return entry


with subtest("every listed address serves metrics, including one that appears later"):
    for address in ["127.0.0.1:9737", "[::1]:9737"]:
        assert metric("cidrwall_build_info", address) == 1
    router.fail("curl -sf --max-time 2 http://198.18.9.1:9737/metrics")
    router.succeed("ip addr add 198.18.9.1/32 dev lo")
    router.wait_until_succeeds("curl -sf --max-time 2 http://198.18.9.1:9737/metrics", timeout=70)
    router.succeed("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9737/other | grep 404")

with subtest("traffic shows up in the right series"):
    reaches(router, ATTACKER, ["udp"])
    blocked(attacker, ROUTER)
    blocked(router, [PEER, PEER6])
    blocked(client, "10.0.0.1")
    for backend, name, ipv4 in [("xdp", "inbound", 2), ("tc", "outbound", 1)]:
        for unit in ["packets", "bytes"]:
            for verdict in ["drop", "pass"]:
                labels = dict(backend=backend, interface="eth1", family="ipv4", verdict=verdict)
                assert metric(f"cidrwall_{unit}_total", **labels) > 0, labels
            assert metric(f"cidrwall_list_dropped_{unit}_total", backend=backend, list=name, family="ipv4") > 0
        assert metric("cidrwall_loaded_entries", backend=backend, family="ipv4") == ipv4
        assert metric("cidrwall_source_cidrs", backend=backend, list=name) == ipv4 + 1
        assert metric("cidrwall_last_apply_ok", backend=backend) == 1
        assert metric("cidrwall_apply_failures_total", backend=backend) == 0
        assert metric("cidrwall_active_slot", backend=backend) in (0, 1)
        assert metric("cidrwall_last_apply_success_timestamp_seconds", backend=backend) > 1_600_000_000
    for unit in ["packets", "bytes"]:
        assert metric(f"cidrwall_list_dropped_{unit}_total", backend="nftables", list="inbound", family="ipv4") > 0
    assert metric("cidrwall_loaded_entries", backend="nftables", list="inbound", family="ipv4") > 0
    assert metric("cidrwall_last_apply_ok", backend="nftables", list="inbound") == 1
    assert "direction=" not in metrics()
    for event in ["created", "matched", "unmatched"]:
        assert metric("cidrwall_xdp_flow_events_total", event=event) > 0, event
    assert metric("cidrwall_xdp_flow_events_total", event="create_failed") == 0

with subtest("the status file mirrors the metrics"):
    time.sleep(1.5)
    current = status()
    assert current["version"] == 2 and current["counterErrors"] == [], current
    xdp = path("xdp")
    assert xdp["interfaces"] == ["eth1"] and xdp["ipv4Prefixes"] == 2, xdp
    [entry] = xdp["lists"]
    assert entry["name"] == "inbound" and entry["sourceCidrs"] == 3 and entry["dropped"]["packets"] > 0, entry
    assert xdp["lastApplyOk"] and xdp["dropped"]["packets"] > 0 and xdp["passed"]["packets"] > 0, xdp
    assert path("tc")["dropped"]["packets"] > 0
    nft = path("nftables")
    assert nft["interfaces"] == ["eth2"] and nft["passed"] is None, nft
    assert [entry["name"] for entry in nft["lists"]] == ["inbound"], nft

with subtest("the status file is rewritten every interval_secs"):
    first = current["updated"]
    router.wait_until_succeeds(f"test $(jq .updated /run/status.json) -ge {first + 3}", timeout=10)

with subtest("failures are reported"):
    before = metric("cidrwall_active_slot", backend="xdp")
    lists(inbound=["nonsense"], outbound=[f"{PEER}/32", f"{PEER6}/128"])
    router.wait_until_succeeds("curl -sf http://127.0.0.1:9737/metrics | grep 'last_apply_ok.*xdp.* 0$'", timeout=20)
    assert metric("cidrwall_apply_failures_total", backend="xdp") == 1
    assert metric("cidrwall_active_slot", backend="xdp") == before
    router.wait_until_succeeds("jq -e '.enforcement[] | select(.backend == \"xdp\") | .lastApplyOk == false' /run/status.json", timeout=10)
    lists(outbound=[f"{PEER}/32", f"{PEER6}/128"])
    router.wait_until_succeeds("curl -sf http://127.0.0.1:9737/metrics | grep 'last_apply_ok.*xdp.* 1$'", timeout=20)
    # Removing the pinned counters breaks scrapes of one backend only.
    router.succeed("mv /sys/fs/bpf/cidrwall-tc/COUNTERS /sys/fs/bpf/cidrwall-tc/HIDDEN")
    metrics()
    assert metric("cidrwall_scrape_errors_total", source="tc") > 0
    router.wait_until_succeeds("jq -e '.counterErrors == [\"tc\"]' /run/status.json", timeout=10)
    router.succeed("mv /sys/fs/bpf/cidrwall-tc/HIDDEN /sys/fs/bpf/cidrwall-tc/COUNTERS")
    # An interface that disappears makes reconciliation fail until it returns.
    assert metric("cidrwall_reconcile_failures_total") == 0
    router.succeed("ip link set eth1 down && ip link set eth1 name gone")
    router.wait_until_succeeds("curl -sf http://127.0.0.1:9737/metrics | grep 'reconcile_failures_total [1-9]'", timeout=20)
