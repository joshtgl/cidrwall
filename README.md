# cidrwall

`cidrwall` watches files of IPv4 and IPv6 CIDRs, such as those Blockmerge writes, and enforces them with
nftables, XDP, TCX, or a combination. Each file is a named list, and rules say what a list is for: which
interfaces it applies to, and whether it cuts addresses off or only stops the connections they start.
nftables rules can cover input, forward, and output traffic. XDP drops packets by source address at
ingress; TCX drops packets by destination address on selected egress interfaces. The daemon never invokes
the `nft` or `tc` executable.

Each backend stages updates independently and activates them atomically. nftables uses unreferenced
generation sets; XDP and TCX use independent pairs of pinned LPM-trie slots and switch a control-map
selector only after the inactive slot is complete. A parse, capacity, or kernel error leaves that
backend's active generation unchanged and does not prevent another backend from accepting a valid
reload.

The nftables table contains separate IPv4 and IPv6 interval sets for each list and base chains for input,
forward, and output. XDP and TCX use separate pinned state beneath
`/sys/fs/bpf/cidrwall` and `/sys/fs/bpf/cidrwall-tc` by default. Normal SIGINT/SIGTERM shutdown
preserves every backend unless cleanup is explicitly enabled.

## Configuration

Start with [config/cidrwall.toml](config/cidrwall.toml). Coming from an earlier version, see
[Upgrading](#upgrading). Lists and zones get names of your choice, which rules then use:

```toml
[lists]
hostile = "/data/hostile.txt"
scanners = "/data/scanners.txt"

[zones]
WAN = ["eth0"]
LOCAL = { interfaces = [], local = true }
LAN = ["eth1"]

[[xdp.rules]]                          # no contact at all
list = "hostile"
ingress_zones = ["WAN"]

[[tc.rules]]
list = "hostile"
egress_zones = ["WAN"]

[[rules.input]]                        # may answer us, but not start anything
list = "scanners"
ingress_zones = ["WAN"]
connections = "new"

[[rules.forward]]                      # the same for hosts behind this one
list = "scanners"
match = "source"
ingress_zones = ["WAN"]
egress_zones = ["LAN"]
connections = "new"
```

### Which backend should I use?

Start with nftables. It works on every kind of interface and uses the kernel's own connection tracking. XDP
drops packets earlier and for less CPU time, which matters under floods but is hard to notice with
ordinary internet scanning.

| You want to | Use |
| --- | --- |
| Stop listed addresses from starting connections | nftables with `connections = "new"` |
| Cut listed addresses off completely | XDP for what they send, TC for what is sent to them |
| Stop new connections under heavy scanning or floods | XDP with `connections = "new"` and `udp = "track"` |
| The same, but on Linux before 6.6 or with real connection tracking for UDP | XDP with `udp = "nftables"` and matching nftables rules |
| Filter WireGuard, PPP or TUN interfaces | nftables; XDP and TC refuse them |

With `connections = "new"`, XDP only approximates connection tracking and needs a stateful firewall behind
it; see [New connections only](#new-connections-only). Cutting addresses off completely has no such limits.

After moving a list from XDP to nftables, run `--cleanup xdp` if no XDP rules are left. Otherwise the old
rules stay in the kernel.

### Lists

A list name has 1 to 32 of the characters `a-z 0-9 _ -` and starts with a letter. `--list NAME=PATH`
(repeatable) or `CIDRWALL_LIST` (comma-separated) adds a list or overrides its path.

| Rule | Address looked up |
| --- | --- |
| `[[xdp.rules]]` | source |
| `[[tc.rules]]` | destination |
| `[[rules.input]]` | source, or as set with `match` |
| `[[rules.output]]` | destination, or as set with `match` |
| `[[rules.forward]]` | must be set with `match` |

`match` is `"source"` or `"destination"`:

```toml
[[rules.forward]]
list = "hostile"
match = "source"
ingress_zones = ["WAN"]
egress_zones = ["LAN"]
```

An interface can have rules for several lists. If an address is on more than one of them, the strictest
rule decides. XDP and TCX can each use up to 8 lists; nftables has no limit.

XDP and TCX each keep all their lists in one map, so a packet needs one lookup however many lists there
are. In return, a list file that cannot be read holds back updates to every list of that backend until
it is fixed. The lists loaded before stay in force, and the log names the file. In nftables each list
updates on its own.

### Zones

Zones can be defined in the configuration as above. Alternatively, omit `[zones]` and set `zones = "/data/zones.json"` in `[files]` (or pass
`--zones`/`CIDRWALL_ZONES`). [config/zones.example.json](config/zones.example.json) accepts either
the shown map or `{ "zones": [{ "name": "WAN", "interfaces": ["eth0"] }] }`. Inline and file
definitions are mutually exclusive; an explicit CLI/environment zones path selects the file.
Zone alternatives are expanded as separate nftables rules (OR); ingress and egress constraints in
one forward mapping are paired as a cross product (AND).

### New connections only

By default a rule drops every packet from a listed address, including replies to connections your own
network opened. For a list of addresses that *start* attacks, you usually want to stop only new
incoming connections. Set `connections = "new"` on the rule for that. It is
valid on XDP, `input` and `forward` rules that match the source:

```toml
[[xdp.rules]]
list = "scanners"
ingress_zones = ["WAN"]
connections = "new"                    # "all" (default) or "new"
udp = "track"                          # "track" or "nftables"; required with "new"
```

nftables works on its own as well. The kernel's connection tracking then decides every protocol, so
there is no `udp` setting:

```toml
[[rules.input]]
list = "scanners"
ingress_zones = ["WAN"]
connections = "new"

[[rules.forward]]
list = "scanners"
match = "source"
ingress_zones = ["WAN"]
egress_zones = ["LAN"]
connections = "new"
```

XDP runs before connection tracking, so it judges packets from listed addresses itself:

| Packet from a listed address | XDP with `connections = "new"` |
| --- | --- |
| TCP with SYN and without ACK | drop |
| Other TCP | pass |
| ICMP echo, timestamp, information and address mask request; ICMPv6 echo request and node information query | drop |
| Other ICMP and ICMPv6 | pass |
| Fragment after the first | pass; useless without the first, which is judged |
| Truncated or unreadable transport header | drop |
| UDP, and other protocols such as GRE and ESP | `track`: pass if it answers a recent outgoing flow, else drop. `nftables`: pass |

**A stateful firewall must sit behind it.** "Pass" only means that XDP takes no action. The host's own
firewall must drop unsolicited WAN traffic, on both `input` and `forward`. cidrwall's nftables rules
cover listed addresses only and do not replace it. A minimal example:

```text
chain input {
  type filter hook input priority filter; policy drop;
  ct state established,related accept
  iifname { "lo", "eth1" } accept
  meta l4proto ipv6-icmp accept
  udp dport 51820 accept               # a service you expose
}
chain forward {
  type filter hook forward priority filter; policy drop;
  ct state established,related accept
  iifname "eth1" accept
}
```

**`udp = "track"`** records outgoing flows to listed addresses with a small TCX program on the same
interfaces, which never drops anything. It needs Linux 6.6 or newer. Its settings are in `[xdp]`:

```toml
flow_max_entries = 65536               # the least recently used flow is evicted when full
flow_timeout_secs = 180                # idle time after which a flow is forgotten
flow_unreplied_timeout_secs = 30       # the same while it has had no answer, if shorter
allow_hardware_flowtable_bypass = false
```

- If a flow's state is lost, its replies are dropped until our side sends another packet. This happens
  after eviction, after the idle timeout, or when an address is listed in the middle of a flow.
- Traffic must leave through an interface with a `track` rule. Replies may arrive on another one.
- Hardware-offloaded flowtables hide outgoing packets from the tracker, so they are rejected unless
  `allow_hardware_flowtable_bypass = true`.
- Changing `flow_max_entries` or another map capacity requires `--cleanup xdp` first.

- One table serves every interface. `cidrwall_xdp_flows` close to `cidrwall_xdp_flow_capacity` means that
  flows still in use are being evicted; see [Metrics](#metrics).

**`udp = "nftables"`** leaves UDP to connection tracking. Each interface also needs an nftables rule
for the same list with `connections = "new"`, normally one for `input` and one for `forward`. That loads the
list twice, but keeps no state of its own. TCP and ICMP are still decided in XDP.

**Compared with conntrack**, which the nftables rules use, XDP lets more through:

- TCP other than SYN, ICMP answers and ICMP errors pass even if they belong to no connection.
- A TCP connection that both sides open at once (hole punching) fails, because a SYN is always dropped.
- Conntrack helpers do not apply, so active FTP from a listed server fails.
- When an address is listed in the middle of a UDP flow, XDP drops its packets until our side sends one.

`tests/netns/parity.rs` sends the same packets through both and fails on any other difference.

In both backends, `"new"` leaves connections alone that a listed address opened before it was listed. Use
`"all"` to cut those off.

With nftables, software flowtables carry only established connections, so
`allow_flowtable_bypass = true` is safe for `"new"` rules. It is not safe for any other rule.

### XDP

XDP rules live in their own section:

```toml
[xdp]
mode = "auto"                       # auto, native, or generic
pin_path = "/sys/fs/bpf/cidrwall"
ipv4_max_entries = 5000000
ipv6_max_entries = 5000000
cleanup_on_exit = false

[[xdp.rules]]
list = "scanners"
ingress_zones = ["WAN"]
```

`auto` tries native/driver XDP first and falls back to generic/SKB XDP only when native mode is not
supported. Missing interfaces fail startup, and so do interfaces whose packets have no Ethernet header,
such as WireGuard, PPP and TUN: XDP and TC rules would let everything pass there. Use nftables rules for
them. XDP on the Ethernet interface beneath a PPPoE connection does not see into it either.

XDP and TC look behind up to two VLAN tags and drop frames with more, whoever sent them, because a listed
address could hide there. Such frames are rare outside carrier networks, but a Linux bridge that carries them
should not have XDP or TC rules on its ports. They count as `family="other"`, `verdict="drop"` in
`cidrwall_packets_total`. A tag that the network card has already removed does not count.

cidrwall will not replace a foreign XDP program, and
requires a kernel with pinnable BPF links so attachments survive daemon restarts. On startup,
cidrwall atomically swaps its current program onto existing links, so upgrades take effect without
a gap in enforcement. A link keeps the mode it was created with; run `--cleanup xdp` after changing
`mode` to re-create the links. Two configured
LPM tries exist per address family, so capacity should account for both slots. The default is five
million prefixes per map and can be reduced for smaller systems.

The same list may not be matched by source on the same interface in both an XDP and an nftables rule by
default, because that commonly indicates accidental duplicate policy. Set
`xdp.allow_nftables_overlap = true` when the overlap is intentional. The overlap that
`udp = "nftables"` requires is always allowed. Other lists, other interfaces, and rules that match the
destination are not affected.

### TCX

TCX rules apply equally to locally generated and forwarded IP traffic leaving the selected interfaces:

```toml
[tc]
pin_path = "/sys/fs/bpf/cidrwall-tc"
ipv4_max_entries = 5000000
ipv6_max_entries = 5000000
attach_order = "first"                 # first or last
allow_nftables_overlap = false
allow_hardware_flowtable_bypass = false
cleanup_on_exit = false

[[tc.rules]]
list = "hostile"
egress_zones = ["WAN"]
```

TC requires Linux 6.6 or newer and uses TCX links directly; it does not create or own a `clsact`
qdisc. Links and maps are pinned independently beneath `tc.pin_path`. `first` evaluates cidrwall
before other TCX programs while allowing accepted packets to continue to them. `last` allows earlier
programs to redirect or terminate processing first.

Software nftables flowtables are compatible with TCX egress. Hardware-offloaded flowtables using a
TC-protected interface are rejected because they can bypass TCX, unless
`allow_hardware_flowtable_bypass = true` is explicitly set. Detecting hardware flowtables requires a
build with `native-netlink`; without it, the same override is required to start TC.

The same list may not also be matched by destination on the same interface in nftables by default. Set
`tc.allow_nftables_overlap = true` when duplicate enforcement is intentional.

### Validation, files and activation

Unknown zones, interface-less non-local zones, local zones in forward rules, and chain-inappropriate
fields are rejected before netlink is opened. Flowtables are queried directly over netlink. If one
contains any protected interface, startup/reconciliation fails unless
`allow_flowtable_bypass = true` is explicitly set.

Every list that a rule uses must be defined, and its file must exist when it is loaded. A list that no
rule uses is not loaded or watched, and its file need not exist. An empty file is valid and blocks
nothing.

All file paths, table settings, timing settings, and the flowtable override have CLI flags and
`CIDRWALL_*` environment overrides. Use `cidrwall --help` for their exact names. Validate and show
the expanded mappings without changing the firewall:

```console
cidrwall --config ./config/cidrwall.toml --check
```

List files can come from any producer:

```text
# generated 2026-08-18T12:00:00Z
192.0.2.0/24
2001:db8::/32
```

Blank lines and comments are ignored. Any other line must be a normalized CIDR. cidrwall requires
Blockmerge's canonical ordering: numerically ordered, disjoint IPv4 entries followed by numerically
ordered, disjoint IPv6 entries. Duplicates, overlaps, host bits, and IPv4 entries after IPv6 are
rejected. Adjacent CIDRs are coalesced into one nftables interval while streaming.

`populate_batch_elements` bounds the number of nftables interval-boundary elements held in each
population transaction (default `2000`). `batch_page_bytes` controls the page size within that
bounded transaction (default `131072`). Each list is staged, health-checked, atomically
activated, and cleaned up before replacement of the next one begins. This temporarily
retains the old and new generations of one list at a time. Userspace memory is bounded
by the configured population size instead of the complete list.

If the configured table exists without a layout marker that cidrwall recognizes, cidrwall exits without
modifying it; remove that table explicitly before starting.

Every staged generation is checked with the same set-presence and logical-element-count checks
used by periodic reconciliation before its rules are activated. A rejected reload retains the
known-good active generation. If startup cannot stage, verify, and activate every list,
cidrwall exits nonzero instead of running without a tracked active generation; any pre-existing
nftables table remains preserved for inspection.

Set `cleanup_on_exit = true` independently in `[nftables]`, `[xdp]`, and `[tc]` to remove that
backend's owned kernel state after SIGINT/SIGTERM or another orderly return. All three options
default to false.
For one-shot administrative cleanup, use:

```console
cidrwall --config ./config/cidrwall.toml --cleanup xdp
cidrwall --config ./config/cidrwall.toml --cleanup tc
cidrwall --config ./config/cidrwall.toml --cleanup nftables
cidrwall --config ./config/cidrwall.toml --cleanup all
```

Cleanup verifies cidrwall's layout marker before removing state; it does not remove unrecognized
tables or pinned maps.

### Upgrading

Versions up to 0.1.3 had exactly two lists, `inbound` and `outbound`. Their configurations are refused and
need these changes, together with the upgrade:

| Before | Now |
| --- | --- |
| `[files]` `inbound = "…"`, `outbound = "…"` | `[lists]` with the same two lines; `zones` stays in `[files]` |
| `blocklist = "inbound"` | `list = "inbound"` |
| `[[rules.forward]]` with `blocklist = "inbound"` | also `match = "source"` |
| `[[rules.forward]]` with `blocklist = "outbound"` | also `match = "destination"` |
| `populate_batch_elements` in `[xdp]` or `[tc]` | remove it; it only remains in `[nftables]` |
| `--inbound PATH`, `CIDRWALL_INBOUND` | `--list inbound=PATH`, `CIDRWALL_LIST=inbound=PATH` |
| `--outbound PATH`, `CIDRWALL_OUTBOUND` | `--list outbound=PATH`, `CIDRWALL_LIST=outbound=PATH` |
| Metric label `direction` | removed, or `list`; see [Metrics](#metrics) |
| nftables drops in `cidrwall_packets_total` | `cidrwall_list_dropped_packets_total` |
| Status file `version` 1 | `version` 2; see [Status file](#status-file) |
| Container images with a configuration in `/etc/cidrwall` | mount your own; see [Container](#container) |
| XDP or TC rules on WireGuard, PPP or TUN interfaces, where they had no effect | refused; use nftables rules |
| Frames with more than two VLAN tags passed XDP and TC | dropped; see [XDP](#xdp) |

Check the new configuration with `--check` first. While a configuration is refused, the rules already in
the kernel stay in force, but lists no longer update and nothing is enforced after a reboot. The new
version takes over the state of the old one without a gap. nftables drop counters start again from zero.

## Metrics

cidrwall can serve Prometheus metrics at `/metrics`. The listener is disabled by default; enable it
with `[metrics] listen = "127.0.0.1:9737"` or `--metrics-listen` / `CIDRWALL_METRICS_LISTEN`.
`listen` also accepts a list such as `["127.0.0.1:9737", "[::1]:9737"]`; the flag can be repeated
and both the flag and the environment variable accept comma-separated addresses. IPv6 addresses are
bracketed, and `[::]:9737` listens dual-stack unless `net.ipv6.bindv6only` is set. The endpoint has
no authentication, so keep it on loopback unless a firewall restricts who can reach it.

A listen address that cannot be bound never stops cidrwall from enforcing its lists. Each address
is bound on its own thread and retried in the background, backing off from one second to one minute,
so an address assigned after startup is picked up once it appears. The first failure, and any
change in the error, is logged as a warning.
Packet counters are read from the kernel when a scrape arrives.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `cidrwall_packets_total`, `cidrwall_bytes_total` | `backend`, `interface`, `family`, `verdict` | Traffic evaluated by XDP or TC |
| `cidrwall_list_dropped_packets_total`, `cidrwall_list_dropped_bytes_total` | `backend`, `list`, `family` | Traffic dropped because of a list |
| `cidrwall_xdp_flow_events_total` | `event` | `udp = "track"` activity: `created`, `create_failed`, `matched` (replies passed) and `unmatched` (dropped) |
| `cidrwall_xdp_flows` | | Tracked flows that had not expired at the last reconciliation |
| `cidrwall_xdp_flow_capacity` | | `flow_max_entries`, the number of flows the table holds |
| `cidrwall_loaded_entries` | `backend`, `family`, `list`\* | nftables interval elements or eBPF LPM prefixes in the active generation |
| `cidrwall_source_cidrs` | `backend`, `list` | CIDRs read from the list's file for the active generation |
| `cidrwall_active_slot` | `backend` | Active A/B map slot (XDP and TC only) |
| `cidrwall_last_apply_success_timestamp_seconds` | `backend`, `list`\* | Unix time of the last successful apply |
| `cidrwall_last_apply_ok` | `backend`, `list`\* | `1` when the most recent apply succeeded |
| `cidrwall_apply_failures_total` | `backend`, `list`\* | Rejected reloads; the previous generation stayed active |
| `cidrwall_reconcile_failures_total` | | Periodic reconciliations that reported an error |
| `cidrwall_scrape_errors_total` | `source` | Scrapes that could not read a backend's kernel counters |
| `cidrwall_build_info` | `version` | Always `1` |

\* Only for nftables. XDP and TC load all their lists together.

XDP and TC count `drop` and `pass` per attached interface; `family="other"` covers non-IP and
truncated frames and those with too many VLAN tags, and `interface=""` collects packets from an interface without its own counter
entry. Their counters live in pinned per-CPU maps, so they survive daemon restarts until
`--cleanup` removes the pins. Only their counters per list start again from zero with the daemon. A
packet from an address on several lists counts for one of them: the first, alphabetically, whose rule
decided. nftables counts drops only, through named counter objects (`hostile_source_ipv4_drops`, …) that
keep their values across reloads.

## Status file

For local readers such as health checks, cidrwall can also write its state as JSON, with no
listener: `[status] file = "/run/cidrwall/status.json"` (or `--status-file` /
`CIDRWALL_STATUS_FILE`). It is replaced atomically every `interval_secs` (default 5), so a reader
can tell a stuck daemon by `updated`. The NixOS module creates `/run/cidrwall` for a file there.

```json
{
  "version": 2,
  "updated": 1795131877,
  "enforcement": [
    {
      "backend": "xdp",
      "interfaces": ["wan0"],
      "ipv4Prefixes": 3479555,
      "ipv6Prefixes": 37676,
      "activeSlot": 1,
      "lastSuccess": 1795131837,
      "lastApplyOk": true,
      "applyFailures": 0,
      "dropped": { "packets": 1204, "bytes": 72240 },
      "passed": { "packets": 9921340, "bytes": 8120339120 },
      "lists": [
        {
          "name": "scanners",
          "sourceCidrs": 3517231,
          "lastSuccess": 1795131837,
          "lastApplyOk": true,
          "dropped": { "packets": 1204, "bytes": 72240 }
        }
      ]
    }
  ],
  "reconcileFailures": 0,
  "counterErrors": []
}
```

There is one `enforcement` entry per backend, with the same values as the metrics of that name; packet
counters are summed over interfaces and families. `lastSuccess` is the oldest of its lists' values, and
`lastApplyOk` is false until every list has been applied. `passed` is null for nftables, which counts
drops only. `counterErrors` names
the backends whose counters could not be read for this snapshot. `version` changes only when a
field changes meaning or goes away.

## Container

The images contain no active configuration, because only you know which interface is which. Without one,
cidrwall exits with an error. Mount yours at `/etc/cidrwall/cidrwall.toml` or name it with `--config`. To start from
the sample:

```console
docker run --rm --entrypoint cat cidrwall:debian /usr/share/cidrwall/cidrwall.toml > cidrwall.toml
```

The container needs the host network namespace and `CAP_NET_ADMIN`. An nftables-only configuration
needs nothing else. Mount the directory with the list files read-only so inotify can observe
destination renames.

XDP and TCX also need `CAP_BPF`, `CAP_PERFMON` and the host's bpffs. Mount that at another path than
`/sys/fs/bpf`, where Docker's default AppArmor profile denies writes, and set `pin_path` to match:

```console
docker run -d --network host --cap-drop ALL \
  --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON \
  -v /sys/fs/bpf:/bpf -v /srv/cidrwall:/data:ro \
  cidrwall:debian --config /data/cidrwall.toml
```

```toml
[xdp]
pin_path = "/bpf/cidrwall"

[tc]
pin_path = "/bpf/cidrwall-tc"
```

Both Debian and Alpine images install only the `libnftnl` and `libmnl` runtime libraries—`nft` is
not installed. Build both variants with Docker Bake, or build either Dockerfile directly:

```console
docker buildx bake
docker build -f Dockerfile.debian -t cidrwall:debian .
docker build -f Dockerfile.alpine -t cidrwall:alpine .
```

## Tests

```console
cargo binstall bpf-linker@0.13.0
rustup toolchain install "$(cat ebpf-toolchain)" --profile minimal --component rust-src
cargo test
```

Tests that need root are ignored by default. They create their own network namespaces and pin paths, so
they do not touch the host's ruleset or interfaces, and they need Linux 6.6 or newer:

```console
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E"
cargo test --test ebpf --test netns -- --ignored
```

`tests/ebpf.rs` runs crafted packets through the compiled eBPF programs. `tests/netns` runs the daemon
between WAN and LAN namespaces with real traffic. `tests/container.rs` checks a built image with only
the privileges documented above, given `CIDRWALL_IMAGE`.

The NixOS VM tests cover every option on a router with an attacker, an ordinary host and a LAN client.
They need KVM but not root. Scenarios that depend on the kernel also exist as `-oldest` (6.6) and
`-latest`:

```console
nix build -L .#checks.x86_64-linux.vm-xdp
nix flake check                        # everything
```

A new option must be added to `nix/tests/coverage.toml`, which `cargo test` compares with the
configuration, the command line and the NixOS module.

Building the default feature set also
compiles and embeds both Aya eBPF objects; `--no-default-features` remains available for a build with
neither native netlink nor eBPF support. `xdp` and `tc` can be enabled independently.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
