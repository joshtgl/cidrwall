#![no_std]
#![no_main]

use aya_ebpf::{
    Global,
    bindings::{TC_ACT_UNSPEC, xdp_action},
    helpers::bpf_ktime_get_ns,
    macros::{classifier, map, xdp},
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, PerCpuHashMap, lpm_trie::Key},
    programs::{TcContext, XdpContext},
};
use cidrwall_common::{
    Control, Counters, DEFAULT_FLOW_ENTRIES, Family, FlowEvent, MAX_COUNTER_INTERFACES,
    MAX_MODE_INTERFACES, MODE_ALL, MODE_NEW_NFTABLES, counter_index,
    packet::{FlowKey, Network, Packet, Travel, Verdict, flow_key, judge, network, transport},
};

#[map]
static CONTROL: Array<Control> = Array::pinned(1, 0);
#[map]
static IPV4_A: LpmTrie<[u8; 4], u8> = LpmTrie::pinned(5_000_000, 0);
#[map]
static IPV4_B: LpmTrie<[u8; 4], u8> = LpmTrie::pinned(5_000_000, 0);
#[map]
static IPV6_A: LpmTrie<[u8; 16], u8> = LpmTrie::pinned(5_000_000, 0);
#[map]
static IPV6_B: LpmTrie<[u8; 16], u8> = LpmTrie::pinned(5_000_000, 0);
#[map]
static COUNTERS: PerCpuHashMap<u32, Counters> = PerCpuHashMap::pinned(MAX_COUNTER_INTERFACES, 0);
#[map]
static COUNTERS_UNKNOWN: PerCpuArray<Counters> = PerCpuArray::pinned(1, 0);
#[map]
static MODES: HashMap<u32, u32> = HashMap::pinned(MAX_MODE_INTERFACES, 0);
/// Flows our side opened to listed addresses, with the time either side last used them.
#[map]
static FLOWS: LruHashMap<FlowKey, u64> = LruHashMap::pinned(DEFAULT_FLOW_ENTRIES, 0);
#[map]
static FLOW_EVENTS: PerCpuArray<u64> = PerCpuArray::pinned(FlowEvent::ALL.len() as u32, 0);

/// Set by the daemon when it loads the programs.
#[unsafe(no_mangle)]
static FLOW_TIMEOUT_NS: Global<u64> = Global::new(180_000_000_000);

/// Busy flows rewrite their timestamp at most this often.
const REFRESH_NS: u64 = 1_000_000_000;

#[xdp]
pub fn cidrwall(ctx: XdpContext) -> u32 {
    let ifindex = ctx.ingress_ifindex() as u32;
    let (family, blocked) = classify(&ctx, ifindex);
    record(
        ifindex,
        family,
        blocked,
        (ctx.data_end() - ctx.data()) as u64,
    );
    if blocked {
        xdp_action::XDP_DROP
    } else {
        xdp_action::XDP_PASS
    }
}

/// Entries are created by the daemon at attach time; this program only looks them up.
fn record(ifindex: u32, family: Family, blocked: bool, bytes: u64) {
    let Some(counters) = COUNTERS
        .get_ptr_mut(&ifindex)
        .or_else(|| COUNTERS_UNKNOWN.get_ptr_mut(0))
    else {
        return;
    };
    if let Some(counter) = unsafe { (*counters).slots.get_mut(counter_index(family, blocked)) } {
        counter.packets += 1;
        counter.bytes += bytes;
    }
}

fn classify(ctx: &XdpContext, ifindex: u32) -> (Family, bool) {
    let frame = Frame(ctx);
    let Some(network) = network(&frame) else {
        return (Family::Other, false);
    };
    let (family, listed) = match network {
        Network::Ipv4 { offset, .. } => (Family::Ipv4, listed_v4(frame.read(offset + 12))),
        Network::Ipv6 { offset } => (Family::Ipv6, listed_v6(frame.read(offset + 8))),
    };
    if !listed {
        return (family, false);
    }
    // SAFETY: the daemon writes whole aligned values, and a stale one is a valid mode.
    let mode = unsafe { MODES.get(&ifindex) }.map_or(MODE_ALL, |mode| *mode);
    (
        family,
        mode == MODE_ALL || starts_connection(&frame, network, mode),
    )
}

/// Whether a packet from a listed source must be dropped to keep it from opening a connection.
fn starts_connection(frame: &Frame, network: Network, mode: u32) -> bool {
    let transport = transport(frame, network);
    match judge(frame, network, transport) {
        Verdict::Drop => true,
        Verdict::Pass => false,
        Verdict::NeedsState if mode == MODE_NEW_NFTABLES => false,
        Verdict::NeedsState => {
            let live = flow_key(frame, network, transport, Travel::In)
                .is_some_and(|key| refresh(&key, now()));
            count(if live {
                FlowEvent::Matched
            } else {
                FlowEvent::Unmatched
            });
            !live
        }
    }
}

/// Record flows our side opens to listed addresses. This never affects the packet.
///
/// Private for the reason given on `cidrwall_tc`.
#[classifier]
fn cidrwall_track(ctx: TcContext) -> i32 {
    track(&Buffer(&ctx));
    TC_ACT_UNSPEC
}

fn track(buffer: &Buffer) -> Option<()> {
    let network = network(buffer)?;
    let key = flow_key(buffer, network, transport(buffer, network), Travel::Out)?;
    let now = now();
    if refresh(&key, now) {
        return Some(());
    }
    let listed = match network {
        Network::Ipv4 { offset, .. } => listed_v4(buffer.read(offset + 16)),
        Network::Ipv6 { .. } => listed_v6(Some(key.remote)),
    };
    if listed {
        count(if FLOWS.insert(&key, &now, 0).is_ok() {
            FlowEvent::Created
        } else {
            FlowEvent::CreateFailed
        });
    }
    Some(())
}

/// Extend a live flow; `false` if there is none or it has expired.
fn refresh(key: &FlowKey, now: u64) -> bool {
    let Some(seen) = FLOWS.get_ptr_mut(key) else {
        return false;
    };
    let timeout = FLOW_TIMEOUT_NS.load();
    // SAFETY: the value is an aligned u64 in a live map entry. Racing writers store equally
    // recent times, so either result is correct.
    let age = now.saturating_sub(unsafe { seen.read_volatile() });
    if age >= timeout {
        return false;
    }
    if age >= REFRESH_NS.min(timeout / 4) {
        unsafe { seen.write_volatile(now) };
    }
    true
}

fn now() -> u64 {
    // SAFETY: the helper takes no arguments and has no preconditions.
    unsafe { bpf_ktime_get_ns() }
}

fn count(event: FlowEvent) {
    if let Some(total) = FLOW_EVENTS.get_ptr_mut(event as u32) {
        // SAFETY: per-CPU values are not written concurrently.
        unsafe { *total += 1 };
    }
}

fn slot() -> u32 {
    CONTROL.get(0).map_or(0, |value| value.active_slot)
}

fn listed_v4(address: Option<[u8; 4]>) -> bool {
    let Some(address) = address else {
        return false;
    };
    let key = Key::new(32, address);
    if slot() == 0 {
        IPV4_A.get(&key).is_some()
    } else {
        IPV4_B.get(&key).is_some()
    }
}

fn listed_v6(address: Option<[u8; 16]>) -> bool {
    let Some(address) = address else {
        return false;
    };
    let key = Key::new(128, address);
    if slot() == 0 {
        IPV6_A.get(&key).is_some()
    } else {
        IPV6_B.get(&key).is_some()
    }
}

struct Frame<'a>(&'a XdpContext);

impl Packet for Frame<'_> {
    #[inline(always)]
    fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        let data = self.0.data();
        if data + offset + N > self.0.data_end() {
            return None;
        }
        let mut value = [0; N];
        let mut index = 0;
        while let Some(byte) = value.get_mut(index) {
            *byte = unsafe { *((data + offset + index) as *const u8) };
            index += 1;
        }
        Some(value)
    }
}

struct Buffer<'a>(&'a TcContext);

impl Packet for Buffer<'_> {
    #[inline(always)]
    fn read<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        self.0.load(offset).ok()
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
