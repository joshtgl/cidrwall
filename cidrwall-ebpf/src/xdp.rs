#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext, Global,
    bindings::{__sk_buff, TC_ACT_UNSPEC, xdp_action},
    helpers::bpf_ktime_get_ns,
    macros::{classifier, map, xdp},
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, PerCpuHashMap, lpm_trie::Key},
    programs::{TcContext, XdpContext},
};
use cidrwall_common::{
    Control, Counters, DEFAULT_FLOW_ENTRIES, Family, Filter, FlowEvent, FlowState, FlowTimeouts,
    MAX_COUNTER_INTERFACES, MAX_LISTS, MAX_POLICIES, Policy, PolicyKey, counter_index, first_list,
    packet::{
        FlowKey, Network, Packet, Travel, Unparsed, Verdict, flow_key, judge, network, transport,
    },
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
static POLICY: HashMap<PolicyKey, Policy> = HashMap::pinned(MAX_POLICIES, 0);
/// Drops by list, in the order of the lists' bits.
#[map]
static LIST_DROPS: PerCpuArray<Counters> = PerCpuArray::pinned(MAX_LISTS, 0);
/// Flows our side opened to listed addresses, with a raw [`FlowState`].
#[map]
static FLOWS: LruHashMap<FlowKey, u64> = LruHashMap::pinned(DEFAULT_FLOW_ENTRIES, 0);
#[map]
static FLOW_EVENTS: PerCpuArray<u64> = PerCpuArray::pinned(FlowEvent::ALL.len() as u32, 0);

/// Set by the daemon when it loads the programs.
#[unsafe(no_mangle)]
static FLOW_TIMEOUT_NS: Global<u64> = Global::new(180_000_000_000);
#[unsafe(no_mangle)]
static FLOW_UNREPLIED_TIMEOUT_NS: Global<u64> = Global::new(30_000_000_000);

/// Busy flows rewrite their timestamp at most this often.
const REFRESH_NS: u64 = 1_000_000_000;

#[xdp]
pub fn cidrwall(ctx: XdpContext) -> u32 {
    let ifindex = ctx.ingress_ifindex() as u32;
    let (family, dropped) = classify(&ctx, ifindex);
    let bytes = (ctx.data_end() - ctx.data()) as u64;
    record(ifindex, family, dropped.is_some(), bytes);
    let Some(lists) = dropped else {
        return xdp_action::XDP_PASS;
    };
    if lists != 0 {
        record_list(lists, family, bytes);
    }
    xdp_action::XDP_DROP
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

fn record_list(lists: u8, family: Family, bytes: u64) {
    let Some(counters) = LIST_DROPS.get_ptr_mut(first_list(lists)) else {
        return;
    };
    // SAFETY: per-CPU values are not written concurrently.
    if let Some(counter) = unsafe { (*counters).slots.get_mut(counter_index(family, true)) } {
        counter.packets += 1;
        counter.bytes += bytes;
    }
}

/// The packet's family, and the lists that drop it or `None` to let it pass. No list drops a frame
/// with too many VLAN tags.
fn classify(ctx: &XdpContext, ifindex: u32) -> (Family, Option<u8>) {
    let frame = Frame(ctx);
    let network = match network(&frame) {
        Ok(network) => network,
        Err(Unparsed::TooManyTags) => return (Family::Other, Some(0)),
        Err(Unparsed::NotIp) => return (Family::Other, None),
    };
    let slot = slot();
    let (family, listed) = match network {
        Network::Ipv4 { offset, .. } => (Family::Ipv4, lists_v4(slot, frame.read(offset + 12))),
        Network::Ipv6 { offset } => (Family::Ipv6, lists_v6(slot, frame.read(offset + 8))),
    };
    if listed == 0 {
        return (family, None);
    }
    let blocking = match filter(ifindex, slot, listed) {
        Filter::None => 0,
        Filter::All { lists } => lists,
        Filter::New { lists, track } => starts_connection(&frame, network, lists, track),
    };
    (family, (blocking != 0).then_some(blocking))
}

fn filter(ifindex: u32, slot: u32, listed: u8) -> Filter {
    // SAFETY: the daemon only writes policies of a slot no program reads yet, or replaces one
    // with an equal value.
    unsafe { POLICY.get(&PolicyKey { ifindex, slot }) }
        .map_or(Policy::STRICTEST, |policy| *policy)
        .filter(listed)
}

/// The lists that drop this packet to keep a listed source from opening a connection.
fn starts_connection(frame: &Frame, network: Network, lists: u8, track: u8) -> u8 {
    let transport = transport(frame, network);
    match judge(frame, network, transport) {
        Verdict::Drop => lists,
        Verdict::Pass => 0,
        Verdict::NeedsState if track == 0 => 0,
        Verdict::NeedsState => {
            let live = flow_key(frame, network, transport, Travel::In)
                .is_some_and(|key| refresh(&key, Travel::In));
            count(if live {
                FlowEvent::Matched
            } else {
                FlowEvent::Unmatched
            });
            if live { 0 } else { track }
        }
    }
}

/// Record flows our side opens to listed addresses. This never affects the packet.
///
/// Private for the reason given on `cidrwall_tc`.
#[classifier]
fn cidrwall_track(ctx: TcContext) -> i32 {
    // SAFETY: the kernel passes classifiers a valid `__sk_buff` that outlives the program run.
    let ifindex = unsafe { (*(ctx.as_ptr() as *const __sk_buff)).ifindex };
    track(&Buffer(&ctx), ifindex);
    TC_ACT_UNSPEC
}

fn track(buffer: &Buffer, ifindex: u32) -> Option<()> {
    let network = network(buffer).ok()?;
    let key = flow_key(buffer, network, transport(buffer, network), Travel::Out)?;
    if refresh(&key, Travel::Out) {
        return Some(());
    }
    let slot = slot();
    let listed = match network {
        Network::Ipv4 { offset, .. } => lists_v4(slot, buffer.read(offset + 16)),
        Network::Ipv6 { .. } => lists_v6(slot, Some(key.remote)),
    };
    if listed == 0 {
        return None;
    }
    if let Filter::New { track: 1.., .. } = filter(ifindex, slot, listed) {
        let flow = FlowState {
            seen: now(),
            replied: false,
        };
        count(if FLOWS.insert(&key, &flow.to_raw(), 0).is_ok() {
            FlowEvent::Created
        } else {
            FlowEvent::CreateFailed
        });
    }
    Some(())
}

/// Extend a live flow; `false` if there is none or it has expired.
fn refresh(key: &FlowKey, travel: Travel) -> bool {
    let Some(seen) = FLOWS.get_ptr_mut(key) else {
        return false;
    };
    // Only now, so packets without a flow do not pay for reading the clock.
    let now = now();
    let timeouts = FlowTimeouts {
        replied: FLOW_TIMEOUT_NS.load(),
        unreplied: FLOW_UNREPLIED_TIMEOUT_NS.load(),
    };
    // SAFETY: the value is an aligned u64 in a live map entry. Racing writers store equally
    // recent times. One can undo the first reply's mark; the next reply sets it again.
    let flow = FlowState::from_raw(unsafe { seen.read_volatile() });
    if !timeouts.is_live(flow, now) {
        return false;
    }
    let replied = flow.replied || matches!(travel, Travel::In);
    let age = now.saturating_sub(flow.seen);
    if replied != flow.replied || age >= REFRESH_NS.min(timeouts.of(flow) / 4) {
        let flow = FlowState { seen: now, replied };
        unsafe { seen.write_volatile(flow.to_raw()) };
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

/// The lists that contain an address.
fn lists_v4(slot: u32, address: Option<[u8; 4]>) -> u8 {
    let Some(address) = address else {
        return 0;
    };
    let key = Key::new(32, address);
    let lists = if slot == 0 {
        IPV4_A.get(&key)
    } else {
        IPV4_B.get(&key)
    };
    lists.map_or(0, |lists| *lists)
}

fn lists_v6(slot: u32, address: Option<[u8; 16]>) -> u8 {
    let Some(address) = address else {
        return 0;
    };
    let key = Key::new(128, address);
    let lists = if slot == 0 {
        IPV6_A.get(&key)
    } else {
        IPV6_B.get(&key)
    };
    lists.map_or(0, |lists| *lists)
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
