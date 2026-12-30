#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    bindings::{__sk_buff, TC_ACT_SHOT, TC_ACT_UNSPEC},
    macros::{classifier, map},
    maps::{Array, HashMap, LpmTrie, PerCpuArray, PerCpuHashMap, lpm_trie::Key},
    programs::TcContext,
};
use cidrwall_common::{
    Control, Counters, Family, MAX_COUNTER_INTERFACES, MAX_LISTS, MAX_POLICIES, Policy, PolicyKey,
    counter_index, first_list,
    packet::{MAX_VLAN_TAGS, is_vlan},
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

// Private: the `classifier` wrapper inherits this visibility, and a public safe function taking
// the kernel's raw `__sk_buff` pointer trips `clippy::not_unsafe_ptr_arg_deref`.
#[classifier]
fn cidrwall_tc(ctx: TcContext) -> i32 {
    let ifindex = ifindex(&ctx);
    let bytes = u64::from(ctx.len());
    let (family, dropped) = classify(&ctx, ifindex).unwrap_or((Family::Other, None));
    record(ifindex, family, dropped.is_some(), bytes);
    let Some(lists) = dropped else {
        return TC_ACT_UNSPEC;
    };
    if lists != 0 {
        record_list(lists, family, bytes);
    }
    TC_ACT_SHOT
}

fn ifindex(ctx: &TcContext) -> u32 {
    // SAFETY: the kernel passes classifiers a valid `__sk_buff` that outlives the program run.
    unsafe { (*(ctx.as_ptr() as *const __sk_buff)).ifindex }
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
fn classify(ctx: &TcContext, ifindex: u32) -> Result<(Family, Option<u8>), ()> {
    let mut offset = 14usize;
    let mut ether_type = read_be_u16(ctx, 12)?;
    for _ in 0..MAX_VLAN_TAGS {
        if !is_vlan(ether_type) {
            break;
        }
        ether_type = read_be_u16(ctx, offset + 2)?;
        offset += 4;
    }
    if is_vlan(ether_type) {
        return Ok((Family::Other, Some(0)));
    }
    let slot = CONTROL.get(0).map_or(0, |value| value.active_slot);
    let (family, listed) = match ether_type {
        0x0800 => {
            let version_ihl = read_array::<1>(ctx, offset)?[0];
            if version_ihl >> 4 != 4 || version_ihl & 0x0f < 5 {
                return Ok((Family::Other, None));
            }
            let address = read_array::<4>(ctx, offset + 16)?;
            let key = Key::new(32, address);
            let hit = if slot == 0 {
                IPV4_A.get(&key)
            } else {
                IPV4_B.get(&key)
            };
            (Family::Ipv4, hit)
        }
        0x86dd => {
            if read_array::<1>(ctx, offset)?[0] >> 4 != 6 {
                return Ok((Family::Other, None));
            }
            let address = read_array::<16>(ctx, offset + 24)?;
            let key = Key::new(128, address);
            let hit = if slot == 0 {
                IPV6_A.get(&key)
            } else {
                IPV6_B.get(&key)
            };
            (Family::Ipv6, hit)
        }
        _ => return Ok((Family::Other, None)),
    };
    let Some(listed) = listed else {
        return Ok((family, None));
    };
    // TC rules have no connection setting, so `all` is the only mask they use.
    // SAFETY: the daemon only writes policies of a slot no program reads yet, or replaces one
    // with an equal value.
    let policy = unsafe { POLICY.get(&PolicyKey { ifindex, slot }) }
        .map_or(Policy::STRICTEST, |policy| *policy);
    let blocking = policy.all & *listed;
    Ok((family, (blocking != 0).then_some(blocking)))
}

fn read_be_u16(ctx: &TcContext, offset: usize) -> Result<u16, ()> {
    Ok(u16::from_be_bytes(read_array::<2>(ctx, offset)?))
}

fn read_array<const N: usize>(ctx: &TcContext, offset: usize) -> Result<[u8; N], ()> {
    ctx.load::<[u8; N]>(offset).map_err(|_| ())
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
