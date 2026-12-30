#![no_std]

pub mod packet;

pub const LAYOUT_VERSION: u32 = 1;
pub const SLOT_COUNT: u32 = 2;

/// Upper bound on interfaces with their own counter entry; further interfaces count as unknown.
pub const MAX_COUNTER_INTERFACES: u32 = 256;
pub const COUNTER_SLOTS: usize = 6;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Control {
    pub layout_version: u32,
    pub active_slot: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Ipv4 = 0,
    Ipv6 = 1,
    Other = 2,
}

impl Family {
    pub const ALL: [Self; 3] = [Self::Ipv4, Self::Ipv6, Self::Other];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Other => "other",
        }
    }
}

/// Position of a family/verdict pair inside [`Counters::slots`].
pub const fn counter_index(family: Family, dropped: bool) -> usize {
    family as usize * 2 + dropped as usize
}

/// Lists one trie can tell apart: one bit each in the value it stores for a prefix.
pub const MAX_LISTS: u32 = u8::BITS;
/// Interfaces with their own policy, counted once for each slot.
pub const MAX_POLICIES: u32 = 1024 * SLOT_COUNT;

/// Policies belong to a slot, so the lists' bits and their meaning always change together.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyKey {
    pub ifindex: u32,
    pub slot: u32,
}

/// What one interface does with packets from each list, as masks of list bits.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Drop every packet.
    pub all: u8,
    /// Drop new connections; decide UDP and other stateless protocols from tracked flows.
    pub track: u8,
    /// Drop new connections; leave UDP and other stateless protocols to nftables.
    pub nftables: u8,
    pub reserved: u8,
}

/// The filter for one packet, with the lists that asked for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filter {
    /// No rule on this interface uses the address's lists.
    None,
    All {
        lists: u8,
    },
    New {
        /// Every list that blocks new connections.
        lists: u8,
        /// Those that also decide stateless protocols from tracked flows.
        track: u8,
    },
}

impl Policy {
    /// Used when an interface has no policy: everything listed is dropped.
    pub const STRICTEST: Self = Self {
        all: u8::MAX,
        track: 0,
        nftables: 0,
        reserved: 0,
    };

    /// The strictest rule wins for an address on several lists.
    #[inline(always)]
    pub const fn filter(self, listed: u8) -> Filter {
        let all = self.all & listed;
        if all != 0 {
            return Filter::All { lists: all };
        }
        let track = self.track & listed;
        let lists = track | self.nftables & listed;
        if lists == 0 {
            Filter::None
        } else {
            Filter::New { lists, track }
        }
    }
}

/// The first list in a mask, which is the one a drop is counted for.
#[inline(always)]
pub const fn first_list(lists: u8) -> u32 {
    lists.trailing_zeros()
}

pub const DEFAULT_FLOW_ENTRIES: u32 = 65_536;

/// A tracked flow's value: when either side last used it, on the monotonic clock in nanoseconds,
/// and whether the remote side has answered. The answer takes the top bit, which the clock cannot
/// reach, so tables pinned by versions that stored only the time stay readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowState {
    pub seen: u64,
    pub replied: bool,
}

impl FlowState {
    const REPLIED: u64 = 1 << 63;

    #[inline(always)]
    pub const fn from_raw(raw: u64) -> Self {
        Self {
            seen: raw & !Self::REPLIED,
            replied: raw & Self::REPLIED != 0,
        }
    }

    #[inline(always)]
    pub const fn to_raw(self) -> u64 {
        self.seen | if self.replied { Self::REPLIED } else { 0 }
    }
}

/// How long a flow may stay idle, in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowTimeouts {
    pub replied: u64,
    pub unreplied: u64,
}

impl FlowTimeouts {
    #[inline(always)]
    pub const fn of(self, flow: FlowState) -> u64 {
        if flow.replied {
            self.replied
        } else {
            self.unreplied
        }
    }

    #[inline(always)]
    pub const fn is_live(self, flow: FlowState, now: u64) -> bool {
        now.saturating_sub(flow.seen) < self.of(flow)
    }
}

/// Flow-tracking events, counted so lost state is visible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowEvent {
    /// An outgoing packet started or revived a flow.
    Created = 0,
    /// A flow could not be stored; its replies will be dropped.
    CreateFailed = 1,
    /// A packet from a listed source belonged to a live flow.
    Matched = 2,
    /// A packet from a listed source belonged to no live flow and was dropped.
    Unmatched = 3,
}

impl FlowEvent {
    pub const ALL: [Self; 4] = [
        Self::Created,
        Self::CreateFailed,
        Self::Matched,
        Self::Unmatched,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::CreateFailed => "create_failed",
            Self::Matched => "matched",
            Self::Unmatched => "unmatched",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counter {
    pub packets: u64,
    pub bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub slots: [Counter; COUNTER_SLOTS],
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Control {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Counters {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for PolicyKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Policy {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for packet::FlowKey {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_indexes_are_dense_and_distinct() {
        let mut seen = [false; COUNTER_SLOTS];
        for family in Family::ALL {
            for dropped in [false, true] {
                let index = counter_index(family, dropped);
                assert!(!seen[index]);
                seen[index] = true;
            }
        }
        assert!(seen.iter().all(|value| *value));
    }

    #[test]
    fn flow_states_survive_the_map() {
        for seen in [0, 1, u64::MAX >> 1] {
            for replied in [false, true] {
                let state = FlowState { seen, replied };
                assert_eq!(FlowState::from_raw(state.to_raw()), state);
            }
            assert!(!FlowState::from_raw(seen).replied, "written by 0.1.3");
        }
    }

    #[test]
    fn answered_flows_live_longer() {
        let timeouts = FlowTimeouts {
            replied: 180,
            unreplied: 30,
        };
        let live = |replied, now: u64| {
            let seen = 1000;
            timeouts.is_live(FlowState { seen, replied }, now)
        };
        assert!(live(false, 1029) && !live(false, 1030));
        assert!(live(true, 1179) && !live(true, 1180));
        assert!(
            live(false, 999),
            "another CPU can store a slightly later time"
        );
    }

    #[test]
    fn the_strictest_rule_wins_for_every_policy_and_mask() {
        // Three lists cover every way they can be combined.
        for bits in 0..1u16 << 9 {
            let part = |shift: u16| (bits >> shift) as u8 & 7;
            let policy = Policy {
                all: part(0),
                track: part(3),
                nftables: part(6),
                reserved: 0,
            };
            for listed in 0..8 {
                let on = |lists: u8| lists & listed != 0;
                let filter = policy.filter(listed);
                match filter {
                    Filter::All { lists } => assert_eq!(lists, policy.all & listed),
                    Filter::New { lists, track } => {
                        assert!(!on(policy.all));
                        assert_eq!(lists, (policy.track | policy.nftables) & listed);
                        assert_eq!(track, policy.track & listed);
                    }
                    Filter::None => {}
                }
                assert_eq!(
                    filter == Filter::None,
                    !on(policy.all | policy.track | policy.nftables)
                );
            }
        }
        assert_eq!(
            Policy::STRICTEST.filter(1),
            Filter::All { lists: 1 },
            "maps pinned by older versions mark every address with 1"
        );
        assert_eq!(first_list(0b0110), 1);
    }
}
