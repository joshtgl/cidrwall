//! Enforcement scenarios in throwaway network namespaces.
//!
//! They need root, iproute2, nftables and ping, so they are ignored by default:
//!
//! ```console
//! CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test --test netns -- --ignored
//! ```
//!
//! Every test owns its namespaces, files and bpffs, so they run in parallel.
#![cfg(all(feature = "native-netlink", feature = "xdp", feature = "tc"))]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

mod connections;
mod harness;
mod lists;
mod nftables;
mod parity;
mod tc;
mod xdp;
