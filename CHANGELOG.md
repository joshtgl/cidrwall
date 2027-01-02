# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0](https://github.com/joshtgl/cidrwall/compare/v0.1.3...v0.2.0) - 2027-01-02

### Added

- [**breaking**] close gaps between XDP filtering and conntrack
- [**breaking**] name lists freely and let rules decide how to use them
- block only new connections from listed addresses
- write an optional JSON status file
- retry metrics binds in the background and accept multiple addresses
- add Prometheus /metrics endpoint
- [**breaking**] add TCX egress destination CIDR enforcement with atomic reloads and flowtable safety checks

### Fixed

- *(deps)* update rust dependencies ([#47](https://github.com/joshtgl/cidrwall/pull/47))
- document a container setup that works with AppArmor
- watch blocklists before the initial load
- *(deps)* update rust crate thiserror to 2.0.24 ([#39](https://github.com/joshtgl/cidrwall/pull/39))
- *(deps)* update rust crate notify to 9.0.1 ([#34](https://github.com/joshtgl/cidrwall/pull/34))
- *(deps)* update rust dependencies ([#31](https://github.com/joshtgl/cidrwall/pull/31))
- *(deps)* update rust dependencies
- *(deps)* update rust crate notify to v9
- *(deps)* update rust crate clap to 4.6.9 ([#22](https://github.com/joshtgl/cidrwall/pull/22))
- replace the XDP program on existing links at startup
- migrate to aya 0.16 API
- *(deps)* update rust dependencies
- *(deps)* update rust dependencies ([#8](https://github.com/joshtgl/cidrwall/pull/8))
- *(deps)* update rust dependencies

### Other

- *(deps)* update taiki-e/install-action action to v2.91.13 ([#49](https://github.com/joshtgl/cidrwall/pull/49))
- *(deps)* update rust docker tag to v1.101 ([#48](https://github.com/joshtgl/cidrwall/pull/48))
- *(deps)* update taiki-e/install-action action to v2.91.12 ([#46](https://github.com/joshtgl/cidrwall/pull/46))
- *(deps)* update rust dependencies
- *(deps)* update github actions ([#44](https://github.com/joshtgl/cidrwall/pull/44))
- list the Nix checks without evaluating them
- fetch the eBPF toolchain before evaluating the flake
- describe named lists and how to upgrade
- read lists as an iterator and merge overlapping ones
- cover every option with NixOS VM tests
- list CAP_PERFMON among the container's capabilities
- Add the MIT and Apache-2.0 licence texts
- *(deps)* lock file maintenance cargo.lock ([#41](https://github.com/joshtgl/cidrwall/pull/41))
- update serde_json dependency
- deny panicking constructs in clippy and run clippy in CI
- read eBPF toolchain pin from a single file and fix semver baseline
- *(deps)* lock file maintenance cargo.lock
- *(deps)* update dependency bpf-linker to v0.13.0
- pin eBPF nightly toolchain and update bpf-linker to 0.11.1
- remove publishing section

## [0.1.3](https://github.com/joshtgl/cidrwall/compare/v0.1.2...v0.1.3) - 2026-09-05

### Added

- verify after applying lists, apply sets separately
- add additional logging messages

### Fixed

- move logs to debug
- set count constant
- update default batch sizes

### Other

- *(ci)* push dev version image

## [0.1.2](https://github.com/joshtgl/cidrwall/compare/v0.1.1...v0.1.2) - 2026-08-21

### Added

- stream lists, assume ordered

## [0.1.1](https://github.com/joshtgl/cidrwall/compare/v0.1.0...v0.1.1) - 2026-08-21

### Fixed

- *(deps)* update rust crate toml to v1

### Other

- *(deps)* update rust docker tag to v1.97
- *(ci)* add release workflows
