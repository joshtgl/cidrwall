//! Every option must be assigned to a VM scenario that mentions it; see `nix/tests/coverage.toml`.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use cidrwall::config::Config;

type Assigned = BTreeMap<String, String>;

fn repository(path: &str) -> String {
    std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Serde names the fields a table accepts when it rejects an unknown one.
fn fields(header: &str) -> Vec<String> {
    let error = toml::from_str::<Config>(&format!("{header}\nunknown_key = 1"))
        .unwrap_err()
        .to_string();
    let (_, expected) = error.split_once("expected ").expect(&error);
    expected
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn config_keys() -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for section in fields("") {
        match section.as_str() {
            // Zone names are the user's own.
            "zones" => {}
            "lists" => {
                keys.insert("lists.NAME".into());
            }
            "rules" => {
                for chain in fields("[rules]") {
                    for field in fields(&format!("[[rules.{chain}]]")) {
                        keys.insert(format!("rules.{chain}.{field}"));
                    }
                }
            }
            _ => {
                for field in fields(&format!("[{section}]")) {
                    if field == "rules" {
                        for field in fields(&format!("[[{section}.rules]]")) {
                            keys.insert(format!("{section}.rules.{field}"));
                        }
                    } else {
                        keys.insert(format!("{section}.{field}"));
                    }
                }
            }
        }
    }
    keys
}

fn flags() -> BTreeSet<String> {
    let help = Command::new(env!("CARGO_BIN_EXE_cidrwall"))
        .arg("--help")
        .output()
        .unwrap();
    String::from_utf8(help.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("--"))
        .map(|line| line.split_whitespace().next().unwrap().to_owned())
        .collect()
}

fn module_options() -> BTreeSet<String> {
    let module = repository("nix/module.nix");
    let (_, options) = module
        .split_once("options.services.cidrwall = {\n")
        .unwrap();
    let (options, _) = options.split_once("\n  };").unwrap();
    options
        .lines()
        .filter_map(|line| line.strip_prefix("    "))
        .filter(|line| line.starts_with(|first: char| first.is_ascii_alphabetic()))
        .map(|line| line.split_once(" = ").unwrap().0.to_owned())
        .collect()
}

#[test]
fn every_option_has_a_scenario() {
    let coverage: BTreeMap<String, Assigned> =
        toml::from_str(&repository("nix/tests/coverage.toml")).unwrap();
    for (kind, options) in [
        ("config", config_keys()),
        ("flags", flags()),
        ("module", module_options()),
    ] {
        assert!(options.len() > 3, "{kind}: {options:?}");
        let assigned = &coverage[kind];
        assert_eq!(
            options,
            assigned.keys().cloned().collect(),
            "{kind} options (left) and nix/tests/coverage.toml (right) differ"
        );
        for (option, scenario) in assigned {
            let mut text = repository(&format!("nix/tests/scenarios/{scenario}.py"));
            if scenario == "module" {
                text += &repository("nix/tests/scenarios/module.nix");
            }
            if option.starts_with("files.") {
                text += &repository("nix/tests/prelude.py");
            }
            let name = match option.as_str() {
                "lists.NAME" => "[lists]",
                _ => option.rsplit('.').next().unwrap(),
            };
            assert!(text.contains(name), "{scenario} never mentions {option}");
        }
    }
}
