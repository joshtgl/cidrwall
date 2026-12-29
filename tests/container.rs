//! Runs a built image with exactly the privileges the README documents.
//!
//! `CIDRWALL_IMAGE=cidrwall:debian cargo test --test container -- --ignored`, as a user that can
//! run Docker. Enforcement happens in the containers' own network namespaces.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use std::process::{Command, Output};
use std::time::{Duration, Instant};

const CONFIG_XDP: &str = r#"
[xdp]
mode = "generic"
pin_path = "/bpf/PINS-xdp"
ipv4_max_entries = 64
ipv6_max_entries = 64
[tc]
pin_path = "/bpf/PINS-tc"
ipv4_max_entries = 64
ipv6_max_entries = 64
[[xdp.rules]]
list = "inbound"
ingress_zones = ["WAN"]
connections = "new"
udp = "track"
[[tc.rules]]
list = "outbound"
egress_zones = ["WAN"]
"#;
const CONFIG_NFT: &str = r#"
[[rules.input]]
list = "inbound"
ingress_zones = ["WAN"]
connections = "new"
"#;

fn docker(arguments: &[&str]) -> Output {
    Command::new("docker").args(arguments).output().unwrap()
}

fn succeed(arguments: &[&str]) -> String {
    let output = docker(arguments);
    assert!(output.status.success(), "docker {arguments:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// Removes its containers and network, including after a failed assertion.
struct Setup {
    name: String,
    image: String,
    directory: tempfile::TempDir,
}

impl Drop for Setup {
    fn drop(&mut self) {
        docker(&["rm", "-f", &self.name]);
        docker(&["network", "rm", &self.name]);
    }
}

impl Setup {
    fn new(kind: &str) -> Self {
        let setup = Self {
            name: format!("cidrwall-{kind}-{}", std::process::id()),
            image: std::env::var("CIDRWALL_IMAGE").expect("CIDRWALL_IMAGE names the image"),
            directory: tempfile::tempdir().unwrap(),
        };
        succeed(&["network", "create", &setup.name]);
        setup
    }

    /// This host's address on the container network, which plays the listed peer.
    fn host(&self) -> String {
        let format = "{{range .IPAM.Config}}{{.Gateway}}{{end}}";
        succeed(&["network", "inspect", "-f", format, &self.name])
    }

    fn ping(&self) -> Output {
        let format = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}";
        let address = succeed(&["inspect", "-f", format, &self.name]);
        let arguments = ["-c1", "-W1", &address];
        Command::new("ping").args(arguments).output().unwrap()
    }

    fn write(&self, name: &str, text: &str) {
        let staged = self.directory.path().join("staged");
        std::fs::write(&staged, text).unwrap();
        std::fs::rename(staged, self.directory.path().join(name)).unwrap();
    }

    /// Start cidrwall with these extra `docker run` arguments and nothing else.
    fn start(&self, rules: &str, privileges: &[&str], ready: &str) {
        let config = format!(
            "[lists]\ninbound = \"/data/in.txt\"\noutbound = \"/data/out.txt\"\n\
             [zones]\nWAN = [\"eth0\"]\n[runtime]\ndebounce_ms = 50\n{}",
            rules.replace("PINS", &self.name)
        );
        self.write("cidrwall.toml", &config);
        self.write("in.txt", &format!("{}/32\n", self.host()));
        self.write("out.txt", "");
        let mount = format!("{}:/data:ro", self.directory.path().display());
        let mut arguments = vec![
            "run",
            "-d",
            "--name",
            &self.name,
            "--network",
            &self.name,
            "--cap-drop",
            "ALL",
            "-v",
            &mount,
        ];
        arguments.extend(privileges);
        arguments.extend([&self.image, "--config", "/data/cidrwall.toml"]);
        succeed(&arguments);
        self.wait_log(ready);
    }

    fn wait_log(&self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let logs = docker(&["logs", &self.name]);
            let logs = String::from_utf8_lossy(&logs.stderr).into_owned();
            if logs.contains(text) {
                return;
            }
            assert!(Instant::now() < deadline, "no {text:?} in:\n{logs}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The listed host opens nothing until a renamed list, seen through the mount, drops it.
    fn assert_filters_and_reloads(&self) {
        assert!(!self.ping().status.success(), "the listed host got in");
        self.write("in.txt", "");
        self.wait_log("reason=filesystem change");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let ping = self.ping();
            if ping.status.success() {
                return;
            }
            assert!(Instant::now() < deadline, "still blocked: {ping:?}");
        }
    }
}

#[test]
#[ignore = "requires Docker and an image"]
fn nftables_needs_only_net_admin() {
    let setup = Setup::new("nft");
    let ready = "activated all nftables lists: reason=startup";
    setup.start(CONFIG_NFT, &["--cap-add", "NET_ADMIN"], ready);
    setup.assert_filters_and_reloads();
}

#[test]
#[ignore = "requires Docker and an image"]
fn ebpf_needs_bpf_capabilities_and_bpffs() {
    let setup = Setup::new("bpf");
    // Docker's default AppArmor profile denies writes below /sys/fs/bpf inside the container.
    let mut privileges = vec!["-v", "/sys/fs/bpf:/bpf"];
    for capability in ["NET_ADMIN", "BPF", "PERFMON"] {
        privileges.extend(["--cap-add", capability]);
    }
    setup.start(CONFIG_XDP, &privileges, "attached TCX:");
    setup.assert_filters_and_reloads();
    // The pins outlive the container, so remove them the documented way.
    succeed(&["stop", &setup.name]);
    let mount = format!("{}:/data:ro", setup.directory.path().display());
    let mut cleanup = vec!["run", "--rm", "--cap-drop", "ALL", "-v", &mount];
    cleanup.extend(&privileges);
    cleanup.extend([&setup.image, "--config", "/data/cidrwall.toml", "--cleanup"]);
    for target in ["xdp", "tc"] {
        let mut arguments = cleanup.clone();
        arguments.push(target);
        succeed(&arguments);
    }
}
