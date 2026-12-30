use nix::sched::{CloneFlags, setns};
use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Router addresses on the WAN side, one per WAN subnet.
pub const ROUTER_WAN: &str = "192.0.2.1";
/// The two addresses of the WAN host. Tests list one and use the other as the control.
pub const WAN_A: &str = "192.0.2.2";
pub const WAN_B: &str = "198.51.100.2";
pub const WAN_A6: &str = "2001:db8:100::2";
pub const WAN_B6: &str = "2001:db8:200::2";
pub const ROUTER_WAN6: &str = "2001:db8:100::1";
pub const LAN_HOST: &str = "10.0.0.2";
pub const LAN_HOST6: &str = "fd00::2";
pub const METRICS: &str = "127.0.0.1:9737";

static NEXT: AtomicU32 = AtomicU32::new(0);

fn output(command: &mut Command) -> Output {
    command
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("run {command:?}: {error}"))
}

pub fn run(command: &mut Command) -> String {
    let result = output(command);
    assert!(
        result.status.success(),
        "{command:?} failed: {}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn ip(arguments: &str) {
    run(Command::new("ip").args(arguments.split_whitespace()));
}

pub fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

/// A network namespace, removed on drop.
pub struct Namespace(String);

impl Namespace {
    fn new(name: String) -> Self {
        ip(&format!("netns add {name}"));
        let namespace = Self(name);
        namespace.ip("link set lo up");
        namespace
    }

    pub fn ip(&self, arguments: &str) {
        ip(&format!("-n {} {arguments}", self.0));
    }

    pub fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", &self.0]).arg(program);
        command
    }

    pub fn output(&self, program: &str, arguments: &[&str]) -> String {
        run(self.command(program).args(arguments))
    }

    pub fn nft(&self, script: &str) -> String {
        run(self.command("nft").arg(script))
    }

    pub fn try_nft(&self, script: &str) -> bool {
        output(self.command("nft").arg(script)).status.success()
    }

    pub fn sysctl(&self, setting: &str) {
        run(self.command("sysctl").args(["-q", "-w", setting]));
    }

    pub fn ifindex(&self, interface: &str) -> u32 {
        run(self
            .command("cat")
            .arg(format!("/sys/class/net/{interface}/ifindex")))
        .trim()
        .parse()
        .unwrap()
    }

    fn ping(&self, target: &str, arguments: [&str; 6]) -> bool {
        output(self.command("ping").args(arguments).arg(target))
            .status
            .success()
    }

    #[track_caller]
    pub fn assert_ping(&self, target: &str) {
        assert!(
            self.ping(target, ["-c", "3", "-i", "0.2", "-W", "2"]),
            "ping {target} got no reply"
        );
    }

    #[track_caller]
    pub fn assert_no_ping(&self, target: &str) {
        assert!(
            !self.can_ping(target),
            "ping {target} got a reply but should be blocked"
        );
    }

    pub fn can_ping(&self, target: &str) -> bool {
        self.ping(target, ["-c", "2", "-i", "0.2", "-W", "0.5"])
    }

    /// Run `work` on a thread that has entered this namespace. Sockets it creates stay there.
    pub fn enter<T: Send>(&self, work: impl FnOnce() -> T + Send) -> T {
        let handle = File::open(Path::new("/run/netns").join(&self.0)).unwrap();
        thread::scope(|scope| {
            scope
                .spawn(move || {
                    setns(&handle, CloneFlags::CLONE_NEWNET).unwrap();
                    work()
                })
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        let _ = output(Command::new("ip").args(["netns", "del", &self.0]));
    }
}

/// WAN host -- router -- LAN host, with a private directory and bpffs.
pub struct Topology {
    pub wan: Namespace,
    pub router: Namespace,
    pub lan: Namespace,
    pub dir: PathBuf,
}

impl Topology {
    pub fn new() -> Self {
        let id = format!(
            "{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(format!("cidrwall-netns-{id}"));
        fs::create_dir(&dir).unwrap();
        let topology = Self {
            wan: Namespace::new(format!("cw{id}w")),
            router: Namespace::new(format!("cw{id}r")),
            lan: Namespace::new(format!("cw{id}l")),
            dir,
        };
        fs::create_dir(topology.bpffs()).unwrap();
        run(Command::new("mount")
            .args(["-t", "bpf", "bpf"])
            .arg(topology.bpffs()));
        topology.configure();
        topology
    }

    fn configure(&self) {
        let Self {
            wan, router, lan, ..
        } = self;
        router.ip(&format!(
            "link add wan0 type veth peer name eth0 netns {}",
            wan.0
        ));
        router.ip(&format!(
            "link add lan0 type veth peer name eth0 netns {}",
            lan.0
        ));
        for (namespace, interface, addresses) in [
            (
                router,
                "wan0",
                [
                    "192.0.2.1/24",
                    "198.51.100.1/24",
                    "2001:db8:100::1/64 nodad",
                    "2001:db8:200::1/64 nodad",
                ]
                .as_slice(),
            ),
            (router, "lan0", &["10.0.0.1/24", "fd00::1/64 nodad"]),
            (
                wan,
                "eth0",
                &[
                    "192.0.2.2/24",
                    "198.51.100.2/24",
                    "2001:db8:100::2/64 nodad",
                    "2001:db8:200::2/64 nodad",
                ],
            ),
            (lan, "eth0", &["10.0.0.2/24", "fd00::2/64 nodad"]),
        ] {
            for address in addresses {
                namespace.ip(&format!("addr add {address} dev {interface}"));
            }
            namespace.ip(&format!("link set {interface} up"));
        }
        router.sysctl("net.ipv4.ip_forward=1");
        router.sysctl("net.ipv6.conf.all.forwarding=1");
        // Name the source, so the WAN host reaches the LAN from its A addresses.
        wan.ip("route add 10.0.0.0/24 via 192.0.2.1 src 192.0.2.2");
        wan.ip("-6 route add fd00::/64 via 2001:db8:100::1 src 2001:db8:100::2");
        lan.ip("route add default via 10.0.0.1");
        lan.ip("-6 route add default via fd00::1");

        // Prove the topology before any filter exists, so later failures mean filtering.
        wan.assert_ping(ROUTER_WAN);
        wan.assert_ping(LAN_HOST);
        for target in [WAN_A, WAN_B, WAN_A6, WAN_B6] {
            router.assert_ping(target);
            lan.assert_ping(target);
        }
    }

    /// Delete the WAN link and create it again, as a reconnecting PPP session would.
    pub fn recreate_wan(&self) {
        self.router.ip("link del wan0");
        self.router.ip(&format!(
            "link add wan0 type veth peer name eth0 netns {}",
            self.wan.0
        ));
        for (namespace, interface, addresses) in [
            (&self.router, "wan0", ["192.0.2.1/24", "198.51.100.1/24"]),
            (&self.wan, "eth0", ["192.0.2.2/24", "198.51.100.2/24"]),
        ] {
            for address in addresses {
                namespace.ip(&format!("addr add {address} dev {interface}"));
            }
            namespace.ip(&format!("link set {interface} up"));
        }
    }

    /// Nest VLAN interfaces `v1` to `v4` on the WAN link. The one at depth N sends N tags and has the
    /// addresses 198.18.N.1 on the router and 198.18.N.2 on the WAN host.
    pub fn nest_vlans(&self) {
        for (namespace, link, host) in [(&self.router, "wan0", 1), (&self.wan, "eth0", 2)] {
            let mut below = link.to_owned();
            for depth in 1..=4 {
                let name = format!("v{depth}");
                namespace.ip(&format!(
                    "link add link {below} name {name} type vlan id {depth}"
                ));
                namespace.ip(&format!("addr add 198.18.{depth}.{host}/24 dev {name}"));
                namespace.ip(&format!("link set {name} up"));
                below = name;
            }
        }
        for depth in 1..=4 {
            self.router.assert_ping(&format!("198.18.{depth}.2"));
        }
    }

    pub fn bpffs(&self) -> PathBuf {
        self.dir.join("bpffs")
    }

    pub fn pins(&self, name: &str) -> PathBuf {
        self.bpffs().join(name)
    }

    /// Replace a list the way Blockmerge does: write aside, then rename.
    pub fn list(&self, name: &str, entries: &[&str]) {
        let staged = self.dir.join(format!(".{name}.tmp"));
        let mut text = String::from("# generated\n");
        for entry in entries {
            writeln!(text, "{entry}").unwrap();
        }
        fs::write(&staged, text).unwrap();
        fs::rename(staged, self.dir.join(format!("{name}.txt"))).unwrap();
    }

    /// Write a configuration. `$DIR` and `$BPF` expand to this test's directories.
    pub fn config(&self, name: &str, body: &str) -> PathBuf {
        let path = self.dir.join(format!("{name}.toml"));
        let text = format!("{PREAMBLE}{body}")
            .replace("$DIR", self.dir.to_str().unwrap())
            .replace("$BPF", self.bpffs().to_str().unwrap());
        fs::write(&path, text).unwrap();
        path
    }

    fn cidrwall(&self, config: &Path) -> Command {
        let binary = std::env::var_os("CIDRWALL_BIN")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_cidrwall").into());
        let mut command = self.router.command(binary);
        command.arg("--config").arg(config);
        command
    }

    /// Run cidrwall to completion, for `--cleanup` and refused startups.
    pub fn cidrwall_once(&self, config: &Path, arguments: &[&str]) -> (bool, String) {
        let mut command = Command::new("timeout");
        let inner = self.cidrwall(config);
        command
            .arg("20")
            .arg(inner.get_program())
            .args(inner.get_args())
            .args(arguments);
        let result = output(&mut command);
        assert_ne!(
            result.status.code(),
            Some(124),
            "cidrwall kept running instead of exiting"
        );
        (
            result.status.success(),
            String::from_utf8_lossy(&result.stderr).into_owned(),
        )
    }

    pub fn cleanup(&self, config: &Path, target: &str) {
        let (success, log) = self.cidrwall_once(config, &["--cleanup", target]);
        assert!(success, "cleanup {target} failed: {log}");
    }

    /// Start the daemon and wait until its log contains `ready`.
    pub fn start(&self, config: &Path, ready: &str) -> Daemon {
        let path = self
            .dir
            .join(format!("log-{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        let log = File::create(&path).unwrap();
        let child = self
            .cidrwall(config)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut daemon = Daemon { child, log: path };
        let deadline = Instant::now() + Duration::from_secs(20);
        while !daemon.log().contains(ready) {
            assert!(
                daemon.child.try_wait().unwrap().is_none(),
                "daemon exited before logging {ready:?}"
            );
            assert!(Instant::now() < deadline, "daemon never logged {ready:?}");
            thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    pub fn metrics_from(&self, address: &str) -> String {
        let address: SocketAddr = address.parse().unwrap();
        self.router.enter(|| {
            let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .write_all(b"GET /metrics HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut text = String::new();
            stream.read_to_string(&mut text).unwrap();
            text
        })
    }

    /// Value of one exact series, if exported.
    pub fn metric(&self, series: &str) -> Option<u64> {
        self.metrics_from(METRICS).lines().find_map(|line| {
            line.strip_prefix(series)?
                .strip_prefix(' ')?
                .trim()
                .parse()
                .ok()
        })
    }

    pub fn packets(&self, backend: &str, interface: &str, family: &str, verdict: &str) -> u64 {
        self.metric(&format!(
            "cidrwall_packets_total{{backend=\"{backend}\",interface=\"{interface}\",family=\"{family}\",verdict=\"{verdict}\"}}"
        ))
        .unwrap_or(0)
    }

    pub fn list_drops(&self, backend: &str, list: &str, family: &str) -> u64 {
        self.metric(&format!(
            "cidrwall_list_dropped_packets_total{{backend=\"{backend}\",list=\"{list}\",family=\"{family}\"}}"
        ))
        .unwrap_or(0)
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        let _ = output(Command::new("umount").arg(self.bpffs()));
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const PREAMBLE: &str = r#"
[lists]
inbound = "$DIR/inbound.txt"
outbound = "$DIR/outbound.txt"
extra = "$DIR/extra.txt"
[zones]
WAN = ["wan0"]
LAN = ["lan0"]
[metrics]
listen = ["127.0.0.1:9737", "[::1]:9737"]
"#;

/// A running cidrwall. Its log is printed if the test fails.
pub struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    pub fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Orderly shutdown; the daemon must exit successfully.
    pub fn stop(mut self) {
        self.terminate();
        let status = self.child.wait().unwrap();
        assert!(status.success(), "daemon exited with {status}");
    }

    fn terminate(&self) {
        let _ = output(Command::new("kill").args(["-TERM", &self.child.id().to_string()]));
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!("--- cidrwall log ---\n{}", self.log());
        }
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Echoes TCP connections and UDP datagrams on one address until dropped.
pub struct Echo {
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Echo {
    pub fn new(namespace: &Namespace, address: &str, port: u16) -> Self {
        let address = SocketAddr::new(address.parse::<IpAddr>().unwrap(), port);
        let (listener, socket) = namespace.enter(|| {
            (
                TcpListener::bind(address).unwrap(),
                UdpSocket::bind(address).unwrap(),
            )
        });
        listener.set_nonblocking(true).unwrap();
        socket.set_read_timeout(Some(POLL)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let tcp_stop = Arc::clone(&stop);
        let tcp = thread::spawn(move || {
            while !tcp_stop.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                    let mut data = [0; 4];
                    if stream.read_exact(&mut data).is_ok() {
                        let _ = stream.write_all(&data);
                    }
                } else {
                    thread::sleep(POLL);
                }
            }
        });
        let udp_stop = Arc::clone(&stop);
        let udp = thread::spawn(move || {
            let mut data = [0; 64];
            while !udp_stop.load(Ordering::Relaxed) {
                if let Ok((length, peer)) = socket.recv_from(&mut data) {
                    let _ = socket.send_to(&data[..length], peer);
                }
            }
        });
        Self {
            address,
            stop,
            threads: vec![tcp, udp],
        }
    }

    pub fn tcp_from(&self, client: &Namespace) -> bool {
        client.enter(|| {
            let Ok(mut stream) = TcpStream::connect_timeout(&self.address, PATIENCE) else {
                return false;
            };
            stream.set_read_timeout(Some(PATIENCE)).unwrap();
            let mut data = [0; 4];
            stream.write_all(b"ping").is_ok()
                && stream.read_exact(&mut data).is_ok()
                && &data == b"ping"
        })
    }

    pub fn udp_from(&self, client: &Namespace) -> bool {
        self.exchange(&udp_client(client, self.address))
    }

    /// Send one datagram from an existing client socket and wait for its echo.
    pub fn exchange(&self, client: &UdpSocket) -> bool {
        client.send(b"ping").unwrap();
        client.recv(&mut [0; 64]).is_ok()
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

const POLL: Duration = Duration::from_millis(20);
/// How long a client waits before calling an exchange blocked. Working ones take microseconds.
const PATIENCE: Duration = Duration::from_millis(700);

pub fn udp_client(namespace: &Namespace, server: SocketAddr) -> UdpSocket {
    let any = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    namespace.enter(|| {
        let socket = UdpSocket::bind(any).unwrap();
        socket.connect(server).unwrap();
        socket.set_read_timeout(Some(PATIENCE)).unwrap();
        socket
    })
}
