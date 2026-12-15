//! End-to-end tests: the real `overlobby` binary against fake PoPs (the
//! `fake-pop` example) in separate network namespaces.
//!
//! Each test re-executes this test binary under `unshare -Urnm` (a user
//! namespace gives root inside without real privileges), mounts a private
//! /run, and builds:
//!
//! ```text
//!  agent namespace (game servers, agent)                  popN namespace
//!  veth N  10.99.N.2/24  ───────────────────────────────  10.99.N.1/24  fake-pop :7844
//!  default via 10.99.1.1                                  fpop0 TUN: 198.51.100.0/24 (pool)
//!                                                         players: 203.0.113.50-.52 on lo
//! ```
//!
//! If user namespaces are unavailable the tests print why and pass without
//! running (run.sh reports this).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const INNER_ENV: &str = "OVERLOBBY_NETNS_INNER";
const PLAYER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 50);
const PLAYER2: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 51);
const POOL1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const POOL2: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

// ---------------------------------------------------------------- harness

/// Runs `test` inside a fresh user+net+mount namespace. Returns false (and
/// the test passes vacuously) when namespaces are unavailable.
fn isolated(name: &str, test: impl FnOnce()) {
    if std::env::var_os(INNER_ENV).is_some() {
        sh("mount -t tmpfs none /run && mkdir -p /run/netns && ip link set lo up");
        test();
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let probe = Command::new("unshare").args(["-Urnm", "true"]).status();
    if !probe.is_ok_and(|s| s.success()) {
        eprintln!("SKIPPED {name}: user namespaces are not available (unshare -Urnm failed)");
        return;
    }
    let st = Command::new("unshare")
        .args(["-Urnm", "--propagation", "private"])
        .arg(&exe)
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(INNER_ENV, "1")
        .status()
        .unwrap();
    assert!(st.success(), "{name} failed inside its namespace");
}

fn sh(cmd: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
    assert!(
        out.status.success(),
        "`{cmd}` failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn sh_ok(cmd: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn mono_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid timespec pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

/// `OVERLOBBY_TEST_AGENT_BIN` runs the tests against another build (for
/// example an older one, to see a test fail before a fix).
fn agent_bin() -> PathBuf {
    std::env::var_os("OVERLOBBY_TEST_AGENT_BIN").map_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_overlobby")), PathBuf::from)
}

fn fake_pop_bin() -> PathBuf {
    // target/<profile>/deps/netns-xxxx -> target/<profile>/examples/fake-pop
    let exe = std::env::current_exe().unwrap();
    let p = exe.parent().unwrap().parent().unwrap().join("examples/fake-pop");
    assert!(p.exists(), "{} missing: build with `cargo test` (examples are built with tests)", p.display());
    p
}

fn wait_until<T>(what: &str, timeout: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(start.elapsed() < timeout, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Runs `f` on a thread inside network namespace `ns`.
fn in_ns<T: Send + 'static>(ns: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let path = format!("/run/netns/{ns}");
    std::thread::spawn(move || {
        let fd = std::fs::File::open(&path).unwrap();
        // SAFETY: setns on a valid namespace descriptor, for this thread only.
        assert_eq!(unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) }, 0, "setns {path}");
        f()
    })
    .join()
    .unwrap()
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("overlobby-netns-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
    fn path(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------- fake PoP

struct FakePop {
    child: Child,
    lines: Arc<Mutex<Vec<(u64, String)>>>,
    pubkey: PathBuf,
}

impl FakePop {
    fn start(dir: &Scratch, n: u8, extra: &[&str]) -> Self {
        let ns = format!("pop{n}");
        sh(&format!(
            "ip netns add {ns} && ip link add veth{n} type veth peer name p{n} netns {ns} && \
             ip addr add 10.99.{n}.2/24 dev veth{n} && ip link set veth{n} up && \
             ip -n {ns} addr add 10.99.{n}.1/24 dev p{n} && ip -n {ns} link set p{n} up && ip -n {ns} link set lo up && \
             ip -n {ns} addr add {PLAYER}/32 dev lo && ip -n {ns} addr add {PLAYER2}/32 dev lo && ip -n {ns} addr add 203.0.113.52/32 dev lo"
        ));
        if n == 1 {
            sh("ip route add default via 10.99.1.1");
        }
        let keys = String::from_utf8(Command::new(fake_pop_bin()).arg("keygen").output().unwrap().stdout).unwrap();
        let mut it = keys.lines();
        let key = dir.path(&format!("pop{n}.key"));
        let pubkey = dir.path(&format!("pop{n}.pub"));
        std::fs::write(&key, it.next().unwrap()).unwrap();
        std::fs::write(&pubkey, it.next().unwrap()).unwrap();
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", &ns])
            .arg(fake_pop_bin())
            .arg("serve")
            .args(["--listen", &format!("10.99.{n}.1:7844"), "--pop-id", &n.to_string(), "--tun", "fpop0"])
            .arg("--key")
            .arg(&key)
            .args(["--pool", &POOL1.to_string(), "--pool", &POOL2.to_string()])
            .args(["--endpoint", "1:udp:30001", "--endpoint", "2:tcp:30002", "--endpoint", "3:tcp:30003"])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l2 = lines.clone();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                let (t, rest) = line.split_once(' ').unwrap_or(("0", &line));
                l2.lock().unwrap().push((t.parse().unwrap_or(0), rest.to_string()));
            }
        });
        let p = Self { child, lines, pubkey };
        p.wait_line("ready", Duration::from_secs(5));
        sh(&format!(
            "ip -n {ns} link set fpop0 up && ip -n {ns} route add 198.51.100.0/24 dev fpop0"
        ));
        p
    }

    fn cmd(&mut self, c: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{c}").unwrap();
        stdin.flush().unwrap();
    }

    fn find(&self, pred: impl Fn(&str) -> bool) -> Option<(u64, String)> {
        self.lines.lock().unwrap().iter().find(|(_, l)| pred(l)).cloned()
    }

    fn find_after(&self, t: u64, pred: impl Fn(&str) -> bool) -> Option<(u64, String)> {
        self.lines.lock().unwrap().iter().find(|(ts, l)| *ts >= t && pred(l)).cloned()
    }

    fn count(&self, pred: impl Fn(&str) -> bool) -> usize {
        self.lines.lock().unwrap().iter().filter(|(_, l)| pred(l)).count()
    }

    fn wait_line(&self, prefix: &str, timeout: Duration) -> (u64, String) {
        wait_until(prefix, timeout, || self.find(|l| l.starts_with(prefix)))
    }
}

impl Drop for FakePop {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace().find_map(|w| w.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
}

// ---------------------------------------------------------------- game servers

type Datagrams = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

#[derive(Clone, Default)]
struct Seen {
    udp: Datagrams,
    tcp: Arc<Mutex<Vec<TcpSeen>>>,
}

#[derive(Clone, Debug)]
struct TcpSeen {
    port: u16,
    peer: SocketAddr,
    /// Source address from a PROXY v2 header, if one came first.
    proxy_src: Option<SocketAddrV4>,
    proxy_dst: Option<SocketAddrV4>,
    data: Vec<u8>,
}

/// Parses a PROXY protocol v2 header exactly as the spec lays it out
/// (haproxy proxy-protocol.txt section 2.2), independently of the agent's
/// encoder.
fn parse_proxy_v2(b: &[u8]) -> Option<(Option<(SocketAddrV4, SocketAddrV4)>, usize)> {
    const SIG: [u8; 12] = [0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A];
    if b.len() < 16 || b[..12] != SIG {
        return None;
    }
    if b[12] == 0x20 {
        // LOCAL (the agent's health check): no addresses.
        assert_eq!(&b[13..16], &[0, 0, 0]);
        return Some((None, 16));
    }
    assert_eq!(b[12], 0x21, "version 2, command PROXY");
    assert_eq!(b[13], 0x11, "AF_INET, STREAM");
    let len = u16::from_be_bytes([b[14], b[15]]) as usize;
    assert_eq!(len, 12, "IPv4 address block is 12 bytes");
    let a = &b[16..28];
    let src = SocketAddrV4::new(Ipv4Addr::new(a[0], a[1], a[2], a[3]), u16::from_be_bytes([a[8], a[9]]));
    let dst = SocketAddrV4::new(Ipv4Addr::new(a[4], a[5], a[6], a[7]), u16::from_be_bytes([a[10], a[11]]));
    Some((Some((src, dst)), 28))
}

fn start_servers() -> Seen {
    let seen = Seen::default();
    let u = UdpSocket::bind("0.0.0.0:25001").unwrap();
    let s1 = seen.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((n, peer)) = u.recv_from(&mut buf) else { continue };
            s1.udp.lock().unwrap().push((peer, buf[..n].to_vec()));
            // `SIZE...`: the same bytes back, so the reply is exactly as
            // long as the request (the MTU sweep).
            if buf[..n].starts_with(b"SIZE") {
                let _ = u.send_to(&buf[..n], peer);
                continue;
            }
            let reply = format!("echo {peer} {}", String::from_utf8_lossy(&buf[..n]));
            let _ = u.send_to(reply.as_bytes(), peer);
        }
    });
    for port in [25002u16, 25003] {
        let l = TcpListener::bind(("0.0.0.0", port)).unwrap();
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { continue };
                let s3 = s2.clone();
                std::thread::spawn(move || {
                    let peer = c.peer_addr().unwrap();
                    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut data = Vec::new();
                    let mut buf = [0u8; 65536];
                    // Read until the client's marker line arrives.
                    while !data.ends_with(b"\n") {
                        match c.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => data.extend_from_slice(&buf[..n]),
                        }
                    }
                    let (proxy_src, proxy_dst, skip) = match parse_proxy_v2(&data) {
                        Some((Some((s, d)), n)) => (Some(s), Some(d), n),
                        Some((None, n)) => (None, None, n),
                        None => (None, None, 0),
                    };
                    let body = data[skip..].to_vec();
                    let reply = format!("peer={peer} proxy={proxy_src:?} len={}\n", body.len());
                    s3.tcp.lock().unwrap().push(TcpSeen {
                        port,
                        peer,
                        proxy_src,
                        proxy_dst,
                        data: body.clone(),
                    });
                    let _ = c.write_all(reply.as_bytes());
                    // Echo the body back for bulk tests.
                    let _ = c.write_all(&body);
                });
            }
        });
    }
    seen
}

fn player_udp(ns: &str, from: Ipv4Addr, to: SocketAddrV4, msg: &str) -> Option<String> {
    let msg = msg.to_string();
    in_ns(ns, move || {
        let s = UdpSocket::bind((from, 0)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
        for _ in 0..4 {
            s.send_to(msg.as_bytes(), to).unwrap();
            let mut buf = [0u8; 2048];
            if let Ok((n, _)) = s.recv_from(&mut buf) {
                return Some(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
        }
        None
    })
}

fn player_tcp(ns: &str, from: Ipv4Addr, to: SocketAddrV4, body: Vec<u8>) -> Result<(String, Vec<u8>), String> {
    in_ns(ns, move || {
        let s = socket2_connect(from, to).map_err(|e| format!("connect: {e}"))?;
        let mut s = s;
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(&body).map_err(|e| e.to_string())?;
        s.write_all(b"\n").map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        let nl = out.iter().position(|b| *b == b'\n').ok_or("no reply line")?;
        Ok((String::from_utf8_lossy(&out[..nl]).into_owned(), out[nl + 1..].to_vec()))
    })
}

/// A TCP connect from a chosen source address (std has no bind-then-connect).
fn socket2_connect(from: Ipv4Addr, to: SocketAddrV4) -> std::io::Result<TcpStream> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain socket calls on a fresh descriptor; results checked.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let s = TcpStream::from_raw_fd(fd);
        let sa = |a: SocketAddrV4| libc::sockaddr_in {
            sin_family: libc::AF_INET as u16,
            sin_port: a.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(*a.ip()).to_be(),
            },
            sin_zero: [0; 8],
        };
        let local = sa(SocketAddrV4::new(from, 0));
        if libc::bind(fd, (&local as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, (&tv as *const libc::timeval).cast(), std::mem::size_of::<libc::timeval>() as u32);
        let remote = sa(to);
        if libc::connect(fd, (&remote as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as u32) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(s)
    }
}

// ---------------------------------------------------------------- agent

struct Agent {
    child: Option<Child>,
    runtime: PathBuf,
    log: PathBuf,
}

const CONFIG: &str = r#"log_level = "debug"
[[tunnel]]
id = "1"
local = "127.0.0.1:25001"
[[tunnel]]
id = "2"
local = "127.0.0.1:25002"
proxy_protocol = "off"
[[tunnel]]
id = "3"
local = "127.0.0.1:25003"
proxy_protocol = "v2"
"#;

impl Agent {
    fn command(dir: &Scratch, pops: &[&FakePop], extra: &[&str]) -> Command {
        std::fs::write(dir.path("agent.toml"), CONFIG).unwrap();
        let mut cmd = Command::new(agent_bin());
        cmd.arg("run")
            .arg("--config")
            .arg(dir.path("agent.toml"))
            .arg("--state-dir")
            .arg(dir.path("state"))
            .arg("--runtime-dir")
            .arg(dir.path("run"));
        for (i, p) in pops.iter().enumerate() {
            cmd.args(["--edge", &format!("10.99.{}.1:7844", i + 1)]).arg("--pop-key").arg(&p.pubkey);
        }
        cmd.args(extra);
        cmd
    }

    fn start(dir: &Scratch, pops: &[&FakePop], extra: &[&str]) -> Self {
        Self::spawn(Self::command(dir, pops, extra), dir)
    }

    fn spawn(mut cmd: Command, dir: &Scratch) -> Self {
        let log = dir.path("agent.log");
        let f = std::fs::OpenOptions::new().create(true).append(true).open(&log).unwrap();
        cmd.stdout(f.try_clone().unwrap()).stderr(f).stdin(Stdio::null());
        let child = cmd.spawn().unwrap();
        Self {
            child: Some(child),
            runtime: dir.path("run"),
            log,
        }
    }

    fn status(&self) -> Option<serde_json::Value> {
        let out = Command::new(agent_bin()).args(["status", "--json", "--runtime-dir"]).arg(&self.runtime).output().ok()?;
        serde_json::from_slice(&out.stdout).ok()
    }

    fn wait_serving(&self, links_up: usize) -> serde_json::Value {
        wait_until("agent links up", Duration::from_secs(15), || {
            let s = self.status()?;
            let up = s["links"].as_array()?.iter().filter(|l| l["state"] == "up").count();
            let active = s["links"].as_array()?.iter().any(|l| l["role"] == "active" && l["state"] == "up");
            let tunnels = s["tunnels"].as_array().map_or(0, |t| t.len());
            (up >= links_up && active && tunnels > 0).then_some(s)
        })
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    fn signal(&mut self, sig: &str) -> std::process::ExitStatus {
        sh(&format!("kill -{sig} {}", self.pid()));
        let mut c = self.child.take().unwrap();
        let start = Instant::now();
        loop {
            if let Some(st) = c.try_wait().unwrap() {
                return st;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "agent did not exit after SIG{sig}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if std::thread::panicking() {
            eprintln!("---- agent log ----\n{}", self.log());
        }
    }
}

fn net_snapshot() -> String {
    format!(
        "{}\n{}\n{}\n{}",
        sh_ok("ip -o link show | grep -v veth | sed 's/^[0-9]*: //' | cut -d: -f1"),
        sh_ok("ip rule show"),
        sh_ok("ip route show table all | grep -v 'table local' | grep -v '^local\\|^broadcast'"),
        sh_ok("nft list ruleset")
    )
}

fn json_drops(s: &serde_json::Value, key: &str) -> u64 {
    s["counters"]["link_drops"][key].as_u64().unwrap_or(0)
}

// ---------------------------------------------------------------- tests

/// UDP from a distinct 127.x per player, TCP with PROXY v2 carrying
/// the real player address, TCP without PROXY v2 from 127.x, MSS clamp.
#[test]
fn end_to_end() {
    isolated("end_to_end", || {
        let dir = Scratch::new("e2e");
        let seen = start_servers();
        let pop = FakePop::start(&dir, 1, &["--max-probe", "1336"]);
        let before = net_snapshot();
        let agent = Agent::start(&dir, &[&pop], &[]);
        let s = agent.wait_serving(1);
        assert!(s["tunnels"].as_array().is_some_and(|t| !t.is_empty()));
        assert_eq!(net_snapshot(), before, "the agent changes no network settings");
        let status = std::fs::read_to_string(format!("/proc/{}/status", agent.pid())).unwrap();
        for set in ["CapPrm", "CapEff", "CapBnd"] {
            assert!(status.contains(&format!("{set}:\t0000000000000000")), "started as root, it must give up everything:\n{status}");
        }
        wait_until("inner MTU 1280", Duration::from_secs(5), || (agent.status()?["inner_mtu"] == 1280).then_some(()));

        let r1 = player_udp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30001), "p1").expect("udp player 1");
        let r2 = player_udp("pop1", PLAYER2, SocketAddrV4::new(POOL1, 30001), "p2").expect("udp player 2");
        let (a1, a2) = (shown_ip(&r1), shown_ip(&r2));
        assert!(a1.is_loopback() && a2.is_loopback() && a1 != a2, "distinct 127.x per player: {a1} {a2}");
        assert_ne!(a1, Ipv4Addr::LOCALHOST);
        println!("players shown as {a1} and {a2}");

        // TCP with PROXY v2: exact header, real player address.
        let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).filter(|b| *b != b'\n').collect();
        let (line, echo) = player_tcp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30003), body.clone()).expect("tcp proxy v2");
        assert!(line.contains("proxy=Some(203.0.113.50:"), "{line}");
        assert_eq!(echo.len(), body.len() + 1, "bulk data through the userspace stack");
        let t = seen.tcp.lock().unwrap().iter().rev().find(|t| t.port == 25003 && t.proxy_src.is_some()).cloned().unwrap();
        assert_eq!(t.proxy_dst, Some(SocketAddrV4::new(POOL1, 30003)));
        assert!(t.peer.ip().is_loopback());

        // TCP without PROXY v2: the 127.x address of that player.
        let (line, _) = player_tcp("pop1", PLAYER2, SocketAddrV4::new(POOL1, 30002), b"x".to_vec()).expect("tcp plain");
        assert!(line.contains(&format!("peer={a2}:")), "{line} (expected {a2})");

        // The player's MSS towards the agent's stack is clamped.
        let mss = in_ns("pop1", || {
            let s = socket2_connect(PLAYER, SocketAddrV4::new(POOL1, 30002)).unwrap();
            let mut mss: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: valid int out-parameter.
            unsafe { libc::getsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_MAXSEG, (&mut mss as *mut libc::c_int).cast(), &mut len) };
            mss
        });
        assert!(mss > 0 && mss <= 1240, "player-side MSS {mss}");

        drop(agent);
        assert_eq!(net_snapshot(), before);
    });
}

/// Forged packets never reach the game server, a NAT rebinding is survived
/// without a new handshake, and SIGTERM ends the session in order.
#[test]
fn forgery_rebinding_and_shutdown() {
    isolated("forgery_rebinding_and_shutdown", || {
        let dir = Scratch::new("forge");
        let seen = start_servers();
        let mut pop = FakePop::start(&dir, 1, &[]);
        let mut agent = Agent::start(&dir, &[&pop], &[]);
        agent.wait_serving(1);
        player_udp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30001), "hello").expect("udp echo");

        // Forged packets: each carries a UDP datagram the server must never see.
        let forged = udp_hex(PLAYER2, POOL1, 30001, b"FORGED");
        let n_before = seen.udp.lock().unwrap().len();
        for how in ["bad-mac", "tampered", "bad-version", "unknown-session"] {
            pop.cmd(&format!("inject {how} {forged}"));
        }
        pop.cmd("inject replay");
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            seen.udp.lock().unwrap()[n_before..].iter().all(|(_, d)| d != b"FORGED"),
            "a forged packet reached the game server"
        );
        let s = agent.status().unwrap();
        for k in ["bad_mac", "bad_version", "unknown_session"] {
            assert!(json_drops(&s, k) >= 1, "{k} not counted: {}", s["counters"]);
        }
        assert!(json_drops(&s, "bad_mac") >= 2, "tampered payload must fail the MAC");
        assert!(json_drops(&s, "replay") >= 1, "replay not counted");
        // A valid injected packet does arrive (the harness itself works).
        pop.cmd(&format!("inject valid {}", udp_hex(PLAYER2, POOL1, 30001, b"VALID")));
        wait_until("valid injected packet", Duration::from_secs(3), || {
            seen.udp.lock().unwrap().iter().any(|(_, d)| d == b"VALID").then_some(())
        });

        // NAT rebinding: from now on the agent's packets reach the PoP from
        // another source port (stateless rewrite in both directions).
        let hs = pop.find(|l| l.starts_with("handshake")).unwrap().1;
        let from: SocketAddrV4 = field(&hs, "from").unwrap().parse().unwrap();
        let p = from.port();
        let t0 = mono_ms();
        sh(&format!(
            "nft -f - <<'EOF'\ntable ip rebind {{\n chain out {{\n  type filter hook postrouting priority 100;\n  ip daddr 10.99.1.1 udp sport {p} udp sport set 40404\n }}\n chain in {{\n  type filter hook prerouting priority -300;\n  ip saddr 10.99.1.1 udp dport 40404 udp dport set {p}\n }}\n}}\nEOF"
        ));
        wait_until("PoP sees the rebinding", Duration::from_secs(5), || pop.find_after(t0, |l| l.starts_with("rebind")));
        let r = player_udp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30001), "after-rebind").expect("udp after NAT rebinding");
        assert!(r.contains("after-rebind"));
        let s = agent.status().unwrap();
        assert_eq!(s["links"][0]["state"], "up");
        assert_eq!(pop.count(|l| l.starts_with("handshake")), 1, "rebinding must not need a new handshake");
        sh("nft delete table ip rebind");

        // SIGTERM: exit 0, and the PoP is told.
        let st = agent.signal("TERM");
        assert!(st.success(), "exit status {st:?}");
        wait_until("Close on shutdown", Duration::from_secs(5), || pop.find(|l| l.starts_with("close")));
    });
}

/// The PoP hears whether a game server that only uses UDP runs (tunnel 1), and
/// the checks send nothing to one that does.
#[test]
fn udp_game_server_starts_and_stops() {
    isolated("udp_game_server_starts_and_stops", || {
        let dir = Scratch::new("udpgame");
        let pop = FakePop::start(&dir, 1, &[]);
        let agent = Agent::start(&dir, &[&pop], &[]);
        agent.wait_serving(1);
        let reported = |state: &str, after: u64| {
            wait_until(&format!("tunnel 1 {state}"), Duration::from_secs(40), || {
                pop.find_after(after, |l| l.starts_with("status-report") && field(l, "health").is_some_and(|h| h.split(',').any(|t| t == format!("1:{state}"))))
            })
            .0
        };
        let t = reported("Unreachable", 0);
        let server = UdpSocket::bind("0.0.0.0:25001").unwrap();
        let t = reported("Reachable", t);
        assert!(in_ns("pop1", || {
            let s = UdpSocket::bind(SocketAddrV4::new(PLAYER, 40000)).unwrap();
            s.send_to(b"hi", SocketAddrV4::new(POOL1, 30001)).is_ok()
        }));
        let mut buf = [0; 16];
        server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let (n, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hi", "the player's datagram is the first: the checks send none");
        drop(server);
        reported("Unreachable", t);
    });
}

/// PROXY protocol version 1 on TCP, and version 2 on every UDP datagram.
#[test]
fn proxy_v1_and_udp() {
    isolated("proxy_v1_and_udp", || {
        let dir = Scratch::new("l4proxy");
        let seen = start_servers();
        let pop = FakePop::start(&dir, 1, &[]);
        let cmd = Agent::command(&dir, &[&pop], &[]);
        let config = CONFIG
            .replace("local = \"127.0.0.1:25001\"", "local = \"127.0.0.1:25001\"\nproxy_protocol_udp = \"v2\"")
            .replace("proxy_protocol = \"v2\"", "proxy_protocol = \"v1\"");
        std::fs::write(dir.path("agent.toml"), config).unwrap();
        let agent = Agent::spawn(cmd, &dir);
        agent.wait_serving(1);

        player_tcp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30003), b"hello".to_vec()).expect("tcp proxy v1");
        let t = seen.tcp.lock().unwrap().iter().rev().find(|t| t.port == 25003 && t.data.starts_with(b"PROXY TCP4")).cloned();
        let line = String::from_utf8(t.expect("the player's connection").data).unwrap();
        assert!(line.starts_with("PROXY TCP4 203.0.113.50 198.51.100.1 "), "{line}");
        assert!(line.contains(" 30003\r\n"), "{line}");

        for msg in ["first", "second"] {
            player_udp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30001), msg).expect("a reply");
        }
        let udp = seen.udp.lock().unwrap().clone();
        assert!(udp.len() >= 2);
        for (_, d) in &udp {
            // Version 2, PROXY; AF_INET, DGRAM; 12 address bytes.
            assert_eq!(&d[..16], b"\r\n\r\n\0\r\nQUIT\n\x21\x12\x00\x0c");
            assert_eq!(&d[16..24], &[PLAYER.octets(), POOL1.octets()].concat()[..]);
            assert_eq!(&d[26..28], &30001u16.to_be_bytes());
        }
        assert!(udp.iter().any(|(_, d)| &d[28..] == b"first") && udp.iter().any(|(_, d)| &d[28..] == b"second"));
        drop(agent);
    });
}

/// A player keeps their 127.x address when the agent restarts, even after a
/// crash and with others joining first, so a ban in the game stays with them.
#[test]
fn players_keep_their_address() {
    isolated("players_keep_their_address", || {
        let dir = Scratch::new("l4addr");
        let _seen = start_servers();
        let pop = FakePop::start(&dir, 1, &[]);
        let shown_as = |from: Ipv4Addr| {
            let r = player_udp("pop1", from, SocketAddrV4::new(POOL1, 30001), "hi").expect("a reply");
            shown_ip(&r)
        };
        let mut agent = Agent::start(&dir, &[&pop], &[]);
        agent.wait_serving(1);
        let first = shown_as(PLAYER);
        // Saved once the game server has answered, a moment after the reply.
        wait_until("the address to be saved", Duration::from_secs(5), || {
            let saved = std::fs::read_to_string(dir.path("state/player-addresses.txt")).unwrap_or_default();
            saved.contains(&PLAYER.to_string()).then_some(())
        });
        agent.signal("KILL");

        let mut agent = Agent::start(&dir, &[&pop], &[]);
        let s = agent.wait_serving(1);
        assert_eq!(s["counters"]["loopback_addresses"], serde_json::json!({}), "only who is on now");
        let second = shown_as(PLAYER2);
        assert_ne!(second, first, "a new player must not get the address of an old one");
        assert_eq!(shown_as(PLAYER), first);
        assert_eq!(agent.status().unwrap()["counters"]["loopback_addresses"][PLAYER.to_string()], first.to_string());
        assert!(agent.signal("TERM").success());

        let agent = Agent::start(&dir, &[&pop], &[]);
        agent.wait_serving(1);
        assert_eq!((shown_as(PLAYER2), shown_as(PLAYER)), (second, first));
    });
}

/// The address in "echo IP:PORT ...".
fn shown_ip(reply: &str) -> Ipv4Addr {
    reply.split_whitespace().nth(1).unwrap().split(':').next().unwrap().parse().unwrap()
}

/// TCP buffers stay under `[relay] tcp_buffer_mib` however many players
/// connect, and the connections that fit keep working.
#[test]
fn memory_cap_with_many_idle_and_a_few_busy() {
    isolated("memory_cap_with_many_idle_and_a_few_busy", || {
        const CAP_MIB: u64 = 8;
        let dir = Scratch::new("l4mem");
        let echo = TcpListener::bind("0.0.0.0:25002").unwrap();
        std::thread::spawn(move || {
            for c in echo.incoming().flatten() {
                std::thread::spawn(move || std::io::copy(&mut &c, &mut &c));
            }
        });
        let pop = FakePop::start(&dir, 1, &[]);
        let cmd = Agent::command(&dir, &[&pop], &[]);
        std::fs::write(dir.path("agent.toml"), format!("{CONFIG}[relay]\ntcp_buffer_mib = {CAP_MIB}\n")).unwrap();
        let agent = Agent::spawn(cmd, &dir);
        agent.wait_serving(1);
        let to = SocketAddrV4::new(POOL1, 30002);
        let connect = move || {
            in_ns("pop1", move || {
                let s = socket2_connect(PLAYER, to)?;
                s.set_read_timeout(Some(Duration::from_secs(20)))?;
                s.set_write_timeout(Some(Duration::from_secs(20)))?;
                std::io::Result::Ok(s)
            })
        };
        let rss_kib = || -> u64 {
            let st = std::fs::read_to_string(format!("/proc/{}/status", agent.pid())).unwrap();
            let line = st.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        };
        let echoes = |s: &TcpStream, n: usize| {
            let body: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let (mut w, b2) = (s.try_clone().unwrap(), body.clone());
            let t = std::thread::spawn(move || w.write_all(&b2));
            let mut got = vec![0u8; n];
            (&mut &*s).read_exact(&mut got).unwrap();
            t.join().unwrap().unwrap();
            assert!(got == body, "{n} bytes came back changed");
        };
        let before = rss_kib();

        // Players connect until the memory is all in use.
        let mut players = Vec::new();
        while let Ok(s) = connect() {
            players.push(s);
            assert!(players.len() < 300, "the cap never applied");
        }
        let c = agent.status().unwrap()["counters"].clone();
        let (used, cap) = (c["tcp_buffer_bytes"].as_u64().unwrap(), c["tcp_buffer_cap_bytes"].as_u64().unwrap());
        println!("memory: {} connections, {used} of {cap} bytes", players.len());
        assert_eq!(cap, CAP_MIB << 20);
        assert!(used <= cap && used > cap / 2);
        assert!(players.len() >= 50, "only {} connections fit", players.len());
        assert!(c["drops"]["tcp_memory_full"].as_u64().unwrap() > 0);
        assert!(std::fs::read_to_string(&agent.log).unwrap().contains("refusing new TCP players"));

        // Busy ones, with large and with minimal buffers, next to the idle.
        std::thread::scope(|sc| {
            for s in [&players[0], &players[1], players.last().unwrap()] {
                sc.spawn(|| echoes(s, 4 << 20));
            }
        });
        for s in &players {
            echoes(s, 100);
        }
        // Packet queues and the allocator come on top of the buffers.
        let grown = rss_kib().saturating_sub(before);
        println!("memory: resident memory grew by {grown} KiB");
        assert!(grown < (CAP_MIB + 12) * 1024, "grew by {grown} KiB");

        // Memory comes back when players leave.
        players.truncate(1);
        wait_until("buffers returned", Duration::from_secs(10), || {
            (agent.status()?["counters"]["tcp_buffer_bytes"].as_u64()? < cap / 4).then_some(())
        });
        echoes(&connect().expect("a new player fits again"), 1 << 20);
    });
}

/// Failover: the active PoP goes silent; the standby becomes active with a
/// higher epoch within the dead interval, and traffic flows through it.
#[test]
fn failover_to_standby() {
    isolated("failover_to_standby", || {
        let dir = Scratch::new("failover");
        let _seen = start_servers();
        let mut pop1 = FakePop::start(&dir, 1, &[]);
        let pop2 = FakePop::start(&dir, 2, &[]);
        let agent = Agent::start(&dir, &[&pop1, &pop2], &[]);
        let s = agent.wait_serving(2);
        let active = s["links"].as_array().unwrap().iter().find(|l| l["role"] == "active").unwrap();
        assert_eq!(active["pop"], 1, "the first --edge is preferred");
        let e1: u64 = pop1
            .find(|l| l.starts_with("keepalive") && l.contains("active=1"))
            .and_then(|(_, l)| field(&l, "epoch").and_then(|e| e.parse().ok()))
            .unwrap();
        assert!(pop2.find(|l| l.starts_with("keepalive") && l.contains("active=1")).is_none());
        let r = player_udp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30001), "before").expect("udp via pop1");
        assert!(r.contains("before"));

        let t0 = mono_ms();
        pop1.cmd("silence");
        let (t1, line) = wait_until("standby becomes active", Duration::from_secs(5), || {
            pop2.find_after(t0, |l| l.starts_with("keepalive") && l.contains("active=1"))
        });
        let e2: u64 = field(&line, "epoch").unwrap().parse().unwrap();
        let gap = t1 - t0;
        println!("failover: PoP 2 active {gap} ms after PoP 1 went silent (epoch {e1} -> {e2})");
        assert!(e2 > e1, "new epoch must be higher");
        assert!(gap <= 1500, "failover took {gap} ms (dead interval 750 ms)");
        let s = agent.status().unwrap();
        let reported = s["last_failover"]["gap_ms"].as_u64().unwrap();
        println!("failover: agent reports {reported} ms without the active link");
        assert!((700..=1500).contains(&reported), "reported gap {reported}");
        assert_eq!(s["last_failover"]["to_pop"], 2);
        // The new active PoP hears of the failover at once (TLV 7), not at
        // the next 30 s report.
        let (t2, _) = wait_until("status report with the failover", Duration::from_secs(3), || {
            pop2.find_after(t0, |l| l.starts_with("status-report") && l.contains("last_failover=Some((1, 2,"))
        });
        assert!(t2 - t1 < 1500, "status report {} ms after the failover", t2 - t1);
        let r = player_udp("pop2", PLAYER, SocketAddrV4::new(POOL2, 30001), "after").expect("udp via pop2");
        assert!(r.contains("after"));
    });
}

/// The host's own address changes (DHCP, Wi-Fi): the links must not stay
/// bound to the old one.
#[test]
fn links_survive_a_new_host_address() {
    isolated("links_survive_a_new_host_address", || {
        let dir = Scratch::new("readdress");
        let _seen = start_servers();
        let pop = FakePop::start(&dir, 1, &[]);
        let agent = Agent::start(&dir, &[&pop], &[]);
        agent.wait_serving(1);
        sh("ip addr del 10.99.1.2/24 dev veth1");
        std::thread::sleep(Duration::from_secs(2));
        sh("ip addr add 10.99.1.9/24 dev veth1 && ip route add default via 10.99.1.1");
        wait_until("the link from the new address", Duration::from_secs(10), || {
            pop.find(|l| (l.starts_with("handshake") || l.starts_with("rebind")) && l.contains("10.99.1.9:"))
        });
        agent.wait_serving(1);
        let r = player_udp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30001), "moved").expect("udp after the address change");
        assert!(r.contains("moved"));
    });
}

/// Measured selection from an unsigned PoP list: both PoPs
/// get a warm link.
#[test]
fn pop_list_two_warm_links() {
    isolated("pop_list_two_warm_links", || {
        let dir = Scratch::new("poplist");
        let _seen = start_servers();
        let pop1 = FakePop::start(&dir, 1, &[]);
        let pop2 = FakePop::start(&dir, 2, &[]);
        let key = |p: &FakePop| std::fs::read_to_string(&p.pubkey).unwrap().trim().to_string();
        let list = format!(
            r#"{{"serial":1,"pops":[{{"id":1,"name":"edge1","addr":"10.99.1.1","port":7844,"key":"{}"}},{{"id":2,"name":"edge2","addr":"10.99.2.1","port":7844,"key":"{}"}}]}}"#,
            key(&pop1),
            key(&pop2)
        );
        std::fs::write(dir.path("pops.json"), list).unwrap();
        // Without the flag the unsigned list is refused.
        let out = Agent::command(&dir, &[], &["--pop-list", dir.path("pops.json").to_str().unwrap()]).output().unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--insecure-pop-list"));
        let mut agent = Agent::start(&dir, &[], &["--pop-list", dir.path("pops.json").to_str().unwrap(), "--insecure-pop-list"]);
        let s = agent.wait_serving(2);
        let mut pops: Vec<u64> = s["links"].as_array().unwrap().iter().filter_map(|l| l["pop"].as_u64()).collect();
        pops.sort_unstable();
        assert_eq!(pops, vec![1, 2]);

        // The next start connects to both before it has measured anything.
        assert!(agent.signal("TERM").success());
        let before = agent.log();
        assert!(before.find("measured 2 PoPs").unwrap() < before.find("link up").unwrap(), "the first start measures first");
        let agent = Agent::start(&dir, &[], &["--pop-list", dir.path("pops.json").to_str().unwrap(), "--insecure-pop-list"]);
        agent.wait_serving(2);
        let log = wait_until("the first measurement", Duration::from_secs(5), || {
            let log = agent.log()[before.len()..].to_string();
            log.contains("measured 2 PoPs").then_some(log)
        });
        let (connecting, _) = log.split_once("measured 2 PoPs").unwrap();
        assert_eq!(connecting.matches("opening link to").count(), 2);
        assert!(connecting.contains("active link is now PoP"), "online before the measurement ended");
    });
}

/// One request to the agent's local page, and the JSON it answers.
fn local_http(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> serde_json::Value {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap()
}

/// One call to the agent's local page, as the page makes it: with a token
/// traded for the ticket of a link from `overlobby open`.
fn local_api(dir: &Scratch, method: &str, path: &str, body: &str) -> serde_json::Value {
    let out = Command::new(agent_bin())
        .args(["open", "--no-browser", "--config"])
        .arg(dir.path("agent.toml"))
        .arg("--state-dir")
        .arg(dir.path("state"))
        .arg("--runtime-dir")
        .arg(dir.path("run"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let link = text.split_whitespace().find(|w| w.starts_with("http://127.0.0.1:")).unwrap_or_else(|| panic!("no link: {text} {}", String::from_utf8_lossy(&out.stderr)));
    let (origin, ticket) = link.split_once("/#ticket=").unwrap();
    let port: u16 = origin.rsplit_once(':').unwrap().1.parse().unwrap();
    let session = local_http(port, "POST", "/local/v1/session", None, &format!(r#"{{"ticket":"{ticket}"}}"#));
    local_http(port, method, path, session["token"].as_str(), body)
}

/// The host chooses the locations in the app: the agent moves at once, and
/// still uses them after a restart.
#[test]
fn locations_chosen_in_the_app() {
    isolated("locations_chosen_in_the_app", || {
        let dir = Scratch::new("chosen");
        let _seen = start_servers();
        let pops = [FakePop::start(&dir, 1, &[]), FakePop::start(&dir, 2, &[])];
        let entries: Vec<String> = (1..)
            .zip(&pops)
            .map(|(i, p)| {
                let key = std::fs::read_to_string(&p.pubkey).unwrap();
                format!(r#"{{"id":{i},"name":"edge{i}","site":"s{i}","addr":"10.99.{i}.1","port":7844,"key":"{}"}}"#, key.trim())
            })
            .collect();
        std::fs::write(dir.path("pops.json"), format!(r#"{{"serial":1,"pops":[{}]}}"#, entries.join(","))).unwrap();
        let list = dir.path("pops.json");
        let args = ["--pop-list", list.to_str().unwrap(), "--insecure-pop-list"];
        let in_use = |dir: &Scratch| {
            let c = local_api(dir, "GET", "/local/v1/connections", "");
            let id = c["locations"].as_array().unwrap().iter().find(|l| l["in_use"] == true).and_then(|l| l["id"].as_u64());
            (id, c["choice"].clone())
        };

        let mut agent = Agent::start(&dir, &[], &args);
        agent.wait_serving(2);
        let (id, choice) = in_use(&dir);
        assert_eq!(choice["automatic"], true);
        let was = id.unwrap();
        let to = 3 - was;
        let body = format!(r#"{{"automatic":false,"primary":{to},"backup":{was}}}"#);
        let want: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(local_api(&dir, "POST", "/local/v1/locations", &body), want);
        wait_until("the chosen location in use", Duration::from_secs(3), || (in_use(&dir) == (Some(to), want.clone())).then_some(()));
        let same = format!(r#"{{"automatic":false,"primary":{to},"backup":{to}}}"#);
        assert_eq!(local_api(&dir, "POST", "/local/v1/locations", &same)["error"]["code"], "same_place");

        assert!(agent.signal("TERM").success());
        let agent = Agent::start(&dir, &[], &args);
        agent.wait_serving(2);
        assert_eq!(in_use(&dir), (Some(to), want));
        assert_eq!(local_api(&dir, "POST", "/local/v1/locations", r#"{"automatic":true}"#)["automatic"], true);
        assert!(!dir.path("state/locations.toml").exists());
        assert_eq!(in_use(&dir).0, Some(to), "nobody is moved without a reason");
    });
}

/// Builds an IPv4 UDP packet (checksums filled in) as hex for `inject`.
fn udp_hex(src: Ipv4Addr, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> String {
    let total = 28 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let sum = |b: &[u8], mut acc: u32| {
        for c in b.chunks(2) {
            acc += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        }
        acc
    };
    let fold = |mut a: u32| {
        while a > 0xffff {
            a = (a & 0xffff) + (a >> 16);
        }
        !(a as u16)
    };
    let c = fold(sum(&p[..20], 0));
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&40000u16.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let mut acc = sum(&src.octets(), 0);
    acc = sum(&dst.octets(), acc) + 17 + (8 + payload.len()) as u32;
    let c = fold(sum(&p[20..], acc));
    p[26..28].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
    p.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------- MTU sweep

/// Sends UDP payloads of every size from 1200 to 1472 bytes (inner packets
/// of 1228 to 1500) through a path of MTU 1500, and checks what
/// the agent promises: every packet that fits the inner MTU
/// (1500 - 56 = 1444) comes back whole and the game server's reply is never
/// fragmented (overlobby-edge drops inner fragments); larger ones are dropped
/// by the PoP.
#[test]
fn mtu_sweep() {
    isolated("mtu_sweep", sweep);
}

fn sweep() {
    let dir = Scratch::new("mtu");
    let _seen = start_servers();
    let pop = FakePop::start(&dir, 1, &[]);
    let agent = Agent::start(&dir, &[&pop], &[]);
    agent.wait_serving(1);
    let mtu = wait_until("inner MTU probed", Duration::from_secs(10), || {
        let m = agent.status()?["inner_mtu"].as_u64()?;
        // The PoP has it too (keepalive TLV 1, until acknowledged).
        pop.find(|l| l.starts_with("keepalive") && l.contains(&format!("inner_mtu=Some({m})"))).map(|_| m)
    });
    assert_eq!(mtu, 1444, "a 1500-byte path carries 1444-byte inner packets");
    let to = SocketAddrV4::new(POOL1, 30001);
    let (ok, lost) = in_ns("pop1", move || {
        let s = UdpSocket::bind((PLAYER, 0)).unwrap();
        let (mut ok, mut lost) = (Vec::new(), Vec::new());
        for size in 1200..=1472usize {
            let mut msg = vec![b'x'; size];
            msg[..4].copy_from_slice(b"SIZE");
            msg[4..8].copy_from_slice(&(size as u32).to_be_bytes());
            let fits = size + 28 <= mtu as usize;
            s.set_read_timeout(Some(Duration::from_millis(if fits { 500 } else { 150 }))).unwrap();
            let mut got = false;
            for _ in 0..(if fits { 3 } else { 1 }) {
                s.send_to(&msg, to).unwrap();
                let mut buf = [0u8; 2048];
                // Skip late replies to earlier sizes.
                while let Ok((n, _)) = s.recv_from(&mut buf) {
                    if buf[..n] == msg[..] {
                        got = true;
                        break;
                    }
                }
                if got {
                    break;
                }
            }
            if got { ok.push(size) } else { lost.push(size) }
        }
        (ok, lost)
    });
    let fits = |n: &usize| n + 28 <= mtu as usize;
    let fragments = pop.count(|l| l.starts_with("drop fragment"));
    println!(
        "mtu: {} sizes echoed ({:?}..={:?}), {} lost, {fragments} fragmented replies",
        ok.len(),
        ok.first(),
        ok.last(),
        lost.len()
    );
    assert_eq!(fragments, 0, "a reply was fragmented: {:?}", pop.find(|l| l.starts_with("drop fragment")));
    let missing: Vec<usize> = lost.iter().copied().filter(fits).collect();
    assert!(missing.is_empty(), "sizes that fit the inner MTU got no reply: {missing:?}");
    assert!(ok.iter().all(fits), "sizes above the inner MTU must be dropped at the PoP");
    assert!(pop.count(|l| l.starts_with("drop oversize")) > 0);
}

/// Player reports from the PoP: the agent joins them to its flows, adds its
/// link and the game server's ping, and shows them with the control plane
/// nowhere (`overlobby players`, the status report to the PoP).
#[test]
fn players_from_pop_reports() {
    isolated("players_from_pop_reports", || {
        let dir = Scratch::new("players");
        let _seen = start_servers();
        let mut pop = FakePop::start(&dir, 1, &[]);
        let agent = Agent::start(&dir, &[&pop], &[]);
        agent.wait_serving(1);
        // A flow for PLAYER, then a report about it and about a stranger.
        let r = player_udp("pop1", PLAYER, SocketAddrV4::new(POOL1, 30001), "hi").expect("udp");
        assert!(r.contains("hi"));
        let port = in_ns("pop1", || {
            let s = UdpSocket::bind((PLAYER, 40000)).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(700))).unwrap();
            s.send_to(b"hello", SocketAddrV4::new(POOL1, 30001)).unwrap();
            let mut buf = [0u8; 512];
            s.recv_from(&mut buf).map(|_| 40000).unwrap_or(0)
        });
        assert_eq!(port, 40000);
        pop.cmd(&format!(
            "players udp/{PLAYER}:40000/{POOL1}:30001/1/1/31200/tcp_live udp/192.0.2.9:1/{POOL1}:30001/1/1/5000/tcp_live"
        ));
        let players = |json: bool| {
            let mut c = Command::new(agent_bin());
            c.arg("players").arg("--runtime-dir").arg(&agent.runtime);
            if json {
                c.arg("--json");
            }
            String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
        };
        let doc: serde_json::Value = wait_until("players reported", Duration::from_secs(5), || {
            let v: serde_json::Value = serde_json::from_str(&players(true)).ok()?;
            (v["reporting"] == true).then_some(v)
        });
        assert_eq!(doc["control_plane_needed"], false);
        let list = doc["players"].as_array().unwrap();
        let p = list.iter().find(|p| p["player"] == format!("{PLAYER}:40000")).expect("reported player listed");
        assert_eq!(p["legs"]["player"]["rtt_ms"], 31.2);
        assert_eq!(p["legs"]["link"]["state"], "ok");
        assert!(p["estimate_ms"].as_f64().unwrap() >= 31.2);
        assert!(list.iter().all(|p| p["player"] != "192.0.2.9:1"), "a flow the agent does not have is not shown");
        let text = players(false);
        assert!(text.contains(&format!("{PLAYER}:40000")) && text.contains("ping 31.2 ms (live)"), "{text}");
        // The status report tells the PoP the keepalive variation and the
        // game server's ping (tunnel 1 is UDP only: not measurable, 0).
        wait_until("rttvar in keepalives", Duration::from_secs(3), || {
            pop.find(|l| l.starts_with("keepalive") && l.contains("rttvar_us=Some("))
        });
        wait_until("local RTT reported", Duration::from_secs(8), || {
            pop.find(|l| l.starts_with("status-report") && field(l, "local_rtt_us").is_some_and(|v| v.split(',').any(|t| t.starts_with("2:") && t != "2:0")))
        });
        // Reports stop: the samples go within 6 s.
        pop.cmd("players");
        wait_until("samples expire", Duration::from_secs(10), || {
            let v: serde_json::Value = serde_json::from_str(&players(true)).ok()?;
            (v["reporting"] == false).then_some(())
        });
    });
}
