//! Boost routing end to end: the real program with a real
//! adapter, against two small stand-ins for PoPs in another network
//! namespace. The game's own choice, PoP 1, is far away; PoP 2 is near and
//! holds the host's link.
//!
//! ```text
//!  this namespace (game, boost0)          "net" namespace
//!  10.99.1.2  ─────────────────────────  10.99.1.1
//!  default via 10.99.1.1                 agents 10.98.0.1, .2   pool 198.51.100.1, .2
//! ```
//!
//! Needs unprivileged user namespaces, like `netns.rs`.

#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use overlobby_proto::control::{self, ControlMessage, PoolAddress, Pong};
use overlobby_proto::keys::PublicKey;
use overlobby_proto::poplist::{PopEntry, PopList, PopListSigningKey, PopState};

const INNER_ENV: &str = "OVERLOBBY_NETNS_INNER";
const WEB: u16 = 8080;

fn sh(cmd: &str) -> String {
    let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
    assert!(out.status.success(), "`{cmd}` failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn wait_until<T>(what: &str, limit: Duration, mut f: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Set where each PoP has one address, for games too.
const ONE_IP_ENV: &str = "OVERLOBBY_TEST_ONE_IP";

fn agent_addr(pop: u16) -> Ipv4Addr {
    if std::env::var_os(ONE_IP_ENV).is_some() {
        return pool(pop);
    }
    Ipv4Addr::new(10, 98, 0, pop as u8)
}

fn pool(pop: u16) -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, pop as u8)
}

/// Who reached which PoP: transport, PoP, the player's address there.
type Seen = Arc<Mutex<Vec<(&'static str, u16, Ipv4Addr, Vec<u8>)>>>;

fn start_pops(seen: &Seen) {
    let seen = seen.clone();
    std::thread::spawn(move || {
        let ns = std::fs::File::open("/run/netns/net").unwrap();
        // SAFETY: setns on a valid namespace descriptor, for this thread and those it starts.
        assert_eq!(unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
        for pop in [1u16, 2] {
            let s = UdpSocket::bind((agent_addr(pop), 7844)).unwrap();
            std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                loop {
                    let (n, from) = s.recv_from(&mut buf).unwrap();
                    let Ok(ControlMessage::Ping(p)) = control::decode_packet(&buf[..n]).map(|p| p.message) else { continue };
                    let s = s.try_clone().unwrap();
                    std::thread::spawn(move || {
                        // PoP 1 is far away.
                        std::thread::sleep(Duration::from_millis(if pop == 1 { 60 } else { 5 }));
                        let mut out = [0u8; 64];
                        let n = control::encode_unauthenticated(&ControlMessage::Pong(Pong { nonce: p.nonce, pop_id: pop, draining: false }), &mut out).unwrap();
                        s.send_to(&out[..n], from).unwrap();
                    });
                }
            });
            let l = TcpListener::bind((agent_addr(pop), WEB)).unwrap();
            std::thread::spawn(move || l.incoming().for_each(|c| answer(c.unwrap(), pop)));

            let (s, seen2) = (UdpSocket::bind((pool(pop), 30001)).unwrap(), seen.clone());
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                loop {
                    let (n, from) = s.recv_from(&mut buf).unwrap();
                    let SocketAddr::V4(v4) = from else { panic!() };
                    seen2.lock().unwrap().push(("udp", pop, *v4.ip(), buf[..n].to_vec()));
                    s.send_to(&buf[..n], from).unwrap();
                }
            });
            for port in [30002, 25565] {
                let (l, seen2) = (TcpListener::bind((pool(pop), port)).unwrap(), seen.clone());
                std::thread::spawn(move || {
                    for c in l.incoming() {
                        let (mut c, seen3) = (c.unwrap(), seen2.clone());
                        std::thread::spawn(move || {
                            let SocketAddr::V4(from) = c.peer_addr().unwrap() else { panic!() };
                            let mut buf = vec![0u8; 65_536];
                            let mut first = true;
                            while let Ok(n @ 1..) = c.read(&mut buf) {
                                if std::mem::take(&mut first) {
                                    seen3.lock().unwrap().push(("tcp", pop, *from.ip(), buf[..n].to_vec()));
                                }
                                c.write_all(&buf[..n]).unwrap();
                            }
                        });
                    }
                });
            }
        }
        loop {
            std::thread::park();
        }
    });
}

/// PoPs told that this player comes through boost routing.
static TOLD: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());

/// `/v1/endpoint` and `/v1/status` as a PoP answers them.
fn answer(mut c: TcpStream, pop: u16) {
    let mut req = Vec::new();
    let mut buf = [0u8; 2048];
    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut buf) {
            Ok(n @ 1..) => req.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
    let req = String::from_utf8_lossy(&req).into_owned();
    let path = req.split(' ').nth(1).unwrap();
    if path == "/v1/boost" {
        TOLD.lock().unwrap().push(pop);
    }
    let other = 3 - pop;
    let host = format!(r#"{{"state":"online","pop_id":{pop},"mesh":true,"links":[{{"pop_id":2,"role":"active","agent_rtt_ms":4.0}}],"pop_rtt_ms":{{"{other}":50.0}}}}"#);
    let body = match path {
        "/v1/endpoint/1/udp/30001" | "/v1/endpoint/1/tcp/30002" | "/v1/status/cozy-otter" => host,
        "/v1/endpoint/1/tcp/25565" => r#"{"state":"shared"}"#.into(),
        _ => r#"{"state":"not_found"}"#.into(),
    };
    let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

struct Boost(Child);

impl Drop for Boost {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_boost(dir: &Path) -> Boost {
    let sk = PopListSigningKey::from_seed(&[5; 32]);
    let pops = [1u16, 2].map(|id| PopEntry {
        id,
        state: PopState::Active,
        static_key: PublicKey::from_bytes([id as u8; 32]),
        name: format!("Location {id}"),
        region: String::new(),
        https_host: format!("pop{id}.example"),
        agent_addrs_v4: vec![agent_addr(id)],
        agent_addrs_v6: vec![],
        pool_addrs: vec![PoolAddress { pool_id: 1, addr: pool(id) }],
        site: String::new(),
    });
    let list = PopList { serial: 1, issued_at: 1, pops: pops.to_vec(), ..PopList::default() };
    std::fs::write(dir.join("pops"), list.sign(&sk).unwrap().to_bytes()).unwrap();
    std::fs::write(dir.join("key"), sk.verifying_key().to_base64()).unwrap();
    std::fs::write(dir.join("agent.toml"), "log_level = \"debug\"\n").unwrap();
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let log = std::fs::File::create(dir.join("log")).unwrap();
    let at = |n: &str| dir.join(n).display().to_string();
    let child = Command::new(env!("CARGO_BIN_EXE_overlobby"))
        .args(["boost", "--config", &at("agent.toml"), "--state-dir", &at("state"), "--runtime-dir", &at("run")])
        .args(["--pop-list", &at("pops"), "--pop-list-key", &at("key"), "--plain-port", &WEB.to_string()])
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    Boost(child)
}

fn udp(to: Ipv4Addr, msg: &[u8]) -> UdpSocket {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect((to, 30001)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    echo(&s, msg);
    s
}

/// One datagram there and back; nothing is sent twice.
fn echo(s: &UdpSocket, msg: &[u8]) {
    s.send(msg).unwrap();
    let mut buf = [0u8; 2048];
    let n = s.recv(&mut buf).expect("no answer");
    assert_eq!(&buf[..n], msg);
}

fn scenario(dir: &Path) {
    sh("ip netns add net && ip link add out type veth peer name in netns net && \
        ip addr add 10.99.1.2/24 dev out && ip link set out up && ip route add default via 10.99.1.1 && \
        ip -n net addr add 10.99.1.1/24 dev in && ip -n net link set in up && ip -n net link set lo up && \
        for i in 1 2; do ip -n net addr add 10.98.0.$i/32 dev lo && ip -n net addr add 198.51.100.$i/32 dev lo; done");
    let seen = Seen::default();
    start_pops(&seen);
    let me = Ipv4Addr::new(10, 99, 1, 2);
    let place = |what: &[u8]| {
        let s = seen.lock().unwrap();
        let hits: Vec<_> = s.iter().filter(|(.., d)| d.starts_with(what)).collect();
        assert!(!hits.is_empty(), "nobody got {what:?}");
        assert!(hits.iter().all(|h| h.2 == me), "the host must see the player's own address: {hits:?}");
        (hits.len(), hits.iter().map(|h| h.1).collect::<HashSet<_>>())
    };
    let status = || std::fs::read_to_string(dir.join("boost/status.json")).unwrap_or_default();
    let via_boost = |a: Ipv4Addr| sh(&format!("ip route get {a}")).contains("dev boost0");

    let mut boost = start_boost(dir);
    wait_until("routes", Duration::from_secs(10), || (via_boost(pool(1)) && via_boost(pool(2))).then_some(()));
    // Only players' addresses.
    assert!(!via_boost(Ipv4Addr::new(10, 98, 0, 1)) && !via_boost(Ipv4Addr::new(198, 51, 100, 3)) && !via_boost(Ipv4Addr::new(1, 1, 1, 1)));
    wait_until("the round trips", Duration::from_secs(10), || std::fs::read_to_string(dir.join("log")).unwrap().contains("round trips").then_some(()));

    // Somebody else's question to a PoP (the agent's, a browser's) passes
    // through where the address is the same, and is no game.
    let mut c = TcpStream::connect((agent_addr(1), WEB)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c.write_all(b"GET /v1/status/cozy-otter HTTP/1.1\r\n\r\n").unwrap();
    let mut page = String::new();
    c.read_to_string(&mut page).unwrap();
    assert!(page.contains(r#""pop_id":1"#), "{page}");

    // The game says PoP 1; the first datagram already enters at PoP 2, once.
    let s = udp(pool(1), b"first");
    assert_eq!(place(b"first"), (1, HashSet::from([2])));
    wait_until("PoP 2 to be told", Duration::from_secs(5), || (*TOLD.lock().unwrap() == [2]).then_some(()));
    echo(&s, b"second");
    assert_eq!(place(b"second"), (1, HashSet::from([2])));
    let text = wait_until("the status", Duration::from_secs(5), || Some(status()).filter(|s| s.contains(r#""location":"Location 2""#)));
    let saved = serde_json::from_str::<serde_json::Value>(&text).unwrap()["saved_ms"].as_u64().unwrap();
    assert!((80..140).contains(&saved), "60+50 against 5: {text}");
    let way = wait_until("the numbers", Duration::from_secs(12), || {
        let v = serde_json::from_str::<serde_json::Value>(&status()).ok()?;
        (!v["way"]["history"]["up_bps"].as_array()?.is_empty()).then(|| v["way"].clone())
    });
    assert_eq!((&way["usual"], &way["home"]), (&"Location 1".into(), &"Location 2".into()), "{way}");
    assert_eq!((way["between_ms"].as_f64(), way["host_ms"].as_f64()), (Some(0.0), Some(4.0)), "{way}");
    assert!(way["history"]["ping_ms"][0].as_f64().is_some_and(|ms| ms < 50.0), "{way}");

    // TCP, with more data than any buffer.
    let mut t = TcpStream::connect((pool(1), 30002)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut data = b"bulk".to_vec();
    data.resize(3 << 20, 7);
    let (mut w, d) = (t.try_clone().unwrap(), data.clone());
    let writer = std::thread::spawn(move || w.write_all(&d).unwrap());
    let mut back = vec![0; data.len()];
    t.read_exact(&mut back).unwrap();
    writer.join().unwrap();
    assert!(back == data);
    assert_eq!(place(b"bulk"), (1, HashSet::from([2])));
    drop(t);

    // Minecraft Java: the hostname says which game it is.
    let name = b"cozy-otter.play.example";
    let mut hello = vec![(name.len() + 6) as u8, 0, 0x2f, name.len() as u8];
    hello.extend(name);
    hello.extend([0x63, 0xdd, 2]);
    let mut t = TcpStream::connect((pool(1), 25565)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    t.write_all(&hello).unwrap();
    let mut back = vec![0; hello.len()];
    t.read_exact(&mut back).unwrap();
    assert_eq!(back, hello);
    assert_eq!(place(&hello), (1, HashSet::from([2])));
    drop(t);

    // The player wants PoP 1, the longer way: new connections enter there, by
    // port and by hostname, and the open one stays.
    let log = || std::fs::read_to_string(dir.join("log")).unwrap();
    let changes = || log().matches("the location to enter at was changed").count();
    std::fs::write(dir.join("state/boost.toml"), "on = true\nlocation = 1\n").unwrap();
    wait_until("the choice", Duration::from_secs(10), || (changes() == 1).then_some(()));
    echo(&s, b"open");
    assert_eq!(place(b"open"), (1, HashSet::from([2])));
    udp(pool(1), b"chosen");
    assert_eq!(place(b"chosen"), (1, HashSet::from([1])));
    // Another port in it, to tell it from the first.
    let port = hello.len() - 3;
    hello[port] = 0x64;
    let mut t = TcpStream::connect((pool(1), 25565)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    t.write_all(&hello).unwrap();
    t.read_exact(&mut vec![0; hello.len()]).unwrap();
    assert_eq!(place(&hello), (1, HashSet::from([1])));
    drop(t);
    std::fs::write(dir.join("state/boost.toml"), "on = true\n").unwrap();
    wait_until("the choice to go", Duration::from_secs(10), || (changes() == 2).then_some(()));
    udp(pool(1), b"automatic");
    assert_eq!(place(b"automatic"), (1, HashSet::from([2])));

    // Pings show the real distance.
    if let Ok(o) = Command::new("ping").args(["-c1", "-W3", &pool(1).to_string()]).output() {
        let o = String::from_utf8_lossy(&o.stdout).into_owned();
        let ms = o.split("time=").nth(1).and_then(|t| t.split(' ').next()).and_then(|t| t.parse::<f64>().ok());
        assert!(ms.is_some_and(|ms| (60.0..120.0).contains(&ms)), "{o}");
    }

    // Off: the open game goes on as it was, new ones go where they say.
    std::fs::write(dir.join("state/boost.toml"), "on = false\n").unwrap();
    wait_until("the idle route to go", Duration::from_secs(10), || (!via_boost(pool(2))).then_some(()));
    assert!(via_boost(pool(1)));
    assert!(status().contains(r#""off""#));
    echo(&s, b"still");
    assert_eq!(place(b"still"), (1, HashSet::from([2])));
    udp(pool(1), b"fresh");
    assert_eq!(place(b"fresh"), (1, HashSet::from([1])));

    // On again, then stopped below: nothing stays behind.
    std::fs::write(dir.join("state/boost.toml"), "on = true\n").unwrap();
    wait_until("the route to come back", Duration::from_secs(10), || via_boost(pool(2)).then_some(()));
    // PoP 2 goes down. A friend who comes back to its address, as a saved one
    // would, gets in at the first try. Answers are used for a minute.
    sh("ip -n net addr del 198.51.100.2/32 dev lo; ip -n net addr del 10.98.0.2/32 dev lo; \
        ip -n net route add blackhole 198.51.100.2/32; ip -n net route add blackhole 10.98.0.2/32");
    udp(pool(2), b"rescued");
    assert_eq!(place(b"rescued"), (1, HashSet::from([1])));

    // SAFETY: signals our own child.
    unsafe { libc::kill(boost.0.id() as i32, libc::SIGTERM) };
    assert!(boost.0.wait().unwrap().success());
    assert!(!via_boost(pool(1)) && !sh("ip link").contains("boost0"));
    udp(pool(1), b"plain");
    assert_eq!(place(b"plain"), (1, HashSet::from([1])));
}

#[test]
fn games_enter_at_the_best_pop() {
    isolated("games_enter_at_the_best_pop", false);
}

#[test]
fn games_enter_at_the_best_pop_with_one_address_each() {
    isolated("games_enter_at_the_best_pop_with_one_address_each", true);
}

fn isolated(name: &str, one_ip: bool) {
    if std::env::var_os(INNER_ENV).is_none() {
        if !Command::new("unshare").args(["-Urnm", "true"]).status().is_ok_and(|s| s.success()) {
            eprintln!("SKIPPED {name}: user namespaces are not available (unshare -Urnm failed)");
            return;
        }
        let mut cmd = Command::new("unshare");
        if one_ip {
            cmd.env(ONE_IP_ENV, "1");
        }
        let st = cmd
            .args(["-Urnm", "--propagation", "private"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(INNER_ENV, "1")
            .status()
            .unwrap();
        assert!(st.success(), "{name} failed inside its namespace");
        return;
    }
    sh("mount -t tmpfs none /run && mkdir -p /run/netns && ip link set lo up");
    let dir = PathBuf::from("/run/boost-test");
    std::fs::create_dir_all(&dir).unwrap();
    let r = std::panic::catch_unwind(|| scenario(&dir));
    if let Err(e) = r {
        eprintln!("--- log of `overlobby boost`\n{}", std::fs::read_to_string(dir.join("log")).unwrap_or_default());
        std::panic::resume_unwind(e);
    }
}
