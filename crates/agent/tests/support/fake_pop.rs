//! A fake PoP for the agent's integration tests, built from crates/proto's
//! responder side. It is the executable statement of what the agent
//! expects from the edge (README.md "What the agent expects from the
//! edge"): handshake, keepalive acks, tunnel list, MTU probe acks, pongs,
//! data both ways, NAT rebinding, draining and silence.
//!
//! ```text
//! fake-pop keygen                       private key, then public key (base64)
//! fake-pop serve --listen ADDR:PORT --key FILE --pop-id N
//!                [--tun NAME] [--pool ADDR]... [--endpoint T:PROTO:PORT[:COUNT[:ALIAS]]]...
//!                [--config-version N] [--max-probe BYTES]
//! ```
//!
//! Prints one event per line to stdout: `<CLOCK_MONOTONIC ms> <event> k=v...`.
//! Commands on stdin: `silence`, `resume`, `drain`, `undrain`,
//! `inject bad-mac|tampered|replay|bad-version|unknown-session|valid HEX`,
//! `players [SAMPLE...]`, `close`, `quit`.
//!
//! As overlobby-edge's data path: each session's inner MTU starts at 1400 and
//! follows the agent's keepalive `inner_mtu` (1280..=1444); a player packet
//! longer than it is not sent to the agent (`drop oversize`), and an inner
//! IP fragment from the agent is not delivered (`drop fragment`).
//!
//! `players` sends a `PlayerReport` on the current session
//! now and every 2 s, until `players` with no samples. A sample is
//! `proto/player/public/entry/via/rtt_us[/method[/mesh_rtt_us]]`, for example
//! `udp/203.0.113.50:40000/198.51.100.1:30001/2/1/31200/tcp_live/9800`.

use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use overlobby_proto::control::{
    self, CloseReason, ControlMessage, EndpointRecord, FixedText, KeepaliveAck, PoolAddress, ENDPOINT_HOSTNAME_ROUTED,
};
use overlobby_proto::envelope::{Envelope, Header, Kind};
use overlobby_proto::handshake::{read_agent_init, AgentWelcome, SessionGrant};
use overlobby_proto::keys::{StaticKeypair, StaticSecret};
use overlobby_proto::rand::OsRandom;
use overlobby_proto::seq::{SeqCounter, LANE_DAEMON, LANE_XDP};
use overlobby_proto::session::KeepaliveTiming;
use overlobby_proto::{mac, MAX_DATAGRAM_LEN};

fn mono_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid timespec pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

fn event(msg: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{} {msg}", mono_ms());
    let _ = out.flush();
}

struct Session {
    key: [u8; 16],
    peer: SocketAddr,
    tx: SeqCounter,
    data_tx: SeqCounter,
    authenticated: bool,
    last_auth: u64,
    /// Agent packets: lane 0 only, one counter (as overlobby-edge and XDP).
    rx: overlobby_proto::replay::ReplayWindow,
    /// Largest inner packet for this agent (overlobby-edge's session MTU).
    mtu: u16,
}

struct State {
    me: StaticKeypair,
    pop_id: u16,
    sessions: HashMap<u64, Session>,
    endpoints: Vec<EndpointRecord>,
    pools: Vec<PoolAddress>,
    bans: Vec<overlobby_proto::control::PlayerRecord>,
    config_version: u64,
    max_probe: u16,
    silent: bool,
    draining: bool,
    last_data: Option<Vec<u8>>,
    /// Samples to report every 2 s (empty: none).
    report: Vec<control::PlayerSample>,
    report_id: u32,
}

impl State {
    /// The session to send player traffic on: the latest authenticated.
    fn current(&self) -> Option<u64> {
        self.sessions.iter().filter(|(_, s)| s.authenticated).max_by_key(|(_, s)| s.last_auth).map(|(id, _)| *id)
    }

    fn seal_control(&mut self, sid: u64, msg: &ControlMessage<'_>) -> Option<(Vec<u8>, SocketAddr)> {
        let s = self.sessions.get_mut(&sid)?;
        let mut out = vec![0u8; MAX_DATAGRAM_LEN];
        let n = control::encode_authenticated(msg, sid, s.tx.next_seq().ok()?, &s.key, &mut out).ok()?;
        out.truncate(n);
        Some((out, s.peer))
    }

    /// The current report, in as many parts as it takes.
    fn report_packets(&mut self) -> Vec<(Vec<u8>, SocketAddr)> {
        let Some(sid) = self.current() else { return Vec::new() };
        if self.report.is_empty() {
            return Vec::new();
        }
        self.report_id = self.report_id.wrapping_add(1);
        let samples = self.report.clone();
        let parts: Vec<control::PlayerReport<'_>> = control::PlayerReport::split(self.report_id, &samples, false).collect();
        let mut out = Vec::new();
        for part in parts {
            if let Some(p) = self.seal_control(sid, &ControlMessage::PlayerReport(part)) {
                out.push(p);
            }
        }
        out
    }

    fn seal_data(&mut self, sid: u64, inner: &[u8]) -> Option<(Vec<u8>, SocketAddr)> {
        let s = self.sessions.get_mut(&sid)?;
        // `pop` is 0 on agent links; only mesh packets carry it.
        let h = Header::authenticated(Kind::ToAgent, 0, sid, s.data_tx.next_seq().ok()?.to_wire());
        let mut out = vec![0u8; MAX_DATAGRAM_LEN];
        let n = Envelope::write(&h, inner, &mut out).ok()?;
        out.truncate(n);
        mac::seal(&s.key, &mut out).ok()?;
        Some((out, s.peer))
    }
}

fn open_tun(name: &str) -> std::io::Result<OwnedFd> {
    // SAFETY: plain open/ioctl with checked results.
    unsafe {
        let fd = libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut req: libc::ifreq = std::mem::zeroed();
        for (d, s) in req.ifr_name.iter_mut().zip(name.bytes()) {
            *d = s as libc::c_char;
        }
        req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        if libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF as _, &mut req) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fd)
    }
}

/// `id:proto:port[:count[:alias[:profile[:label[:domain]]]]]`
fn parse_endpoint(s: &str) -> EndpointRecord {
    let f: Vec<&str> = s.split(':').collect();
    let proto = match f.get(1).copied() {
        Some("tcp") => 6,
        _ => 17,
    };
    let alias: u16 = f.get(4).and_then(|v| v.parse().ok()).unwrap_or(0);
    EndpointRecord {
        tunnel_id: f[0].parse().expect("tunnel id"),
        pool_id: 1,
        proto,
        public_port: f[2].parse().expect("port"),
        port_count: f.get(3).and_then(|v| v.parse().ok()).unwrap_or(1),
        alias_port: alias,
        flags: if alias != 0 { ENDPOINT_HOSTNAME_ROUTED } else { 0 },
        profile: FixedText::lossy(f.get(5).copied().unwrap_or("")),
        label: FixedText::lossy(f.get(6).copied().unwrap_or("")),
        domain: FixedText::lossy(f.get(7).copied().unwrap_or("")),
    }
}

/// `proto/player/public/entry/via/rtt_us[/method[/mesh_rtt_us]]`
fn parse_sample(spec: &str) -> control::PlayerSample {
    let f: Vec<&str> = spec.split('/').collect();
    let proto = if f[0] == "tcp" { 6 } else { 17 };
    let mut s = control::PlayerSample::new(
        f[1].parse().expect("player"),
        f[2].parse().expect("public"),
        proto,
        f[3].parse().expect("entry"),
        f[4].parse().expect("via"),
    );
    s.player_rtt_us = f.get(5).and_then(|v| v.parse().ok()).unwrap_or(0);
    s.method = match f.get(6).copied() {
        Some("tcp_join") => control::SampleMethod::TcpJoin,
        Some("stun_join") => control::SampleMethod::StunJoin,
        Some("none") => control::SampleMethod::None,
        _ if s.player_rtt_us == 0 => control::SampleMethod::None,
        _ => control::SampleMethod::TcpLive,
    };
    if let Some(m) = f.get(7).and_then(|v| v.parse().ok()) {
        s.mesh_rtt_us = m;
        s.flags |= control::SAMPLE_MESH_KNOWN;
    }
    s.connected_s = 5;
    s
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("keygen") {
        let kp = StaticKeypair::generate(&mut OsRandom).expect("random");
        println!("{}", kp.secret().to_base64().as_str());
        println!("{}", kp.public().to_base64());
        return;
    }
    let mut listen = None;
    let mut key_file = None;
    let mut pop_id = 1u16;
    let mut tun_name = None;
    let mut pools = Vec::new();
    let mut endpoints = Vec::new();
    let mut config_version = 1u64;
    let mut max_probe = MAX_DATAGRAM_LEN as u16;
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        let v = it.next().cloned().unwrap_or_default();
        match a.as_str() {
            "--listen" => listen = Some(v),
            "--key" => key_file = Some(v),
            "--pop-id" => pop_id = v.parse().expect("pop id"),
            "--tun" => tun_name = Some(v),
            "--pool" => pools.push(PoolAddress {
                pool_id: 1,
                addr: v.parse().expect("pool addr"),
            }),
            "--endpoint" => endpoints.push(parse_endpoint(&v)),
            "--config-version" => config_version = v.parse().expect("config version"),
            "--max-probe" => max_probe = v.parse().expect("max probe"),
            other => panic!("unknown argument {other}"),
        }
    }
    let key_text = std::fs::read_to_string(key_file.expect("--key")).expect("key file");
    let me = StaticKeypair::from_secret(StaticSecret::from_base64(key_text.lines().next().unwrap_or("").trim()).expect("key"));
    let sock = Arc::new(UdpSocket::bind(listen.expect("--listen")).expect("bind"));
    let tun = tun_name.map(|n| Arc::new(open_tun(&n).expect("tun")));
    let state = Arc::new(Mutex::new(State {
        me,
        pop_id,
        sessions: HashMap::new(),
        endpoints,
        pools,
        bans: Vec::new(),
        config_version,
        max_probe,
        silent: false,
        draining: false,
        last_data: None,
        report: Vec::new(),
        report_id: 0,
    }));

    // Player reports, every 2 s like overlobby-edge.
    {
        let st = state.clone();
        let sock = sock.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            let mut s = st.lock().unwrap();
            if s.silent {
                continue;
            }
            for (p, peer) in s.report_packets() {
                let _ = sock.send_to(&p, peer);
            }
        });
    }

    // Player traffic from the TUN to the agent.
    if let Some(tun) = tun.clone() {
        let st = state.clone();
        let sock = sock.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            loop {
                // SAFETY: reading into a valid buffer.
                let n = unsafe { libc::read(tun.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    continue;
                }
                let mut s = st.lock().unwrap();
                if s.silent || buf[0] >> 4 != 4 {
                    continue;
                }
                let Some(sid) = s.current() else { continue };
                let mtu = s.sessions.get(&sid).map_or(0, |x| x.mtu);
                if n as usize > usize::from(mtu) {
                    event(&format!("drop oversize len={n} mtu={mtu}"));
                    continue;
                }
                if let Some((pkt, peer)) = s.seal_data(sid, &buf[..n as usize]) {
                    event(&format!("data-to-agent len={n}"));
                    s.last_data = Some(pkt.clone());
                    let _ = sock.send_to(&pkt, peer);
                }
            }
        });
    }

    // Commands.
    {
        let st = state.clone();
        let sock = sock.clone();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else { break };
                let mut w = line.split_whitespace();
                let cmd = w.next().unwrap_or("");
                let mut s = st.lock().unwrap();
                match cmd {
                    "silence" => s.silent = true,
                    "resume" => s.silent = false,
                    "drain" => s.draining = true,
                    "undrain" => s.draining = false,
                    "close" => {
                        if let Some(sid) = s.current() {
                            if let Some((p, peer)) = s.seal_control(sid, &ControlMessage::Close(CloseReason::Draining)) {
                                let _ = sock.send_to(&p, peer);
                            }
                        }
                    }
                    "inject" => {
                        let how = w.next().unwrap_or("");
                        let inner: Vec<u8> = w
                            .next()
                            .map(|h| (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect())
                            .unwrap_or_default();
                        let Some(sid) = s.current() else {
                            event("inject-failed no-session");
                            continue;
                        };
                        let pkt = if how == "replay" {
                            s.last_data.clone()
                        } else {
                            s.seal_data(sid, &inner).map(|(mut p, _)| {
                                match how {
                                    "bad-mac" => {
                                        let l = p.len();
                                        p[l - 1] ^= 0xff;
                                    }
                                    "tampered" => {
                                        let l = p.len();
                                        p[l - 9] ^= 0x01;
                                    }
                                    "bad-version" => p[0] = 2,
                                    "unknown-session" => p[4] ^= 0x55,
                                    _ => {}
                                }
                                p
                            })
                        };
                        let peer = s.sessions.get(&sid).map(|x| x.peer);
                        if let (Some(p), Some(peer)) = (pkt, peer) {
                            let _ = sock.send_to(&p, peer);
                            event(&format!("injected {how} len={}", p.len()));
                        }
                    }
                    "players" => {
                        s.report = w.map(parse_sample).collect();
                        let pkts = s.report_packets();
                        event(&format!("players samples={} parts={}", s.report.len(), pkts.len()));
                        for (p, peer) in pkts {
                            let _ = sock.send_to(&p, peer);
                        }
                    }
                    "quit" => std::process::exit(0),
                    _ => event(&format!("unknown-command {cmd}")),
                }
            }
        });
    }

    event(&format!("ready pop={pop_id} key={}", state.lock().unwrap().me.public().to_base64()));
    let mut buf = vec![0u8; 2048];
    let mut rng = OsRandom;
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
        let pkt = &buf[..n];
        let mut s = state.lock().unwrap();
        if s.silent {
            continue;
        }
        let Ok(env) = Envelope::parse(pkt) else { continue };
        let mut replies: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
        if env.header.is_unauthenticated() {
            let Ok(cp) = control::decode_packet(pkt) else { continue };
            match cp.message {
                ControlMessage::HandshakeInit(_) => {
                    let Ok(inc) = read_agent_init(s.me.secret(), s.pop_id, pkt) else {
                        event("handshake-bad");
                        continue;
                    };
                    let existing: Vec<u64> = s.sessions.keys().copied().collect();
                    let Ok(grant) = SessionGrant::generate(&mut rng, |id| existing.contains(&id)) else { continue };
                    let sid = grant.id;
                    let key = *grant.key.as_bytes();
                    let mut w = AgentWelcome::new(grant, 1);
                    w.keepalive = KeepaliveTiming::DEFAULT;
                    w.config_version = s.config_version;
                    w.reflexive = match from {
                        SocketAddr::V4(a) => Some(a),
                        _ => None,
                    };
                    let (agent_key, role, epoch) = (inc.agent_key(), inc.hello().role, inc.hello().link_epoch);
                    if let Ok(reply) = inc.accept(&w, &mut rng) {
                        s.sessions.insert(
                            sid,
                            Session {
                                key,
                                peer: from,
                                tx: SeqCounter::new(LANE_DAEMON),
                                data_tx: SeqCounter::new(LANE_XDP),
                                authenticated: false,
                                last_auth: 0,
                                rx: overlobby_proto::replay::ReplayWindow::new(),
                                mtu: overlobby_proto::mtu::DEFAULT_INNER_MTU,
                            },
                        );
                        // Keep the table small: old sessions of this agent
                        // beyond the last few are forgotten.
                        if s.sessions.len() > 8 {
                            if let Some(old) = s.sessions.iter().min_by_key(|(_, x)| x.last_auth).map(|(k, _)| *k) {
                                s.sessions.remove(&old);
                            }
                        }
                        event(&format!(
                            "handshake agent={} session={sid:016x} role={:?} epoch={} from={from}",
                            agent_key.to_base64(),
                            role,
                            epoch
                        ));
                        replies.push((reply, from));
                    }
                }
                ControlMessage::Ping(p) => {
                    let mut out = [0u8; 64];
                    let pong = ControlMessage::Pong(control::Pong {
                        nonce: p.nonce,
                        pop_id: s.pop_id,
                        draining: s.draining,
                    });
                    if let Ok(n) = control::encode_unauthenticated(&pong, &mut out) {
                        replies.push((out[..n].to_vec(), from));
                    }
                }
                _ => {}
            }
        } else {
            let sid = env.header.session;
            let Some(sess) = s.sessions.get_mut(&sid) else {
                event("drop unknown-session");
                continue;
            };
            if mac::verify(&sess.key, pkt).is_err() {
                event("drop bad-mac");
                continue;
            }
            let raw = env.header.seq;
            if overlobby_proto::seq::lane(raw) != overlobby_proto::seq::LANE_AGENT
                || sess.rx.check_and_mark(overlobby_proto::seq::counter(raw)).is_err()
            {
                event("drop replay");
                continue;
            }
            if sess.peer != from {
                event(&format!("rebind session={sid:016x} from={} to={from}", sess.peer));
                sess.peer = from;
            }
            let first = !sess.authenticated;
            sess.authenticated = true;
            sess.last_auth = mono_ms();
            if first {
                // As overlobby-edge: the first authenticated packet confirms
                // the session and the tunnel list is pushed on it.
                let pages = control::paginate_session_info(s.config_version, &s.endpoints, &s.pools, &s.bans, &[], 1200).unwrap_or_default();
                for page in &pages {
                    if let Some(out) = s.seal_control(sid, &page.as_message()) {
                        replies.push(out);
                    }
                }
            }
            match env.kind {
                Kind::FromAgent => {
                    // XDP drops inner fragments: their ports are unknown.
                    let p = env.payload;
                    if p.len() >= 20 && p[0] >> 4 == 4 && u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
                        event(&format!("drop fragment len={}", p.len()));
                        continue;
                    }
                    event(&format!("data-from-agent len={}", env.payload.len()));
                    if let Some(t) = &tun {
                        // SAFETY: writing a valid buffer.
                        unsafe { libc::write(t.as_raw_fd(), env.payload.as_ptr().cast(), env.payload.len()) };
                    }
                }
                Kind::Control => {
                    let Ok(msg) = ControlMessage::decode(env.payload) else { continue };
                    match msg {
                        ControlMessage::Keepalive(k) => {
                            event(&format!(
                                "keepalive session={sid:016x} active={} epoch={} rtt_us={} loss={} inner_mtu={:?} rttvar_us={:?}",
                                u8::from(k.active),
                                k.link_epoch,
                                k.rtt_us,
                                k.loss_permille,
                                k.inner_mtu,
                                k.rttvar_us
                            ));
                            if let Some(m) = k.inner_mtu.filter(|m| (overlobby_proto::mtu::MIN_INNER_MTU..=overlobby_proto::mtu::MAX_INNER_MTU).contains(m)) {
                                if let Some(x) = s.sessions.get_mut(&sid) {
                                    if x.mtu != m {
                                        event(&format!("session-mtu session={sid:016x} mtu={m}"));
                                        x.mtu = m;
                                    }
                                }
                            }
                            let reflexive = match from {
                                SocketAddr::V4(a) => a,
                                _ => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
                            };
                            let ack = KeepaliveAck {
                                agent_time_us: k.agent_time_us,
                                draining: s.draining,
                                unconfirmed: false,
                                reflexive,
                                config_version: s.config_version,
                            };
                            if let Some(r) = s.seal_control(sid, &ControlMessage::KeepaliveAck(ack)) {
                                replies.push(r);
                            }
                        }
                        ControlMessage::SessionInfoRequest(r) => {
                            let pages = control::paginate_session_info(s.config_version, &s.endpoints, &s.pools, &s.bans, &[], 1200).unwrap_or_default();
                            if let Some(page) = pages.get(usize::from(r.page)) {
                                let m = page.as_message();
                                if let Some(out) = s.seal_control(sid, &m) {
                                    replies.push(out);
                                }
                            }
                        }
                        ControlMessage::MtuProbe(p) => {
                            // As overlobby-edge: ack only a probe that arrived
                            // whole (its datagram is exactly `size` long).
                            if p.size <= s.max_probe && n == usize::from(p.size) {
                                let ack = ControlMessage::MtuProbeAck(control::MtuProbeAck {
                                    probe_id: p.probe_id,
                                    size: p.size,
                                });
                                if let Some(r) = s.seal_control(sid, &ack) {
                                    replies.push(r);
                                }
                            }
                        }
                        ControlMessage::StatusReport(r) => {
                            let local: Vec<String> = r.tunnels.iter().map(|t| format!("{}:{}", t.tunnel_id, t.local_rtt_us)).collect();
                            let health: Vec<String> = r.tunnels.iter().map(|t| format!("{}:{:?}", t.tunnel_id, t.state)).collect();
                            event(&format!(
                                "status-report os={:?} tunnels={} health={} local_rtt_us={} last_failover={:?} addons={:?} extras={:?}",
                                r.os,
                                r.tunnels.len(),
                                health.join(","),
                                local.join(","),
                                r.last_failover.map(|f| (f.from_pop, f.to_pop, f.gap_ms, f.ago_s)),
                                r.addons_found,
                                r.extras_answered.iter().map(|e| (e.tunnel_id, e.public_port)).collect::<Vec<_>>()
                            ));
                        }
                        ControlMessage::Close(reason) => {
                            event(&format!("close session={sid:016x} reason={reason:?}"));
                            s.sessions.remove(&sid);
                        }
                        other => event(&format!("control {other:?}")),
                    }
                }
                _ => {}
            }
        }
        drop(s);
        for (p, to) in replies {
            let _ = sock.send_to(&p, to);
        }
    }
}
