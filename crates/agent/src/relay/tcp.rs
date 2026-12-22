//! Layer-4 TCP: players' TCP connections end in a userspace stack
//! (smoltcp, decision and limits in README.md) and are copied to an
//! ordinary local TCP connection per player.
//!
//! One smoltcp socket per connection: when a SYN for a new 4-tuple arrives
//! the agent creates a socket for it, holds its SYN-ACK (`pause_synack`) and
//! connects to the local target; the player only sees the handshake complete
//! once the game server accepted. If the local connect fails the player gets
//! a RST.
//!
//! A smoltcp socket in `Listen` takes a SYN from anyone to its public
//! endpoint, and one in `SynReceived` goes back to `Listen` on a RST. A
//! socket made for one player must never serve another, whose connection
//! would then reach the game server under the first one's address. So a
//! socket listens only while its own SYN goes into the stack, and a socket
//! that is (again) listening after one of its own packets is closed
//! ([`Stack::poll`]). No socket is ever left listening.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};

use smoltcp::iface::{Config, Interface, PollIngressSingleResult, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};

use crate::relay::buffers::SendBuffer;
use crate::datapath::packet::{self, TCP_ACK};
use crate::time::Ms;

/// Packets queued towards the stack before it next runs.
const RX_QUEUE_MAX: usize = 4096;
/// Packets one [`Stack::poll`] sends before it lets the caller handle input
/// again: 64 take about a millisecond, so a bulk transfer with large buffers
/// cannot hold up other players' packets.
const TX_BATCH: usize = 64;

pub struct QueueDevice {
    pub rx: VecDeque<Vec<u8>>,
    pub tx: Vec<Vec<u8>>,
    pub mtu: usize,
}

pub struct Rx(Vec<u8>);
pub struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push(buf);
        r
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        // smoltcp derives its advertised MSS from this, which clamps the
        // player's segments to the tunnel's inner MTU.
        c.max_transmission_unit = self.mtu;
        c
    }
}

/// The 4-tuple of a player connection: (player, public endpoint).
pub type ConnKey = (SocketAddrV4, SocketAddrV4);

/// A connection's socket and what the stack does not tell about it.
pub struct Flow {
    pub handle: SocketHandle,
    pub send: SendBuffer,
    /// Sequence number of the next byte the game server has not been given.
    pub next_read: u32,
    /// The socket was put in `Listen` for its SYN; that happens only once.
    armed: bool,
}

pub struct Stack {
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    pub dev: QueueDevice,
    pub by_key: HashMap<ConnKey, Flow>,
}

fn ts(ms: Ms) -> Instant {
    Instant::from_millis(ms as i64)
}

impl Stack {
    pub fn new(seed: u64, mtu: u16, now: Ms) -> Self {
        let mut dev = QueueDevice {
            rx: VecDeque::new(),
            tx: Vec::new(),
            mtu: usize::from(mtu),
        };
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = seed;
        let mut iface = Interface::new(cfg, &mut dev, ts(now));
        // Accept packets for any address (every public endpoint), and route
        // every reply back out of the device. The interface's own address
        // is never used as a source: each socket is bound to its public
        // endpoint.
        iface.set_any_ip(true);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 255, 78, 1), 30));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 255, 78, 2));
        Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
            by_key: HashMap::new(),
        }
    }

    /// Queues a packet for the stack. Returns false when the queue is full.
    pub fn push(&mut self, pkt: Vec<u8>) -> bool {
        if self.dev.rx.len() >= RX_QUEUE_MAX {
            return false;
        }
        self.dev.rx.push_back(pkt);
        true
    }

    /// Queues an acknowledgement that the stack would otherwise miss. Call it
    /// before [`Stack::push`], for every packet of an open connection.
    ///
    /// smoltcp 0.14 drops a segment that does not fit its receive window, and
    /// with it the acknowledgement inside. It also rounds the window it
    /// advertises down to the window scale, so a player that filled the window
    /// can end up a few bytes past its end, and stays there while the receive
    /// buffer is full. Then every acknowledgement is lost. If the game server
    /// is meanwhile waiting to send before it reads on, neither side ever
    /// moves again. RFC 9293 (3.10.7.4) asks for such acknowledgements to be
    /// processed, so this passes them on without the data.
    pub fn rescue_ack(&mut self, key: &ConnKey, pkt: &[u8]) {
        let Some(f) = self.by_key.get(key) else { return };
        let s = self.sockets.get::<tcp::Socket>(f.handle);
        // A scaled window is zero when less than one step is free.
        let step = (s.recv_capacity() >> 15).max(1);
        if s.recv_capacity() - s.recv_queue() >= step
            || !matches!(s.state(), tcp::State::Established | tcp::State::FinWait1 | tcp::State::FinWait2)
        {
            return;
        }
        let Ok(info) = packet::parse(pkt) else { return };
        let Some(&[_, _, _, _, s0, s1, s2, s3, a0, a1, a2, a3, doff, flags, w0, w1]) =
            pkt.get(info.ihl..).and_then(|t| t.first_chunk())
        else {
            return;
        };
        let seq = u32::from_be_bytes([s0, s1, s2, s3]);
        let expected = f.next_read.wrapping_add(s.recv_queue() as u32);
        let data = info.total_len > info.ihl + usize::from(doff >> 4) * 4;
        // Old segments carry old windows; a window probe is one byte back.
        let old = (seq.wrapping_sub(expected) as i32) < -1;
        if flags & (TCP_ACK | packet::TCP_SYN | packet::TCP_RST) != TCP_ACK || old || (seq == expected && !data) {
            return;
        }
        let ack = u32::from_be_bytes([a0, a1, a2, a3]);
        self.push(packet::build_ack(key.0, key.1, expected, ack, u16::from_be_bytes([w0, w1])));
    }

    /// Creates the socket for a new player connection, with its SYN-ACK held
    /// back. It starts closed and listens only while `syn`, the player's
    /// first packet, goes into the stack.
    pub fn open(&mut self, key: ConnKey, rx: usize, syn: &[u8]) -> Option<SocketHandle> {
        let isn = syn.get(packet::parse(syn).ok()?.ihl + 4..)?.first_chunk()?;
        let mut tx = SendBuffer::new().ok()?;
        // SAFETY: called once; `remove` drops the socket before `tx`, and
        // `sockets` is declared, so dropped, before `by_key`.
        let storage = unsafe { tx.storage() };
        let mut s = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; rx]), tcp::SocketBuffer::new(storage));
        s.set_nagle_enabled(false);
        s.set_congestion_control(tcp::CongestionControl::Cubic);
        s.pause_synack(true);
        // Players that vanish without FIN are cleaned up by keepalive. It also
        // keeps quiet players known to the PoP, which forgets a flow after
        // 60 s without a packet from the player (its `flow_idle_secs`)
        // and then drops all we send, so stay well below that.
        s.set_keep_alive(Some(Duration::from_secs(20)));
        s.set_timeout(Some(Duration::from_secs(180)));
        let h = self.sockets.add(s);
        let next_read = u32::from_be_bytes(*isn).wrapping_add(1);
        self.by_key.insert(key, Flow { handle: h, send: tx, next_read, armed: false });
        Some(h)
    }

    /// Before `pkt` goes into the stack: a new connection's socket listens for
    /// its own SYN. Returns the socket to look at afterwards, one still in
    /// the handshake.
    fn arm(by_key: &mut HashMap<ConnKey, Flow>, sockets: &mut SocketSet<'static>, pkt: &[u8]) -> Option<SocketHandle> {
        let info = packet::parse(pkt).ok()?;
        let key = (info.src_sock()?, info.dst_sock()?);
        let f = by_key.get_mut(&key)?;
        let s = sockets.get_mut::<tcp::Socket>(f.handle);
        if !f.armed && info.tcp_flags.is_some_and(|fl| fl & (packet::TCP_SYN | TCP_ACK) == packet::TCP_SYN) {
            f.armed = true;
            let ep = IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(*key.1.ip())),
                port: key.1.port(),
            };
            s.listen(ep).ok()?;
        }
        matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived).then_some(f.handle)
    }

    pub fn socket(&mut self, h: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(h)
    }

    /// Closes a connection; returns its send buffer, no longer in use.
    pub fn remove(&mut self, key: &ConnKey) -> Option<SendBuffer> {
        let f = self.by_key.remove(key)?;
        self.sockets.remove(f.handle);
        Some(f.send)
    }

    /// Handles all queued packets, then sends up to about [`TX_BATCH`].
    /// Returns true if there is more to send right away.
    ///
    /// A socket in the handshake that listens after one of its packets (its
    /// SYN was dropped, or the player reset it) is closed, so it cannot take
    /// another player's SYN; the connection then ends.
    pub fn poll(&mut self, now: Ms) -> bool {
        let now = ts(now);
        while let Some(front) = self.dev.rx.front() {
            let watch = Self::arm(&mut self.by_key, &mut self.sockets, front);
            if self.iface.poll_ingress_single(now, &mut self.dev, &mut self.sockets) == PollIngressSingleResult::None {
                break;
            }
            if let Some(h) = watch {
                let s = self.sockets.get_mut::<tcp::Socket>(h);
                if s.state() == tcp::State::Listen {
                    s.abort();
                }
            }
        }
        let (dev, sockets) = (&mut self.dev, &mut self.sockets);
        // Each round sends at most one packet per connection.
        while self.iface.poll_egress(now, dev, sockets) != PollResult::None {
            if dev.tx.len() >= TX_BATCH {
                return true;
            }
        }
        false
    }

    pub fn take_tx(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.dev.tx)
    }

    /// Milliseconds until the stack needs to run again.
    pub fn delay_ms(&mut self, now: Ms) -> Option<Ms> {
        self.iface.poll_delay(ts(now), &self.sockets).map(|d| d.total_millis())
    }
}

/// Whether an inbound TCP packet may enter the stack (smoltcp asserts on
/// some of these, and none are valid player traffic).
pub fn acceptable(src: SocketAddrV4, dst: SocketAddrV4) -> bool {
    let bad = |a: Ipv4Addr| a.is_unspecified() || a.is_broadcast() || a.is_multicast() || a.is_loopback();
    !bad(*src.ip()) && !bad(*dst.ip()) && src.port() != 0 && dst.port() != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::datapath::packet::{build_ack, build_tcp, extend_tcp, parse, tcp_mss, TCP_RST, TCP_SYN};

    fn sa(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn synack_is_held_until_released_and_mss_follows_mtu() {
        let mut st = Stack::new(1, 1280, 0);
        let key = (sa("203.0.113.5:40000"), sa("198.51.100.1:30001"));
        let syn = build_tcp(key.0, key.1, 1000, 0, TCP_SYN, Some(1460));
        let h = st.open(key, 65_536, &syn).unwrap();
        st.push(syn);
        st.poll(0);
        assert!(st.take_tx().is_empty(), "SYN-ACK must wait for the local connect");
        assert_eq!(st.socket(h).state(), tcp::State::SynReceived);
        st.socket(h).pause_synack(false);
        st.poll(1);
        let out = st.take_tx();
        assert_eq!(out.len(), 1);
        let p = parse(&out[0]).unwrap();
        assert_eq!(p.src_sock(), Some(key.1));
        assert_eq!(p.dst_sock(), Some(key.0));
        assert_eq!(p.tcp_flags, Some(TCP_SYN | TCP_ACK));
        assert_eq!(tcp_mss(&out[0]), Some(1240));
    }

    /// A socket made for one player never takes another's SYN, whether its
    /// own SYN never arrived (a bad checksum) or the player reset it.
    #[test]
    fn a_socket_serves_only_its_own_player() {
        let public = sa("198.51.100.1:30001");
        let (a, b, c) = (sa("203.0.113.5:40000"), sa("203.0.113.6:40000"), sa("203.0.113.7:40000"));
        let mut st = Stack::new(1, 1400, 0);
        let mut bad = build_tcp(a, public, 1000, 0, TCP_SYN, None);
        bad[36] ^= 0xff;
        let ha = st.open((a, public), 65_536, &bad).unwrap();
        st.push(bad);
        let syn_b = build_tcp(b, public, 2000, 0, TCP_SYN, None);
        let hb = st.open((b, public), 65_536, &syn_b).unwrap();
        st.push(syn_b);
        // C's socket is made, then C resets the handshake, then B's SYN
        // comes again.
        let syn_c = build_tcp(c, public, 3000, 0, TCP_SYN, None);
        let hc = st.open((c, public), 65_536, &syn_c).unwrap();
        st.push(syn_c);
        st.push(build_tcp(c, public, 3001, 0, TCP_RST, None));
        st.push(build_tcp(b, public, 2000, 0, TCP_SYN, None));
        st.poll(0);
        assert_eq!(st.socket(ha).state(), tcp::State::Closed);
        assert_eq!(st.socket(hc).state(), tcp::State::Closed);
        let s = st.socket(hb);
        assert_eq!(s.state(), tcp::State::SynReceived);
        assert_eq!(s.remote_endpoint(), Some(smoltcp::wire::IpEndpoint::new(IpAddress::Ipv4(*b.ip()), b.port())));
    }

    #[test]
    fn unknown_connection_gets_rst() {
        let mut st = Stack::new(1, 1400, 0);
        st.push(build_tcp(sa("203.0.113.5:40000"), sa("198.51.100.1:30001"), 5, 9, TCP_ACK, None));
        st.poll(0);
        let out = st.take_tx();
        assert_eq!(out.len(), 1);
        assert!(parse(&out[0]).unwrap().tcp_flags.is_some_and(|f| f & TCP_RST != 0));
    }

    /// A player fills the receive buffer to the last byte of the window while
    /// the game server reads nothing, then acknowledges what it was sent.
    #[test]
    fn acks_from_past_a_full_receive_buffer_still_count() {
        for rescue in [true, false] {
            let mut st = Stack::new(1, 1400, 0);
            let key = (sa("203.0.113.5:40000"), sa("198.51.100.1:30001"));
            let mut syn = build_tcp(key.0, key.1, 1000, 0, TCP_SYN, None);
            // Window scaling is only used if the player offers it: swap in a
            // SYN with that option (scale 7, padded).
            syn = extend_tcp(&syn, &[3, 3, 7, 1], &[]);
            let h = st.open(key, 256 * 1024, &syn).unwrap();
            st.push(syn);
            st.socket(h).pause_synack(false);
            st.poll(0);
            let synack = st.take_tx().remove(0);
            let iss = u32::from_be_bytes(synack[24..28].try_into().unwrap()).wrapping_add(1);
            st.push(build_ack(key.0, key.1, 1001, iss, 500));
            st.poll(1);
            assert_eq!(st.socket(h).send_slice(&[7; 1000]), Ok(1000));
            st.poll(2);
            // Like Linux, fill the largest window ever seen and stay there.
            let (mut seq, mut edge, mut now) = (1001u32, 1001 + 60_000, 3);
            loop {
                for p in st.take_tx() {
                    let ack = u32::from_be_bytes(p[28..32].try_into().unwrap());
                    let win = u32::from(u16::from_be_bytes([p[34], p[35]])) << 3;
                    edge = edge.max(ack + win);
                }
                let n = (edge - seq).min(1333) as usize;
                if n == 0 {
                    break;
                }
                st.push(extend_tcp(&build_ack(key.0, key.1, seq, iss, 500), &[], &vec![1; n]));
                seq += n as u32;
                now += 20;
                st.poll(now);
            }
            let s = st.socket(h);
            assert!(s.recv_queue() > s.recv_capacity() - 8 && s.recv_queue() < (seq - 1001) as usize);
            assert_eq!(s.send_queue(), 1000);
            let ack = build_ack(key.0, key.1, seq, iss + 1000, 500);
            if rescue {
                st.rescue_ack(&key, &ack);
            }
            st.push(ack);
            st.poll(now + 20);
            // Without the rescue smoltcp loses it. Once this fails, smoltcp
            // has been fixed and `rescue_ack` can go.
            assert_eq!(st.socket(h).send_queue(), if rescue { 0 } else { 1000 });
        }
    }

    /// A lost packet is repeated once a later one is reported to have arrived,
    /// also in an acknowledgement that carries data. If this fails, we are not
    /// built with the smoltcp in crates/smoltcp.
    #[test]
    fn a_lost_packet_is_soon_repeated() {
        let mut st = Stack::new(1, 1400, 0);
        let key = (sa("203.0.113.5:40000"), sa("198.51.100.1:30001"));
        // With the option that allows selective acknowledgements (padded).
        let syn = extend_tcp(&build_tcp(key.0, key.1, 1000, 0, TCP_SYN, None), &[4, 2, 1, 1], &[]);
        let h = st.open(key, 65_536, &syn).unwrap();
        st.push(syn);
        st.socket(h).pause_synack(false);
        st.poll(0);
        let iss = u32::from_be_bytes(st.take_tx()[0][24..28].try_into().unwrap()).wrapping_add(1);
        st.push(build_ack(key.0, key.1, 1001, iss, 60_000));
        st.poll(50);
        for at in [50, 60] {
            assert_eq!(st.socket(h).send_slice(&[7; 100]), Ok(100));
            st.poll(at);
        }
        let sent = st.take_tx();
        assert_eq!(sent.len(), 2);
        // The second arrived, the first did not.
        let mut sack = vec![1, 1, 5, 10];
        sack.extend(iss.wrapping_add(100).to_be_bytes());
        sack.extend(iss.wrapping_add(200).to_be_bytes());
        st.push(extend_tcp(&build_ack(key.0, key.1, 1001, iss, 60_000), &sack, b"move"));
        st.poll(110);
        let wait = st.delay_ms(110).unwrap();
        assert!(wait <= 20, "{wait} ms");
        st.take_tx();
        st.poll(110 + wait);
        st.poll(130);
        let again = st.take_tx();
        assert!(again.iter().any(|p| p[24..28] == sent[0][24..28] && p.ends_with(&[7; 100])));
    }

    #[test]
    fn filters() {
        assert!(acceptable(sa("203.0.113.5:1"), sa("198.51.100.1:2")));
        assert!(!acceptable(sa("0.0.0.0:1"), sa("198.51.100.1:2")));
        assert!(!acceptable(sa("203.0.113.5:0"), sa("198.51.100.1:2")));
        assert!(!acceptable(sa("224.0.0.1:1"), sa("198.51.100.1:2")));
    }
}
