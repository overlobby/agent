//! Randomized and property tests: every decoder takes arbitrary bytes and
//! returns a `Result` without panicking; encoders round-trip arbitrary
//! field values.

use overlobby_proto::control::{
    self, CloseReason, ControlMessage, EndpointRecord, FixedText, Keepalive, KeepaliveAck, List, MtuProbe,
    PlayerRecord, PoolAddress, SessionInfo,
};
use overlobby_proto::envelope::{Envelope, Header, Kind};
use overlobby_proto::mac;
use overlobby_proto::mtu;
use overlobby_proto::replay::{self, LaneReplay, ReplayWindow};
use overlobby_proto::MAX_DATAGRAM_LEN;
use proptest::prelude::*;
use std::net::{Ipv4Addr, SocketAddrV4};

fn exercise_core(bytes: &[u8]) {
    let _ = Header::decode(bytes);
    let _ = Envelope::parse(bytes);
    let _ = ControlMessage::decode(bytes);
    let _ = control::decode_packet(bytes);
    let _ = control::decode_error_packet(bytes);
    let _ = mac::verify(&[3; 16], bytes);
    let _ = mac::compute(&[3; 16], bytes);
    let mut m = bytes.to_vec();
    let _ = mtu::clamp_mss_ipv4(&mut m, 1400);
    let mut m = bytes.to_vec();
    let _ = mtu::clamp_tcp_mss(&mut m, 1000);
    if let Ok(ControlMessage::SessionInfo(s)) = ControlMessage::decode(bytes) {
        // Iterating a decoded list never fails or panics.
        let _ = s.endpoints.iter().count();
        let _ = s.pools.iter().count();
    }
}

#[cfg(feature = "std")]
fn exercise_std(bytes: &[u8]) {
    use overlobby_proto::handshake;
    use overlobby_proto::keys::{PublicKey, StaticSecret};
    use overlobby_proto::poplist::{PopList, PopListVerifyingKey, SignedPopList};
    let sk = StaticSecret::from_bytes([9; 32]);
    let _ = handshake::read_agent_init(&sk, 1, bytes);
    let _ = handshake::read_mesh_init(&sk, 5, 2, bytes);
    let _ = PopList::from_body(bytes);
    if let Ok(s) = SignedPopList::from_bytes(bytes) {
        let vk = PopListVerifyingKey::from_bytes(&[0x3b; 32]);
        if let Ok(vk) = vk {
            let _ = s.verify(&[vk]);
        }
    }
    let text = String::from_utf8_lossy(bytes);
    let _ = PublicKey::from_base64(&text);
    let _ = StaticSecret::from_base64(&text);
    let _ = PopListVerifyingKey::from_base64(&text);
    let _ = SignedPopList::from_base64(&text);
}

#[cfg(not(feature = "std"))]
fn exercise_std(_: &[u8]) {}

/// Envelope header with a given kind and session, then garbage.
fn framed(kind: u8, session: u64, seq: u64, ty: u8, body: &[u8]) -> Vec<u8> {
    let h = Header {
        version: 1,
        kind,
        pop: 0,
        session,
        seq,
        mac: [0; 8],
    };
    let mut v = vec![0u8; Header::LEN];
    h.write(&mut v).unwrap();
    v.push(ty);
    v.extend_from_slice(body);
    v
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..1600)) {
        exercise_core(&bytes);
        exercise_std(&bytes);
    }

    /// Valid envelope headers with every control type byte, so decoding gets
    /// past the first checks and into each body decoder.
    #[test]
    fn typed_control_bodies_never_panic(
        ty in 0u8..=0x40,
        authed in any::<bool>(),
        body in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let pkt = if authed {
            framed(Kind::Control as u8, 7, 1, ty, &body)
        } else {
            framed(Kind::Control as u8, 0, 0, ty, &body)
        };
        exercise_core(&pkt);
        exercise_core(&pkt[Header::LEN..]);
        exercise_std(&pkt);
    }

    #[test]
    fn mac_seal_verify(key in any::<[u8; 16]>(), plen in 0usize..(MAX_DATAGRAM_LEN - Header::LEN), fill in any::<u8>(), flip in any::<usize>()) {
        let mut pkt = vec![fill; Header::LEN + plen];
        Header::authenticated(Kind::ToAgent, 0, 1, 1).write(&mut pkt).unwrap();
        mac::seal(&key, &mut pkt).unwrap();
        prop_assert_eq!(mac::verify(&key, &pkt), Ok(()));
        // Any change outside the MAC field breaks it (whole-packet coverage).
        let i = flip % pkt.len();
        if !(20..28).contains(&i) {
            pkt[i] ^= 0x80;
            prop_assert_eq!(mac::verify(&key, &pkt), Err(mac::MacError::Mismatch));
        }
    }

    #[test]
    fn keepalive_round_trip(active in any::<bool>(), epoch in any::<u64>(), t in any::<u64>(), rtt in any::<u32>(), loss in any::<u16>(), mtu in proptest::option::of(any::<u16>()), var in proptest::option::of(any::<u32>())) {
        let m = ControlMessage::Keepalive(Keepalive { active, link_epoch: epoch, agent_time_us: t, rtt_us: rtt, loss_permille: loss, inner_mtu: mtu, rttvar_us: var });
        let mut buf = [0u8; 64];
        let n = m.encode(&mut buf).unwrap();
        prop_assert_eq!(ControlMessage::decode(&buf[..n]), Ok(m));
    }

    #[test]
    fn keepalive_ack_round_trip(t in any::<u64>(), d in any::<bool>(), u in any::<bool>(), a in any::<u32>(), p in any::<u16>(), v in any::<u64>()) {
        let m = ControlMessage::KeepaliveAck(KeepaliveAck { agent_time_us: t, draining: d, unconfirmed: u, reflexive: SocketAddrV4::new(Ipv4Addr::from(a), p), config_version: v });
        let mut buf = [0u8; 64];
        let n = m.encode(&mut buf).unwrap();
        prop_assert_eq!(ControlMessage::decode(&buf[..n]), Ok(m));
    }

    #[test]
    fn mtu_probe_round_trip(id in any::<u32>(), size in MtuProbe::MIN_SIZE..=(MAX_DATAGRAM_LEN as u16)) {
        let m = ControlMessage::MtuProbe(MtuProbe { probe_id: id, size });
        let mut buf = [0u8; MAX_DATAGRAM_LEN];
        let n = control::encode_authenticated(&m, 5, overlobby_proto::seq::Seq::new(0, 1).unwrap(), &[1; 16], &mut buf).unwrap();
        prop_assert_eq!(n, size as usize);
        prop_assert_eq!(control::decode_packet(&buf[..n]).unwrap().message, m);
    }

    #[test]
    fn close_round_trip(r in any::<u8>()) {
        let m = ControlMessage::Close(CloseReason::from_u8(r));
        let mut buf = [0u8; 4];
        let n = m.encode(&mut buf).unwrap();
        prop_assert_eq!(ControlMessage::decode(&buf[..n]), Ok(m));
    }

    #[test]
    fn session_info_round_trip(
        eps in proptest::collection::vec((any::<u64>(), any::<u32>(), any::<u8>(), 0u16..60000, 1u16..100, any::<u16>(), any::<u16>(), ("[!-~]{0,64}", "[!-~]{0,63}")), 0..6),
        pools in proptest::collection::vec((any::<u32>(), any::<u32>()), 0..20),
        bans in proptest::collection::vec((any::<u64>(), any::<std::net::IpAddr>()), 0..5),
        v in any::<u64>(),
    ) {
        let eps: Vec<EndpointRecord> = eps.into_iter().map(|(t, p, pr, port, n, a, f, (profile, label))| EndpointRecord {
            tunnel_id: t, pool_id: p, proto: pr, public_port: port, port_count: n, alias_port: a, flags: f,
            profile: FixedText::new(&profile).unwrap(),
            label: FixedText::new(&label).unwrap(),
            domain: FixedText::new(&label).unwrap(),
        }).collect();
        let pools: Vec<PoolAddress> = pools.into_iter().map(|(p, a)| PoolAddress { pool_id: p, addr: Ipv4Addr::from(a) }).collect();
        let bans: Vec<PlayerRecord> = bans.into_iter().map(|(tunnel_id, a)| PlayerRecord { tunnel_id, addr: a.to_canonical() }).collect();
        let m = ControlMessage::SessionInfo(SessionInfo { config_version: v, page: 0, pages: 1, endpoints: List::Slice(&eps[..eps.len() / 2]), pools: List::Slice(&pools), bans: List::Slice(&bans), guarded: List::Slice(&eps[eps.len() / 2..]), allowed: List::Slice(&bans) });
        let mut buf = [0u8; MAX_DATAGRAM_LEN];
        let n = m.encode(&mut buf).unwrap();
        prop_assert_eq!(ControlMessage::decode(&buf[..n]), Ok(m));
    }

    /// Replay window against a set-based model, with arbitrary sequences.
    #[test]
    fn replay_window_matches_model(start in 1u64..(1 << 50), steps in proptest::collection::vec(-1100i64..1100, 1..300)) {
        let mut w = ReplayWindow::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut top = 0u64;
        let mut c = start;
        for s in steps {
            c = (c as i64 + s).max(1) as u64;
            let expect = if c > top {
                Ok(())
            } else if top - c >= replay::WINDOW {
                Err(replay::ReplayError::TooOld)
            } else if seen.contains(&c) {
                Err(replay::ReplayError::Duplicate)
            } else {
                Ok(())
            };
            prop_assert_eq!(w.check_and_mark(c), expect, "counter {}", c);
            if expect.is_ok() {
                seen.insert(c);
                top = top.max(c);
            }
        }
    }

    #[test]
    fn lane_replay_any_u64(seqs in proptest::collection::vec(any::<u64>(), 1..100)) {
        let mut r = LaneReplay::<2>::new();
        for s in seqs {
            let _ = r.check_and_mark(s);
            let _ = replay::pop_check(s.rotate_left(7), s, s & 1 == 0);
            let _ = replay::shared_slot_update(s.rotate_left(13), s);
            let _ = replay::SharedWindow::new().claim(s);
        }
    }
}
