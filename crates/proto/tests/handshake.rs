//! Full in-memory handshakes between initiator and responder.
#![cfg(feature = "std")]

mod common;

use common::{FailingRng, TestRng};
use overlobby_proto::control::{self, ControlMessage, Keepalive};
use overlobby_proto::handshake::*;
use overlobby_proto::keys::{PublicKey, StaticKeypair};
use overlobby_proto::mac;
use overlobby_proto::seq::{Seq, LANE_AGENT};
use overlobby_proto::session::{KeepaliveTiming, LinkRole, SessionTakeover, TakeoverEvent};
use overlobby_proto::version::VersionSet;
use overlobby_proto::{Header, MAX_DATAGRAM_LEN};
use std::net::{Ipv4Addr, SocketAddrV4};

const POP_ID: u16 = 3;

struct World {
    rng: TestRng,
    agent: StaticKeypair,
    pop: StaticKeypair,
}

fn world(seed: u64) -> World {
    let mut rng = TestRng(seed);
    let agent = StaticKeypair::generate(&mut rng).unwrap();
    let pop = StaticKeypair::generate(&mut rng).unwrap();
    World { rng, agent, pop }
}

fn hello(ts: u64) -> AgentHello {
    AgentHello {
        timestamp: Tai64N::from_unix(ts, 0),
        versions: VersionSet::SUPPORTED,
        agent_version: "overlobby-agent 0.1.0".into(),
        role: LinkRole::Active,
        link_epoch: 1_765_000_000_123,
        capabilities: 0,
    }
}

fn welcome(rng: &mut TestRng) -> AgentWelcome {
    AgentWelcome {
        session: SessionGrant::generate(rng, |_| false).unwrap(),
        version: 1,
        keepalive: KeepaliveTiming::DEFAULT,
        reflexive: Some(SocketAddrV4::new(Ipv4Addr::new(100, 64, 7, 9), 41000)),
        config_version: 12,
        mtu_default: 1400,
    }
}

#[test]
fn agent_handshake_agrees_on_session() {
    let mut w = world(1);
    let (mut init, m1) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(100),
        &mut w.rng,
    )
    .unwrap();
    assert!(m1.len() >= HANDSHAKE_INIT_MIN_LEN);
    assert!(m1.len() <= MAX_DATAGRAM_LEN);

    let incoming = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    assert_eq!(incoming.agent_key(), w.agent.public());
    assert_eq!(incoming.hello(), &hello(100));
    assert_eq!(incoming.sender_index(), init.sender_index());
    assert_eq!(negotiate_version(incoming.hello().versions), Some(1));

    let mut guard = TimestampGuard::new();
    guard
        .check_and_record(&incoming.agent_key(), incoming.hello().timestamp)
        .unwrap();

    let wel = welcome(&mut w.rng);
    let m2 = incoming.accept(&wel, &mut w.rng).unwrap();
    assert!(m2.len() <= m1.len(), "message 2 must not amplify");

    let out = init.read_response(&m2).unwrap();
    assert_eq!(out, Outcome::Accepted(wel.clone()));
    // Both now hold the same session id and MAC key: a keepalive MAC'd by
    // the agent verifies at the PoP.
    let Outcome::Accepted(got) = out else {
        unreachable!()
    };
    let mut buf = [0u8; 128];
    let n = control::encode_authenticated(
        &ControlMessage::Keepalive(Keepalive {
            active: true,
            ..Keepalive::default()
        }),
        got.session.id,
        Seq::new(LANE_AGENT, 1).unwrap(),
        got.session.key.as_bytes(),
        &mut buf,
    )
    .unwrap();
    assert_eq!(mac::verify(wel.session.key.as_bytes(), &buf[..n]), Ok(()));
    // The state machine is single use.
    assert_eq!(init.read_response(&m2), Err(HandshakeError::Finished));
}

#[test]
fn unknown_agent_gets_authenticated_refusal() {
    let mut w = world(2);
    let (mut init, m1) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(5),
        &mut w.rng,
    )
    .unwrap();
    // The PoP does not know this key but still completes the handshake.
    let incoming = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    let m2 = incoming.refuse(Refusal::UnknownAgent, &mut w.rng).unwrap();
    assert!(m2.len() <= m1.len());
    assert_eq!(
        init.read_response(&m2).unwrap(),
        Outcome::Refused(Refusal::UnknownAgent)
    );

    for r in [
        Refusal::Suspended,
        Refusal::Draining,
        Refusal::UnsupportedVersion {
            pop_versions: VersionSet::SUPPORTED.with(2),
        },
        Refusal::Other(77),
    ] {
        let (mut init, m1) = AgentInitiator::start(
            w.agent.secret(),
            &w.pop.public(),
            POP_ID,
            &hello(6),
            &mut w.rng,
        )
        .unwrap();
        let m2 = read_agent_init(w.pop.secret(), POP_ID, &m1)
            .unwrap()
            .refuse(r, &mut w.rng)
            .unwrap();
        assert_eq!(init.read_response(&m2).unwrap(), Outcome::Refused(r));
    }
}

#[test]
fn wrong_pop_key_fails() {
    let mut w = world(3);
    let impostor = StaticKeypair::generate(&mut w.rng).unwrap();
    // The agent thinks the PoP's key is X; a PoP holding another key cannot
    // read message 1.
    let (_init, m1) = AgentInitiator::start(
        w.agent.secret(),
        &impostor.public(),
        POP_ID,
        &hello(1),
        &mut w.rng,
    )
    .unwrap();
    assert_eq!(
        read_agent_init(w.pop.secret(), POP_ID, &m1).err(),
        Some(HandshakeError::Noise)
    );

    // An impostor PoP answering for the real one: the agent rejects message 2.
    let (mut init, m1) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(2),
        &mut w.rng,
    )
    .unwrap();
    let (_other, m1b) = AgentInitiator::start(
        w.agent.secret(),
        &impostor.public(),
        POP_ID,
        &hello(2),
        &mut w.rng,
    )
    .unwrap();
    let fake = read_agent_init(impostor.secret(), POP_ID, &m1b).unwrap();
    let mut m2 = fake.accept(&welcome(&mut w.rng), &mut w.rng).unwrap();
    // Point the forged reply at the real handshake's index.
    m2[Header::LEN + 1..Header::LEN + 5].copy_from_slice(&init.sender_index().to_be_bytes());
    assert_eq!(init.read_response(&m2), Err(HandshakeError::Noise));
    // The forgery did not abort the pending handshake: the real PoP's
    // answer still completes it.
    let real = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    let genuine = real.accept(&welcome(&mut w.rng), &mut w.rng).unwrap();
    assert!(matches!(init.read_response(&genuine), Ok(Outcome::Accepted(_))));
}

#[test]
fn prologue_mismatch_fails() {
    let mut w = world(4);
    let (_i, m1) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(1),
        &mut w.rng,
    )
    .unwrap();
    // Same key, different PoP id in the prologue.
    assert_eq!(
        read_agent_init(w.pop.secret(), POP_ID + 1, &m1).err(),
        Some(HandshakeError::Noise)
    );
    // An agent handshake is not a mesh handshake.
    assert_eq!(
        read_mesh_init(w.pop.secret(), POP_ID, 1, &m1).err(),
        Some(HandshakeError::Noise)
    );
}

#[test]
fn replayed_message_one_is_detected_and_never_takes_over() {
    let mut w = world(5);
    let mut guard = TimestampGuard::new();
    let mut takeover = SessionTakeover::new();

    let (mut init, m1) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(10),
        &mut w.rng,
    )
    .unwrap();
    let inc = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    guard
        .check_and_record(&inc.agent_key(), inc.hello().timestamp)
        .unwrap();
    let wel = welcome(&mut w.rng);
    let m2 = inc.accept(&wel, &mut w.rng).unwrap();
    takeover.install_pending(wel.session.id, 0);
    init.read_response(&m2).unwrap();
    // First MAC-valid packet confirms the session.
    assert!(matches!(
        takeover.on_authenticated(wel.session.id, 1),
        TakeoverEvent::Confirmed { .. }
    ));

    // Same message 1 again: decrypts fine (Noise alone cannot tell), but the
    // timestamp guard drops it.
    let replay = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    assert_eq!(
        guard.check_and_record(&replay.agent_key(), replay.hello().timestamp),
        Err(GuardError::Replayed(ReplayedInit))
    );

    // After a PoP restart the guard is empty: the replay is answered, but the
    // resulting session is never confirmed, so the working one stays.
    let mut fresh_guard = TimestampGuard::new();
    let replay = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    fresh_guard
        .check_and_record(&replay.agent_key(), replay.hello().timestamp)
        .unwrap();
    let attacker_session = welcome(&mut w.rng);
    let _m2 = replay.accept(&attacker_session, &mut w.rng).unwrap();
    takeover.install_pending(attacker_session.session.id, 100);
    assert_eq!(takeover.forwarding(), Some(wel.session.id));
    assert_eq!(
        takeover
            .poll(100 + overlobby_proto::session::PENDING_TIMEOUT_MS)
            .pending,
        Some(attacker_session.session.id)
    );
    assert_eq!(takeover.forwarding(), Some(wel.session.id));

    // A newer timestamp is accepted.
    let (_i, m1n) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(11),
        &mut w.rng,
    )
    .unwrap();
    let inc = read_agent_init(w.pop.secret(), POP_ID, &m1n).unwrap();
    assert_eq!(
        guard.check_and_record(&inc.agent_key(), inc.hello().timestamp),
        Ok(())
    );
}

#[test]
fn tampered_messages_fail() {
    let mut w = world(6);
    let (mut init, m1) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(1),
        &mut w.rng,
    )
    .unwrap();
    // Flip each byte of the Noise part of message 1.
    let noise_start = Header::LEN + 5;
    for i in noise_start..m1.len() {
        let mut t = m1.clone();
        t[i] ^= 0x01;
        assert_eq!(
            read_agent_init(w.pop.secret(), POP_ID, &t).err(),
            Some(HandshakeError::Noise),
            "byte {i}"
        );
    }
    // Framing changes are rejected before any crypto.
    let mut t = m1.clone();
    t[0] = 2;
    assert!(matches!(
        read_agent_init(w.pop.secret(), POP_ID, &t),
        Err(HandshakeError::Packet(_))
    ));
    assert_eq!(
        read_agent_init(w.pop.secret(), POP_ID, &m1[..HANDSHAKE_INIT_MIN_LEN - 1]).err(),
        Some(HandshakeError::TooShort)
    );

    let inc = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    let m2 = inc.accept(&welcome(&mut w.rng), &mut w.rng).unwrap();
    // A response with the wrong index leaves the handshake usable.
    let mut t = m2.clone();
    t[Header::LEN + 1] ^= 0xff;
    assert_eq!(
        init.read_response(&t),
        Err(HandshakeError::SenderIndexMismatch)
    );
    // A message 1 sent back is not a response.
    assert_eq!(
        init.read_response(&m1),
        Err(HandshakeError::UnexpectedMessage)
    );
    // A tampered (unauthenticated) response is rejected and leaves the
    // handshake pending: every byte, one at a time.
    for i in Header::LEN + 5..m2.len() {
        let mut t = m2.clone();
        t[i] ^= 1;
        assert_eq!(init.read_response(&t), Err(HandshakeError::Noise), "byte {i}");
    }
    // The genuine response still completes it, once.
    assert!(matches!(init.read_response(&m2), Ok(Outcome::Accepted(_))));
    assert_eq!(init.read_response(&m2), Err(HandshakeError::Finished));
}

#[test]
fn responder_validates_its_own_reply() {
    let mut w = world(7);
    let (_i, m1) = AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(1),
        &mut w.rng,
    )
    .unwrap();
    let mut bad = welcome(&mut w.rng);
    bad.version = 2; // not offered
    let inc = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    assert!(matches!(
        inc.accept(&bad, &mut w.rng),
        Err(HandshakeError::InvalidArgument(_))
    ));
    let mut bad = welcome(&mut w.rng);
    bad.mtu_default = 9000;
    let inc = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    assert!(inc.accept(&bad, &mut w.rng).is_err());
    // RNG failure is reported, not panicked on.
    let inc = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    assert_eq!(
        inc.accept(&welcome(&mut w.rng), &mut FailingRng),
        Err(HandshakeError::Random)
    );
    assert!(AgentInitiator::start(
        w.agent.secret(),
        &w.pop.public(),
        POP_ID,
        &hello(1),
        &mut FailingRng
    )
    .is_err());
    // No versions offered.
    let mut h = hello(1);
    h.versions = VersionSet::EMPTY;
    assert!(
        AgentInitiator::start(w.agent.secret(), &w.pop.public(), POP_ID, &h, &mut w.rng).is_err()
    );
}

#[test]
fn long_agent_version_is_truncated_and_reply_still_fits() {
    let mut w = world(8);
    let mut h = hello(1);
    h.agent_version = "é".repeat(200);
    let (mut init, m1) =
        AgentInitiator::start(w.agent.secret(), &w.pop.public(), POP_ID, &h, &mut w.rng).unwrap();
    let inc = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
    assert!(inc.hello().agent_version.len() <= MAX_AGENT_VERSION_LEN);
    let m2 = inc.accept(&welcome(&mut w.rng), &mut w.rng).unwrap();
    assert!(m2.len() <= m1.len());
    assert!(matches!(init.read_response(&m2), Ok(Outcome::Accepted(_))));
}

#[test]
fn mesh_handshake_two_sessions() {
    let mut rng = TestRng(9);
    let a = StaticKeypair::generate(&mut rng).unwrap();
    let b = StaticKeypair::generate(&mut rng).unwrap();
    let hello = MeshHello {
        timestamp: Tai64N::from_unix(50, 7),
        versions: VersionSet::SUPPORTED,
        pop_id: 2,
        boot_id: 0xb007,
    };
    let (mut init, m1) =
        MeshInitiator::start(a.secret(), &b.public(), 5, &hello, &mut rng).unwrap();
    // The responder knows the initiator id from its listed source address.
    let inc = read_mesh_init(b.secret(), 5, 2, &m1).unwrap();
    assert_eq!(inc.peer_key(), a.public());
    assert_eq!(inc.hello(), &hello);
    let data = SessionGrant::generate(&mut rng, |_| false).unwrap();
    let control = SessionGrant::generate(&mut rng, |id| id == data.id).unwrap();
    let wel = MeshWelcome {
        version: 1,
        boot_id: 0xb008,
        data,
        control,
    };
    let m2 = inc.accept(&wel, &mut rng).unwrap();
    assert!(m2.len() <= m1.len());
    assert_eq!(init.read_response(&m2).unwrap(), Outcome::Accepted(wel));

    // Wrong initiator id (prologue) fails; higher id may not initiate.
    assert_eq!(
        read_mesh_init(b.secret(), 5, 1, &m1).err(),
        Some(HandshakeError::Noise)
    );
    assert!(read_mesh_init(b.secret(), 5, 6, &m1).is_err());
    let mut h = hello.clone();
    h.pop_id = 9;
    assert!(MeshInitiator::start(a.secret(), &b.public(), 5, &h, &mut rng).is_err());
    // A mesh message 1 is not an agent message 1.
    assert_eq!(
        read_agent_init(b.secret(), 5, &m1).err(),
        Some(HandshakeError::Noise)
    );
    // Refusal for an unknown PoP key.
    let (mut init, m1) =
        MeshInitiator::start(a.secret(), &b.public(), 5, &hello, &mut rng).unwrap();
    let m2 = read_mesh_init(b.secret(), 5, 2, &m1)
        .unwrap()
        .refuse(Refusal::UnknownAgent, &mut rng)
        .unwrap();
    assert_eq!(
        init.read_response(&m2).unwrap(),
        Outcome::Refused(Refusal::UnknownAgent)
    );
}

#[test]
fn deterministic_with_injected_rng() {
    let run = || {
        let mut w = world(10);
        let (mut i, m1) = AgentInitiator::start(
            w.agent.secret(),
            &w.pop.public(),
            POP_ID,
            &hello(1),
            &mut w.rng,
        )
        .unwrap();
        let inc = read_agent_init(w.pop.secret(), POP_ID, &m1).unwrap();
        let m2 = inc.accept(&welcome(&mut w.rng), &mut w.rng).unwrap();
        i.read_response(&m2).unwrap();
        (m1, m2)
    };
    assert_eq!(run(), run());
}

#[test]
fn timestamps_order() {
    assert!(Tai64N::from_unix(1, 0) < Tai64N::from_unix(1, 1));
    assert!(Tai64N::from_unix(1, 999_999_999) < Tai64N::from_unix(2, 0));
    let t = Tai64N::from_system_time(std::time::SystemTime::UNIX_EPOCH);
    assert_eq!(t, Tai64N::from_unix(0, 0));
    assert_eq!(Tai64N::from_bytes(t.to_bytes()), t);
    let mut g = TimestampGuard::new();
    let k = PublicKey::from_bytes([1; 32]);
    assert!(g.check_and_record(&k, Tai64N::from_unix(5, 0)).is_ok());
    assert!(g.check_and_record(&k, Tai64N::from_unix(5, 0)).is_err());
    assert!(g.check_and_record(&k, Tai64N::from_unix(4, 0)).is_err());
    assert_eq!(g.keys().collect::<Vec<_>>(), [&k]);
    assert_eq!(g.last(&k), Some(Tai64N::from_unix(5, 0)));
    g.forget(&k);
    assert!(g.is_empty());
    // Bounded: a new key is refused when full, known keys still work, and
    // retain() frees room.
    let mut g = TimestampGuard::with_limit(2);
    let (a, b, c) = (
        PublicKey::from_bytes([1; 32]),
        PublicKey::from_bytes([2; 32]),
        PublicKey::from_bytes([3; 32]),
    );
    g.check_and_record(&a, Tai64N::from_unix(1, 0)).unwrap();
    g.check_and_record(&b, Tai64N::from_unix(1, 0)).unwrap();
    assert_eq!(g.check_and_record(&c, Tai64N::from_unix(1, 0)), Err(GuardError::Full));
    assert!(g.check_and_record(&a, Tai64N::from_unix(2, 0)).is_ok());
    g.retain(|k| *k != b);
    assert!(g.check_and_record(&c, Tai64N::from_unix(1, 0)).is_ok());
    assert_eq!(g.len(), 2);
}
