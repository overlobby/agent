//! Golden wire fixtures. Each test builds bytes deterministically and
//! compares them with a file in `tests/fixtures/`. A change to the wire
//! format makes these fail loudly.
//!
//! To regenerate after a deliberate, versioned format change:
//!
//! ```text
//! OVERLOBBY_UPDATE_FIXTURES=1 cargo test -p overlobby-proto --test fixtures
//! ```
//!
//! `envelope_mac_vectors.txt` is also the shared test-vector file for the
//! XDP program and any other MAC implementation.

mod common;

use common::{hex, unhex};
use overlobby_proto::control::{
    self, CloseReason, ControlMessage, EndpointRecord, ErrorMsg, ExtraPort, FixedText, HandshakeFrame,
    Keepalive, KeepaliveAck, LastFailover, List, MeshFrame, MtuProbe, MtuProbeAck, Ping,
    PlayerReport, PlayerSample, Pong, PoolAddress, Reachability, SampleMethod,
    PlayerRecord, SessionInfo, SessionInfoRequest, StatusReport, TunnelHealth,
    ENDPOINT_HOSTNAME_ROUTED, ENDPOINT_MESH, ENDPOINT_PROXY_V2,
};
use overlobby_proto::envelope::{Header, Kind};
use overlobby_proto::seq::{Seq, LANE_AGENT, LANE_DAEMON};
use overlobby_proto::version::VersionSet;
use overlobby_proto::{mac, MAX_DATAGRAM_LEN};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;

const KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const SESSION: u64 = 0x1122_3344_5566_7788;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn updating() -> bool {
    std::env::var_os("OVERLOBBY_UPDATE_FIXTURES").is_some()
}

fn wrap_hex(b: &[u8]) -> String {
    let h = hex(b);
    h.as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Compares `bytes` with `name.hex` (comment lines start with `#`).
fn check_hex(name: &str, comment: &str, bytes: &[u8]) {
    let path = dir().join(format!("{name}.hex"));
    if updating() {
        std::fs::create_dir_all(dir()).unwrap();
        let text = format!(
            "# {comment}\n# {} bytes\n{}\n",
            bytes.len(),
            wrap_hex(bytes)
        );
        std::fs::write(&path, text).unwrap();
        return;
    }
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "missing fixture {}; run with OVERLOBBY_UPDATE_FIXTURES=1",
            path.display()
        )
    });
    let body: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let want = unhex(&body);
    assert_eq!(
        hex(bytes),
        hex(&want),
        "wire format changed for fixture {name}; if deliberate, bump the version and regenerate"
    );
}

fn check_text(name: &str, text: &str) {
    let path = dir().join(name);
    if updating() {
        std::fs::create_dir_all(dir()).unwrap();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing fixture {}", path.display()));
    assert_eq!(text, want, "wire format changed for fixture {name}");
}

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(0x45))
        .collect()
}

#[test]
fn envelope_header() {
    let h = Header {
        version: 1,
        kind: Kind::Mesh as u8,
        pop: 0x0102,
        session: SESSION,
        seq: Seq::new(LANE_DAEMON, 0x0000_0a0b_0c0d_0e0f)
            .unwrap()
            .to_wire(),
        mac: [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7],
    };
    let mut b = [0u8; Header::LEN];
    h.encode(&mut b);
    check_hex(
        "envelope_header",
        "Header{v1, Mesh, pop 0x0102, session 0x1122334455667788, seq lane 1 counter 0x0a0b0c0d0e0f, mac a0..a7}",
        &b,
    );
    assert_eq!(Header::decode(&b), Ok(h));
}

/// Shared MAC test vectors: key 00..0f; FromAgent envelope, session
/// 0x1122334455667788, seq lane 0 counter 1, payload byte i = 0x45 + 7*i.
#[test]
fn envelope_mac_vectors() {
    let mut out = String::from(
        "# Overlobby envelope MAC test vectors (SipHash-2-4, whole-packet coverage)\n\
         # key = 000102030405060708090a0b0c0d0e0f\n\
         # each line: payload_len packet_hex(with mac field filled) mac_hex\n\
         # packet = FromAgent header, session 1122334455667788, seq 1, payload[i] = 0x45 + 7*i (mod 256)\n",
    );
    for plen in [0usize, 1, 3, 4, 5, 7, 8, 100, 1444] {
        let mut pkt = vec![0u8; Header::LEN + plen];
        Header::authenticated(Kind::FromAgent, 0, SESSION, 1)
            .write(&mut pkt)
            .unwrap();
        pkt[Header::LEN..].copy_from_slice(&payload(plen));
        mac::seal(&KEY, &mut pkt).unwrap();
        let tag = &pkt[20..28];
        out.push_str(&format!("{plen} {} {}\n", hex(&pkt), hex(tag)));
        assert_eq!(mac::verify(&KEY, &pkt), Ok(()));
    }
    check_text("envelope_mac_vectors.txt", &out);
}

/// Reading the vectors file back verifies with the implementation, so the
/// file itself is usable by other implementations.
#[test]
fn envelope_mac_vectors_verify() {
    if updating() {
        return;
    }
    let text = std::fs::read_to_string(dir().join("envelope_mac_vectors.txt")).unwrap();
    let mut n = 0;
    for line in text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let mut parts = line.split(' ');
        let plen: usize = parts.next().unwrap().parse().unwrap();
        let pkt = unhex(parts.next().unwrap());
        let tag = unhex(parts.next().unwrap());
        assert_eq!(pkt.len(), Header::LEN + plen);
        assert_eq!(&pkt[20..28], &tag[..]);
        assert_eq!(mac::verify(&KEY, &pkt), Ok(()));
        n += 1;
    }
    assert_eq!(n, 9);
}

fn control_fixture(name: &str, comment: &str, msg: ControlMessage<'_>) {
    let mut buf = [0u8; MAX_DATAGRAM_LEN];
    let n = if msg.auth() == control::Auth::Mac {
        control::encode_authenticated(
            &msg,
            SESSION,
            Seq::new(LANE_AGENT, 1).unwrap(),
            &KEY,
            &mut buf,
        )
    } else {
        control::encode_unauthenticated(&msg, &mut buf)
    }
    .unwrap();
    check_hex(name, comment, &buf[..n]);
    let back = control::decode_packet(&buf[..n]).unwrap();
    assert_eq!(back.message, msg);
}

#[test]
fn control_messages() {
    let mac_note = "MAC'd: session 0x1122334455667788, seq 1, key 00..0f";
    control_fixture(
        "control_handshake_init_frame",
        "HandshakeInit framing, sender_index 0xdeadbeef, noise = 01 02 03 (not a real Noise message)",
        ControlMessage::HandshakeInit(HandshakeFrame {
            sender_index: 0xdead_beef,
            noise: &[1, 2, 3],
        }),
    );
    control_fixture(
        "control_handshake_resp_frame",
        "HandshakeResp framing, sender_index 0xdeadbeef, noise = 04 05",
        ControlMessage::HandshakeResp(HandshakeFrame {
            sender_index: 0xdead_beef,
            noise: &[4, 5],
        }),
    );
    control_fixture(
        "control_keepalive",
        &format!("Keepalive active, epoch 1765000000123, time 123456789, rtt 23000, loss 5, inner_mtu 1432; {mac_note}"),
        ControlMessage::Keepalive(Keepalive {
            active: true,
            link_epoch: 1_765_000_000_123,
            agent_time_us: 123_456_789,
            rtt_us: 23_000,
            loss_permille: 5,
            inner_mtu: Some(1432),
            rttvar_us: None,
        }),
    );
    // TLV 2 rttvar. `control_keepalive` above is what an
    // agent older than the field sends; it must keep decoding.
    control_fixture(
        "control_keepalive_rttvar",
        &format!("Keepalive active, epoch 1765000000123, time 123456789, rtt 23000, loss 5, rttvar 1200 (TLV 2); {mac_note}"),
        ControlMessage::Keepalive(Keepalive {
            active: true,
            link_epoch: 1_765_000_000_123,
            agent_time_us: 123_456_789,
            rtt_us: 23_000,
            loss_permille: 5,
            inner_mtu: None,
            rttvar_us: Some(1200),
        }),
    );
    control_fixture(
        "control_keepalive_ack",
        &format!("KeepaliveAck time 123456789, draining+unconfirmed, 100.64.7.9:41000, config 77; {mac_note}"),
        ControlMessage::KeepaliveAck(KeepaliveAck {
            agent_time_us: 123_456_789,
            draining: true,
            unconfirmed: true,
            reflexive: SocketAddrV4::new(Ipv4Addr::new(100, 64, 7, 9), 41000),
            config_version: 77,
        }),
    );
    control_fixture(
        "control_session_info_request",
        &format!("SessionInfoRequest page 2; {mac_note}"),
        ControlMessage::SessionInfoRequest(SessionInfoRequest { page: 2 }),
    );
    let eps = [
        EndpointRecord {
            tunnel_id: 0x0102_0304_0506_0708,
            pool_id: 1,
            proto: 6,
            public_port: 25565,
            port_count: 1,
            alias_port: 40001,
            flags: ENDPOINT_HOSTNAME_ROUTED | ENDPOINT_PROXY_V2,
            profile: FixedText::new("minecraft-java").unwrap(),
            label: FixedText::new("survival").unwrap(),
            domain: FixedText::new("example.gg").unwrap(),
        },
        EndpointRecord {
            tunnel_id: 9,
            pool_id: 1,
            proto: 17,
            public_port: 19132,
            port_count: 2,
            alias_port: 0,
            flags: ENDPOINT_MESH,
            profile: FixedText::new("minecraft-bedrock").unwrap(),
            label: FixedText::EMPTY,
            domain: FixedText::EMPTY,
        },
    ];
    let pools = [PoolAddress {
        pool_id: 1,
        addr: Ipv4Addr::new(203, 0, 113, 10),
    }];
    control_fixture(
        "control_session_info",
        &format!(
            "SessionInfo format 1, config 77, page 0/1, 2 endpoints, 1 pool address, 1 ban, 1 guarded endpoint, 1 allowed player; {mac_note}"
        ),
        ControlMessage::SessionInfo(SessionInfo {
            config_version: 77,
            page: 0,
            pages: 1,
            endpoints: List::Slice(&eps),
            pools: List::Slice(&pools),
            bans: List::Slice(&[PlayerRecord {
                tunnel_id: 1,
                addr: Ipv4Addr::new(203, 0, 113, 9).into(),
            }]),
            guarded: List::Slice(&[EndpointRecord::new(10, 1, 17, 30_010, 1)]),
            allowed: List::Slice(&[PlayerRecord {
                tunnel_id: 10,
                addr: Ipv4Addr::new(203, 0, 113, 8).into(),
            }]),
        }),
    );
    control_fixture(
        "control_mtu_probe",
        &format!("MtuProbe id 42, size 64 (datagram length); {mac_note}"),
        ControlMessage::MtuProbe(MtuProbe {
            probe_id: 42,
            size: 64,
        }),
    );
    control_fixture(
        "control_mtu_probe_ack",
        &format!("MtuProbeAck id 42, size 1472; {mac_note}"),
        ControlMessage::MtuProbeAck(MtuProbeAck {
            probe_id: 42,
            size: 1472,
        }),
    );
    control_fixture(
        "control_close",
        &format!("Close reason replaced (2); {mac_note}"),
        ControlMessage::Close(CloseReason::Replaced),
    );
    control_fixture(
        "control_ping",
        "Ping nonce 0x0102030405060708, minimum padding",
        ControlMessage::Ping(Ping::new(0x0102_0304_0506_0708)),
    );
    control_fixture(
        "control_pong",
        "Pong nonce 0x0102030405060708, pop 12, draining",
        ControlMessage::Pong(Pong {
            nonce: 0x0102_0304_0506_0708,
            pop_id: 12,
            draining: true,
        }),
    );
    control_fixture(
        "control_error_unsupported_version",
        "Error unsupported version, supported = {1}. PERMANENT FORMAT: must never change.",
        ControlMessage::Error(ErrorMsg::UnsupportedVersion {
            supported: VersionSet::SUPPORTED,
        }),
    );
    let health = [TunnelHealth {
        tunnel_id: 9,
        state: Reachability::Reachable,
        local_rtt_us: 300,
    }];
    control_fixture(
        "control_status_report",
        &format!(
            "StatusReport 0.1.0/linux, tunnel 9 reachable local rtt 300 (stride 13), last failover 2->1 gap 1180 ms 140 s ago (TLV 7), simple-voice-chat found (TLV 8), udp 30200 of tunnel 9 answered (TLV 9); {mac_note}"
        ),
        ControlMessage::StatusReport(StatusReport {
            agent_version: Some("0.1.0"),
            os: Some("linux"),
            tunnels: List::Slice(&health),
            last_failover: Some(LastFailover {
                from_pop: 2,
                to_pop: 1,
                gap_ms: 1180,
                ago_s: 140,
            }),
            addons_found: Some("simple-voice-chat"),
            extras_answered: List::Slice(&[ExtraPort {
                tunnel_id: 9,
                proto: 17,
                public_port: 30_200,
            }]),
        }),
    );
    let players = [
        PlayerSample {
            method: SampleMethod::TcpJoin,
            flags: control::SAMPLE_MESH_KNOWN,
            player_rtt_us: 31_200,
            player_age_s: 754,
            connected_s: 754,
            mesh_rtt_us: 9_800,
            mesh_rttvar_us: 400,
            mesh_loss_permille: 2,
            ..PlayerSample::new(
                SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 18), 43000),
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 19), 25565),
                6,
                3,
                1,
            )
        },
        PlayerSample {
            method: SampleMethod::TcpLive,
            flags: control::SAMPLE_RELAYED
                | control::SAMPLE_JITTER_KNOWN
                | control::SAMPLE_RESENT_KNOWN,
            player_rtt_us: 44_000,
            player_rttvar_us: 2_100,
            player_age_s: 1,
            player_resent_permille: 3,
            connected_s: 60,
            ..PlayerSample::new(
                SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 77), 60001),
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 25565),
                6,
                1,
                1,
            )
        },
    ];
    control_fixture(
        "control_player_report",
        &format!(
            "PlayerReport id 7, part 0/1, truncated; tcp_join 198.51.100.18:43000 to 203.0.113.19:25565 entry 3 via 1 rtt 31200 mesh 9800/400/2; tcp_live relayed 192.0.2.77:60001 rtt 44000 var 2100 resent 3; {mac_note}"
        ),
        ControlMessage::PlayerReport(PlayerReport {
            report_id: 7,
            part: 0,
            parts: 1,
            flags: control::REPORT_TRUNCATED,
            samples: List::Slice(&players),
        }),
    );
    control_fixture(
        "control_mesh_passthrough",
        &format!("Mesh type 0x21 (LinkUpdateAck) passthrough body 8 bytes; {mac_note}"),
        ControlMessage::Mesh(MeshFrame {
            msg_type: 0x21,
            body: &[0, 0, 0, 0, 0, 0, 0, 5],
        }),
    );
}

/// What agents before per-player ping send: `TunnelHealth` with the 9-byte
/// stride and no TLV 7. A newer PoP must keep reading it, with the new
/// fields at their defaults. This fixture is frozen (never regenerated).
#[test]
fn control_status_report_from_older_agent() {
    let path = dir().join("control_status_report_v1.hex");
    let text = std::fs::read_to_string(path).unwrap();
    let body: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    let bytes = unhex(&body);
    overlobby_proto::mac::verify(&KEY, &bytes).unwrap();
    let pkt = control::decode_packet(&bytes).unwrap();
    let ControlMessage::StatusReport(s) = pkt.message else {
        panic!("{:?}", pkt.message)
    };
    assert_eq!(s.agent_version, Some("0.1.0"));
    assert_eq!(s.last_failover, None);
    assert_eq!(
        s.tunnels.to_vec(),
        [TunnelHealth {
            tunnel_id: 9,
            state: Reachability::Reachable,
            local_rtt_us: 0,
        }]
    );
    assert_eq!(s.tunnels.to_vec()[0].local_rtt_us(), None);
}

/// Mesh messages from a daemon whose link records are 56 bytes (before
/// the world fields): they read as hosting no world. These fixtures are
/// frozen (never regenerated).
#[test]
fn mesh_records_from_older_daemon() {
    use overlobby_proto::control::mesh::*;
    use overlobby_proto::session::LinkRole;
    let read = |name: &str| {
        let text = std::fs::read_to_string(dir().join(format!("{name}.hex"))).unwrap();
        let body: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect();
        unhex(&body)
    };
    let first = LinkRecord {
        agent: [0xa1; 32],
        pop: 2,
        role: LinkRole::Active,
        usable: true,
        withdrawn: false,
        epoch: 1_765_000_000_123,
        mtu: 1400,
        version: 41,
        agent_rtt_ms: 18,
        world: 0,
        term: 0,
        world_open: false,
    };
    let update = read("mesh_link_update_v1");
    mac::verify(&KEY, &update).unwrap();
    let ControlMessage::Mesh(f) = control::decode_packet(&update).unwrap().message else {
        panic!()
    };
    let Some(MeshMessage::LinkUpdate { update_seq: 5, records }) = MeshMessage::decode(f).unwrap()
    else {
        panic!()
    };
    let records: Vec<_> = records.iter().collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0], first);
    assert_eq!((records[1].world, records[1].term, records[1].world_open), (0, 0, false));
    assert!(records[1].withdrawn);

    let nack = read("mesh_route_nack_v1");
    mac::verify(&KEY, &nack).unwrap();
    let ControlMessage::Mesh(f) = control::decode_packet(&nack).unwrap().message else {
        panic!()
    };
    assert_eq!(
        MeshMessage::decode(f).unwrap(),
        Some(MeshMessage::RouteNack {
            agent: [0xa1; 32],
            record: Some(first)
        })
    );
}

/// Mesh control messages (types 0x20-0x2a) as they go on a mesh
/// control session.
#[test]
fn mesh_messages() {
    use overlobby_proto::control::mesh::*;
    use overlobby_proto::session::LinkRole;
    let mac_note = "MAC'd: session 0x1122334455667788, seq 1, key 00..0f";
    let records = [
        LinkRecord {
            agent: [0xa1; 32],
            pop: 2,
            role: LinkRole::Active,
            usable: true,
            withdrawn: false,
            epoch: 1_765_000_000_123,
            mtu: 1400,
            version: 41,
            agent_rtt_ms: 18,
            world: 0x0000_0000_0001_e240,
            term: 3,
            world_open: true,
        },
        LinkRecord {
            agent: [0xb2; 32],
            pop: 2,
            role: LinkRole::Standby,
            usable: false,
            withdrawn: true,
            epoch: 7,
            mtu: 1444,
            version: 42,
            agent_rtt_ms: 0,
            world: 0,
            term: 0,
            world_open: false,
        },
    ];
    let relay_samples = [overlobby_proto::control::PlayerSample {
        method: overlobby_proto::control::SampleMethod::TcpJoin,
        flags: overlobby_proto::control::SAMPLE_MESH_KNOWN,
        player_rtt_us: 31_200,
        player_age_s: 5,
        connected_s: 9,
        mesh_rtt_us: 9_800,
        mesh_rttvar_us: 400,
        mesh_loss_permille: 2,
        ..overlobby_proto::control::PlayerSample::new(
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 34), 43000),
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(203, 0, 113, 35), 30002),
            6,
            2,
            1,
        )
    }];
    let cases: Vec<(&str, &str, MeshMessage<'_>)> = vec![
        (
            "mesh_link_update",
            "LinkUpdate seq 5, two records (active usable, world 123456 term 3 open; standby withdrawn)",
            MeshMessage::LinkUpdate {
                update_seq: 5,
                records: List::Slice(&records),
            },
        ),
        (
            "mesh_link_update_ack",
            "LinkUpdateAck seq 5",
            MeshMessage::LinkUpdateAck { update_seq: 5 },
        ),
        (
            "mesh_snapshot_request",
            "SnapshotRequest",
            MeshMessage::SnapshotRequest,
        ),
        (
            "mesh_snapshot",
            "Snapshot id 3, part 0 of 1, one record (world 123456 term 3 open)",
            MeshMessage::Snapshot {
                snapshot_id: 3,
                part: 0,
                parts: 1,
                records: List::Slice(&records[..1]),
            },
        ),
        (
            "mesh_probe",
            "Probe seq 9, sent 1000000 us",
            MeshMessage::Probe(Probe {
                probe_seq: 9,
                sent_us: 1_000_000,
            }),
        ),
        (
            "mesh_probe_reply",
            "ProbeReply seq 9, sent 1000000 us, received 5000 us",
            MeshMessage::ProbeReply(ProbeReply {
                probe_seq: 9,
                sent_us: 1_000_000,
                received_us: 5_000,
            }),
        ),
        (
            "mesh_route_nack",
            "RouteNack for agent a1.., with the replier's record (world 123456 term 3 open)",
            MeshMessage::RouteNack {
                agent: [0xa1; 32],
                record: Some(records[0]),
            },
        ),
        (
            "mesh_goodbye",
            "Goodbye shutting down",
            MeshMessage::Goodbye(GoodbyeReason::ShuttingDown),
        ),
        (
            "mesh_player_relay",
            "PlayerRelay for agent a1.., id 7, part 0/1; tcp_join 198.51.100.34:43000 to 203.0.113.35:30002 entry 2 via 1 rtt 31200 age 5 connected 9, mesh 9800/400/2",
            MeshMessage::PlayerRelay(PlayerRelay {
                agent: [0xa1; 32],
                report_id: 7,
                part: 0,
                parts: 1,
                flags: 0,
                samples: List::Slice(&relay_samples),
            }),
        ),
        (
            "mesh_player_pass",
            "PlayerPass id 5c.., tunnel 42, player 198.51.100.34:43000",
            MeshMessage::PlayerPass(PlayerPass {
                id: [0x5c; 16],
                tunnel: 42,
                player: "198.51.100.34:43000".parse().unwrap(),
            }),
        ),
        (
            "mesh_players_here",
            "PlayersHere tunnel 42, players 7",
            MeshMessage::PlayersHere(PlayersHere { tunnel: 42, players: 7 }),
        ),
    ];
    for (name, comment, m) in cases {
        let mut scratch = [0u8; MAX_DATAGRAM_LEN];
        let mut buf = [0u8; MAX_DATAGRAM_LEN];
        let n = m
            .encode_packet(
                SESSION,
                Seq::new(LANE_AGENT, 1).unwrap(),
                &KEY,
                &mut scratch,
                &mut buf,
            )
            .unwrap();
        check_hex(name, &format!("{comment}; {mac_note}"), &buf[..n]);
        let back = control::decode_packet(&buf[..n]).unwrap();
        let ControlMessage::Mesh(frame) = back.message else {
            panic!("{name}: not a mesh frame");
        };
        assert_eq!(MeshMessage::decode(frame).unwrap(), Some(m), "{name}");
        mac::verify(&KEY, &buf[..n]).unwrap();
    }
}

/// A complete agent handshake transcript with fixed keys and a fixed random
/// stream. Pins the Noise pattern, prologue, payload TLVs, padding and
/// framing together.
#[cfg(feature = "std")]
#[test]
fn handshake_transcript() {
    use common::TestRng;
    use overlobby_proto::handshake::*;
    use overlobby_proto::keys::{StaticKeypair, StaticSecret};
    use overlobby_proto::mac::MacKey;
    use overlobby_proto::session::{KeepaliveTiming, LinkRole};

    let agent = StaticKeypair::from_secret(StaticSecret::from_bytes([0x11; 32]));
    let pop = StaticKeypair::from_secret(StaticSecret::from_bytes([0x22; 32]));
    let mut rng = TestRng(0xf1f1);
    let hello = AgentHello {
        timestamp: Tai64N::from_unix(1_765_000_000, 5),
        versions: VersionSet::SUPPORTED,
        agent_version: "0.1.0".into(),
        role: LinkRole::Active,
        link_epoch: 42,
        capabilities: 0,
    };
    let (mut init, m1) =
        AgentInitiator::start(agent.secret(), &pop.public(), 7, &hello, &mut rng).unwrap();
    check_hex(
        "handshake_agent_init",
        "HandshakeInit: agent secret 11*32, PoP secret 22*32, PoP id 7, test RNG seed 0xf1f1",
        &m1,
    );
    let inc = read_agent_init(pop.secret(), 7, &m1).unwrap();
    assert_eq!(inc.hello(), &hello);
    let welcome = AgentWelcome {
        session: SessionGrant {
            id: SESSION,
            key: MacKey::from_bytes(KEY),
        },
        version: 1,
        keepalive: KeepaliveTiming::DEFAULT,
        reflexive: Some(SocketAddrV4::new(Ipv4Addr::new(100, 64, 7, 9), 41000)),
        config_version: 77,
        mtu_default: 1400,
    };
    let m2 = inc.accept(&welcome, &mut rng).unwrap();
    check_hex(
        "handshake_agent_resp",
        "HandshakeResp to handshake_agent_init: ok, session 0x1122334455667788, key 00..0f, config 77",
        &m2,
    );
    assert_eq!(init.read_response(&m2).unwrap(), Outcome::Accepted(welcome));
}

#[cfg(feature = "std")]
#[test]
fn signed_poplist() {
    use overlobby_proto::keys::PublicKey;
    use overlobby_proto::poplist::*;
    let key = PopListSigningKey::from_seed(&[0x33; 32]);
    let list = PopList {
        serial: 3,
        issued_at: 1_765_000_000,
        pops: vec![PopEntry {
            id: 1,
            state: PopState::Active,
            static_key: PublicKey::from_bytes([0x44; 32]),
            name: "fra1".into(),
            region: "eu-central".into(),
            https_host: "fra1.example.net".into(),
            agent_addrs_v4: vec![Ipv4Addr::new(192, 0, 2, 1)],
            agent_addrs_v6: vec![],
            pool_addrs: vec![PoolAddress {
                pool_id: 1,
                addr: Ipv4Addr::new(203, 0, 113, 1),
            }],
            site: String::new(),
        }],
        extensions: Extensions::default(),
    };
    let signed = list.sign(&key).unwrap();
    check_hex(
        "poplist_signed",
        "Signed PoP list serial 3, one PoP; Ed25519 seed 33*32",
        &signed.to_bytes(),
    );
    assert_eq!(signed.verify(&[key.verifying_key()]).unwrap(), list);

    // The same list with shared worlds (extension tag 1).
    let list = PopList {
        serial: 4,
        extensions: Extensions {
            worlds: Some(Worlds {
                gate_host: "worlds.example.net".into(),
                storage_host: "files.example.net".into(),
                gate_keys: vec![PublicKey::from_bytes([0x55; 32]), PublicKey::from_bytes([0x66; 32])],
            }),
            unknown: vec![],
            malformed: false,
        },
        ..list
    };
    let signed = list.sign(&key).unwrap();
    check_hex(
        "poplist_signed_worlds",
        "Signed PoP list serial 4, one PoP, worlds: gate worlds.example.net, storage files.example.net, gate keys 55*32 then 66*32; Ed25519 seed 33*32",
        &signed.to_bytes(),
    );
    assert_eq!(signed.verify(&[key.verifying_key()]).unwrap(), list);
}

/// Read by the API's tests too: it seals the same bytes.
#[test]
fn sealed_pairing_code() {
    struct Fixed;
    impl overlobby_proto::rand::SecureRandom for Fixed {
        fn fill(&mut self, dest: &mut [u8]) -> Result<(), overlobby_proto::rand::RandomError> {
            dest.fill(0x42);
            Ok(())
        }
    }
    let key = overlobby_proto::keys::StaticSecret::from_bytes([7; 32]);
    let sealed = overlobby_proto::sealed::seal(&key.public_key(), b"WDJB-MJHT-KQRS", &mut Fixed).unwrap();
    check_hex(
        "sealed_pairing_code",
        "\"WDJB-MJHT-KQRS\" sealed for private key 07 x32, with one-use private key 42 x32",
        &sealed,
    );
}
