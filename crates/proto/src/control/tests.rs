use super::*;
use crate::seq::Seq;
use core::net::{IpAddr, Ipv6Addr};

fn round_trip(msg: ControlMessage<'_>) {
    let mut buf = [0u8; MAX_DATAGRAM_LEN];
    let n = msg.encode(&mut buf).unwrap();
    assert_eq!(n, msg.encoded_len(), "{msg:?}");
    let back = ControlMessage::decode(&buf[..n]).unwrap();
    assert_eq!(back, msg);
    // Re-encoding the decoded form gives the same bytes.
    let mut buf2 = [0u8; MAX_DATAGRAM_LEN];
    let n2 = back.encode(&mut buf2).unwrap();
    assert_eq!(&buf[..n], &buf2[..n2]);
    // Every strict prefix either fails or (for TLV tails) decodes to a
    // message that is not the full one; never panics.
    for cut in 0..n {
        let _ = ControlMessage::decode(&buf[..cut]);
    }
    // Too-small output buffer is reported, not panicked on.
    if n > 0 {
        assert_eq!(
            msg.encode(&mut buf2[..n - 1]),
            Err(EncodeError::BufferTooSmall { needed: n })
        );
    }
}

pub(crate) fn samples() -> std::vec::Vec<ControlMessage<'static>> {
    static ENDPOINTS: [EndpointRecord; 2] = [
        EndpointRecord {
            tunnel_id: 0x1122_3344_5566_7788,
            pool_id: 1,
            proto: 6,
            public_port: 25565,
            port_count: 1,
            alias_port: 40001,
            flags: ENDPOINT_HOSTNAME_ROUTED,
            ..EndpointRecord::new(0, 0, 0, 0, 0)
        },
        EndpointRecord {
            tunnel_id: 9,
            pool_id: 2,
            proto: 17,
            public_port: 27015,
            port_count: 10,
            alias_port: 0,
            flags: 0,
            ..EndpointRecord::new(0, 0, 0, 0, 0)
        },
    ];
    static BANS: [PlayerRecord; 2] = [
        PlayerRecord {
            tunnel_id: 7,
            addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        },
        PlayerRecord {
            tunnel_id: 7,
            addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9)),
        },
    ];
    static POOLS: [PoolAddress; 2] = [
        PoolAddress {
            pool_id: 1,
            addr: Ipv4Addr::new(203, 0, 113, 10),
        },
        PoolAddress {
            pool_id: 2,
            addr: Ipv4Addr::new(198, 51, 100, 20),
        },
    ];
    static HEALTH: [TunnelHealth; 2] = [
        TunnelHealth {
            tunnel_id: 9,
            state: Reachability::Reachable,
            local_rtt_us: 312,
        },
        TunnelHealth {
            tunnel_id: 10,
            state: Reachability::Unreachable,
            local_rtt_us: 0,
        },
    ];
    static EXTRAS: [ExtraPort; 2] = [
        ExtraPort {
            tunnel_id: 9,
            proto: 17,
            public_port: 30_200,
        },
        ExtraPort {
            tunnel_id: 10,
            proto: 6,
            public_port: 30_201,
        },
    ];
    static PLAYERS: [PlayerSample; 2] = [
        quality_tests::sample_tcp_join(),
        quality_tests::sample_relayed(),
    ];
    vec![
        ControlMessage::HandshakeInit(HandshakeFrame {
            sender_index: 0xdead_beef,
            noise: &[1, 2, 3, 4, 5],
        }),
        ControlMessage::HandshakeResp(HandshakeFrame {
            sender_index: 7,
            noise: &[9; 48],
        }),
        ControlMessage::Keepalive(Keepalive {
            active: true,
            link_epoch: 1_765_000_000_000,
            agent_time_us: 123_456_789,
            rtt_us: 23_000,
            loss_permille: 5,
            inner_mtu: Some(1432),
            rttvar_us: Some(1_200),
        }),
        ControlMessage::Keepalive(Keepalive {
            active: false,
            link_epoch: 3,
            agent_time_us: 1,
            rtt_us: 0,
            loss_permille: 0,
            inner_mtu: None,
            rttvar_us: None,
        }),
        ControlMessage::KeepaliveAck(KeepaliveAck {
            agent_time_us: 123_456_789,
            draining: true,
            unconfirmed: false,
            reflexive: SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 2), 40123),
            config_version: 77,
        }),
        ControlMessage::SessionInfoRequest(SessionInfoRequest { page: 3 }),
        ControlMessage::SessionInfo(SessionInfo {
            config_version: 77,
            page: 0,
            pages: 2,
            endpoints: List::Slice(&ENDPOINTS),
            pools: List::Slice(&POOLS),
            bans: List::Slice(&BANS),
            guarded: List::Slice(&ENDPOINTS),
            allowed: List::Slice(&BANS),
        }),
        ControlMessage::SessionInfo(SessionInfo {
            config_version: 1,
            page: 0,
            pages: 1,
            endpoints: List::empty(),
            pools: List::empty(),
            bans: List::empty(),
            guarded: List::empty(),
            allowed: List::empty(),
        }),
        ControlMessage::MtuProbe(MtuProbe {
            probe_id: 42,
            size: 1472,
        }),
        ControlMessage::MtuProbe(MtuProbe {
            probe_id: 1,
            size: MtuProbe::MIN_SIZE,
        }),
        ControlMessage::MtuProbeAck(MtuProbeAck {
            probe_id: 42,
            size: 1472,
        }),
        ControlMessage::Close(CloseReason::Replaced),
        ControlMessage::Close(CloseReason::Other(200)),
        ControlMessage::Ping(Ping::new(0x0102_0304_0506_0708)),
        ControlMessage::Ping(Ping {
            nonce: 5,
            padding: 100,
        }),
        ControlMessage::Pong(Pong {
            nonce: 0x0102_0304_0506_0708,
            pop_id: 12,
            draining: true,
        }),
        ControlMessage::Error(ErrorMsg::UnsupportedVersion {
            supported: VersionSet::SUPPORTED,
        }),
        ControlMessage::Error(ErrorMsg::Other {
            code: 9,
            detail: b"later",
        }),
        ControlMessage::StatusReport(StatusReport {
            agent_version: Some("0.3.1"),
            os: Some("linux x86_64"),
            tunnels: List::Slice(&HEALTH),
            last_failover: Some(LastFailover {
                from_pop: 2,
                to_pop: 1,
                gap_ms: 1_180,
                ago_s: 140,
            }),
            addons_found: Some("simple-voice-chat"),
            extras_answered: List::Slice(&EXTRAS),
        }),
        ControlMessage::StatusReport(StatusReport::default()),
        ControlMessage::PlayerReport(PlayerReport {
            report_id: 7,
            part: 0,
            parts: 1,
            flags: 0,
            samples: List::Slice(&PLAYERS),
        }),
        ControlMessage::PlayerReport(PlayerReport {
            report_id: u32::MAX,
            part: 7,
            parts: MAX_REPORT_PARTS,
            flags: REPORT_TRUNCATED,
            samples: List::empty(),
        }),
        ControlMessage::Mesh(MeshFrame {
            msg_type: 0x20,
            body: &[0, 0, 0, 0, 0, 0, 0, 1],
        }),
    ]
}

#[test]
fn every_message_round_trips() {
    for m in samples() {
        round_trip(m);
    }
}

#[test]
fn every_type_is_sampled() {
    let all = [
        MessageType::HandshakeInit,
        MessageType::HandshakeResp,
        MessageType::Keepalive,
        MessageType::KeepaliveAck,
        MessageType::SessionInfoRequest,
        MessageType::SessionInfo,
        MessageType::MtuProbe,
        MessageType::MtuProbeAck,
        MessageType::Close,
        MessageType::Ping,
        MessageType::Pong,
        MessageType::Error,
        MessageType::StatusReport,
        MessageType::PlayerReport,
    ];
    let s = samples();
    for t in all {
        assert!(s.iter().any(|m| m.message_type() == Some(t)), "{t:?}");
        assert_eq!(MessageType::from_u8(t as u8), Some(t));
    }
    assert_eq!(MessageType::from_u8(TYPE_RESERVED_COOKIE), None);
    assert_eq!(MessageType::from_u8(0x10), None);
}

#[test]
fn unknown_and_reserved_types() {
    assert_eq!(
        ControlMessage::decode(&[0x0d]),
        Err(DecodeError::UnknownType(0x0d))
    );
    assert_eq!(
        ControlMessage::decode(&[0x00]),
        Err(DecodeError::UnknownType(0))
    );
    assert_eq!(ControlMessage::decode(&[]), Err(DecodeError::Truncated));
    assert!(matches!(
        ControlMessage::decode(&[0x3f]),
        Ok(ControlMessage::Mesh(MeshFrame { msg_type: 0x3f, .. }))
    ));
    assert_eq!(
        ControlMessage::decode(&[0x40]),
        Err(DecodeError::UnknownType(0x40))
    );
}

#[test]
fn forward_compatible_extensions() {
    // Unknown TLV in a keepalive is skipped; trailing bytes after a fixed
    // body are ignored.
    let mut buf = [0u8; 64];
    let k = Keepalive {
        inner_mtu: Some(1400),
        ..Keepalive::default()
    };
    let n = ControlMessage::Keepalive(k).encode(&mut buf).unwrap();
    buf[n..n + 5].copy_from_slice(&[99, 0, 2, 0xaa, 0xbb]);
    assert_eq!(
        ControlMessage::decode(&buf[..n + 5]),
        Ok(ControlMessage::Keepalive(k))
    );
    // Duplicate known TLV is rejected.
    buf[n..n + 5].copy_from_slice(&[1, 0, 2, 0x05, 0x78]);
    assert_eq!(
        ControlMessage::decode(&buf[..n + 5]),
        Err(DecodeError::DuplicateField(1))
    );
    let ack = ControlMessage::Close(CloseReason::Shutdown);
    let n = ack.encode(&mut buf).unwrap();
    assert_eq!(ControlMessage::decode(&buf[..n + 3]), Ok(ack));
    // A SessionInfo record with a larger stride (fields appended later)
    // still decodes.
    let mut b = std::vec::Vec::new();
    b.push(MessageType::SessionInfo as u8);
    b.push(SESSION_INFO_FORMAT);
    b.extend_from_slice(&5u64.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.push(23);
    let mut rec = [0u8; 23];
    rec[..8].copy_from_slice(&1u64.to_be_bytes());
    rec[12] = 17;
    rec[13..15].copy_from_slice(&7777u16.to_be_bytes());
    rec[15..17].copy_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&rec);
    b.extend_from_slice(&0u16.to_be_bytes());
    b.push(8);
    match ControlMessage::decode(&b).unwrap() {
        ControlMessage::SessionInfo(s) => {
            let e: std::vec::Vec<_> = s.endpoints.iter().collect();
            assert_eq!(e.len(), 1);
            assert_eq!(e[0].public_port, 7777);
            assert!(e[0].matches(17, 7777));
            assert!(!e[0].matches(17, 7778));
        }
        other => panic!("{other:?}"),
    }
    // A newer SessionInfo format is refused, not misread.
    b[1] = 2;
    assert_eq!(
        ControlMessage::decode(&b),
        Err(DecodeError::UnsupportedFormat(2))
    );
}

#[test]
fn invalid_values_rejected() {
    let mut buf = [0u8; 1500];
    // Ping without enough padding.
    assert!(ControlMessage::decode(&[0x0a, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0]).is_err());
    assert_eq!(
        ControlMessage::Ping(Ping {
            nonce: 1,
            padding: 2
        })
        .encode(&mut buf),
        Err(EncodeError::Invalid("ping padding too short"))
    );
    // MTU probe whose size disagrees with its length.
    let n = ControlMessage::MtuProbe(MtuProbe {
        probe_id: 1,
        size: 100,
    })
    .encode(&mut buf)
    .unwrap();
    assert!(ControlMessage::decode(&buf[..n - 1]).is_err());
    assert!(ControlMessage::decode(&buf[..n]).is_ok());
    assert!(ControlMessage::MtuProbe(MtuProbe {
        probe_id: 1,
        size: 10
    })
    .encode(&mut buf)
    .is_err());
    // Endpoint with zero ports.
    let bad = [EndpointRecord {
        tunnel_id: 1,
        pool_id: 1,
        proto: 6,
        public_port: 1,
        port_count: 0,
        alias_port: 0,
        flags: 0,
        ..EndpointRecord::new(0, 0, 0, 0, 0)
    }];
    let si = ControlMessage::SessionInfo(SessionInfo {
        config_version: 1,
        page: 0,
        pages: 1,
        endpoints: List::Slice(&bad),
        pools: List::empty(),
        bans: List::empty(),
            guarded: List::empty(),
            allowed: List::empty(),
    });
    assert!(si.encode(&mut buf).is_err());
    // Page out of range.
    let si = ControlMessage::SessionInfo(SessionInfo {
        config_version: 1,
        page: 1,
        pages: 1,
        endpoints: List::empty(),
        pools: List::empty(),
        bans: List::empty(),
            guarded: List::empty(),
            allowed: List::empty(),
    });
    assert!(si.encode(&mut buf).is_err());
    // Error code 1 must use the typed variant.
    assert!(ControlMessage::Error(ErrorMsg::Other {
        code: 1,
        detail: &[]
    })
    .encode(&mut buf)
    .is_err());
    // Invalid UTF-8 in a status report.
    assert_eq!(
        ControlMessage::decode(&[0x0e, 1, 0, 1, 0xff]),
        Err(DecodeError::Utf8)
    );
    // Mesh type outside range.
    assert!(ControlMessage::Mesh(MeshFrame {
        msg_type: 0x10,
        body: &[]
    })
    .encode(&mut buf)
    .is_err());
}

#[test]
fn packets_and_auth_classes() {
    let key = [7u8; 16];
    let mut buf = [0u8; MAX_DATAGRAM_LEN];
    for m in samples() {
        let n = match m.auth() {
            Auth::Mac => {
                encode_authenticated(&m, 99, Seq::new(1, 5).unwrap(), &key, &mut buf).unwrap()
            }
            _ => {
                assert!(
                    encode_authenticated(&m, 99, Seq::new(1, 5).unwrap(), &key, &mut buf).is_err()
                );
                encode_unauthenticated(&m, &mut buf).unwrap()
            }
        };
        let pkt = decode_packet(&buf[..n]).unwrap();
        assert_eq!(pkt.message, m);
        if m.auth() == Auth::Mac {
            assert_eq!(crate::mac::verify(&key, &buf[..n]), Ok(()));
            assert_eq!(pkt.header.session, 99);
            assert!(encode_unauthenticated(&m, &mut buf).is_err());
        } else {
            assert!(pkt.header.is_unauthenticated());
        }
    }
    // A keepalive in an unauthenticated envelope is rejected.
    let mut b = [0u8; 64];
    Header::unauthenticated_control().write(&mut b).unwrap();
    let n = ControlMessage::Keepalive(Keepalive::default())
        .encode(&mut b[Header::LEN..])
        .unwrap();
    assert_eq!(
        decode_packet(&b[..Header::LEN + n]),
        Err(ControlPacketError::AuthMismatch)
    );
    // Not a control envelope.
    Header::authenticated(Kind::FromAgent, 0, 1, 1)
        .write(&mut b)
        .unwrap();
    assert_eq!(
        decode_packet(&b[..40]),
        Err(ControlPacketError::NotControl(Kind::FromAgent))
    );
    assert!(encode_authenticated(
        &ControlMessage::Close(CloseReason::Shutdown),
        0,
        Seq::new(0, 1).unwrap(),
        &key,
        &mut b
    )
    .is_err());
}

/// Every unauthenticated reply is no larger than its request.
#[test]
fn unauthenticated_replies_do_not_amplify() {
    let mut buf = [0u8; 256];
    let ping = encode_unauthenticated(&ControlMessage::Ping(Ping::new(1)), &mut buf).unwrap();
    let pong = encode_unauthenticated(
        &ControlMessage::Pong(Pong {
            nonce: 1,
            pop_id: u16::MAX,
            draining: true,
        }),
        &mut buf,
    )
    .unwrap();
    assert!(reply_fits(ping, pong), "ping {ping} pong {pong}");
    // The smallest decodable ping still bounds the pong.
    assert_eq!(ping, Header::LEN + 12);
    // Version error: only when the request is at least as large.
    let sup = VersionSet::SUPPORTED;
    assert_eq!(
        encode_version_error(sup, VERSION_ERROR_LEN - 1, &mut buf),
        Ok(None)
    );
    let n = encode_version_error(sup, VERSION_ERROR_LEN, &mut buf)
        .unwrap()
        .unwrap();
    assert_eq!(n, VERSION_ERROR_LEN);
    // Handshake replies are covered in the handshake tests.
}

/// The Error format is permanent: a version-1 Error must keep decoding with
/// the permanent reader regardless of what else changes.
#[test]
fn error_is_permanent() {
    let mut buf = [0u8; 64];
    let n = encode_version_error(VersionSet::SUPPORTED, 64, &mut buf)
        .unwrap()
        .unwrap();
    assert_eq!(
        &buf[..n],
        &[
            1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0x0c, 1, 0, 0, 0, 2
        ]
    );
    assert_eq!(
        decode_error_packet(&buf[..n]),
        Ok(ErrorMsg::UnsupportedVersion {
            supported: VersionSet::SUPPORTED
        })
    );
    // Extra detail bytes from a future PoP are ignored.
    let mut ext = buf[..n].to_vec();
    ext.extend_from_slice(&[1, 2, 3]);
    assert!(decode_error_packet(&ext).is_ok());
    let mut wrong = buf;
    wrong[0] = 2;
    assert!(decode_error_packet(&wrong[..n]).is_err());
}

#[cfg(feature = "std")]
#[test]
fn pagination_and_assembly() {
    let endpoints: std::vec::Vec<EndpointRecord> = (0..150)
        .map(|i| EndpointRecord {
            tunnel_id: i,
            pool_id: (i % 3) as u32,
            proto: if i % 2 == 0 { 6 } else { 17 },
            public_port: 20000 + i as u16,
            port_count: 1,
            alias_port: 0,
            // The last ones have an allow list.
            flags: if i < 140 { 0 } else { ENDPOINT_ALLOW_ONLY },
            ..EndpointRecord::new(0, 0, 0, 0, 0)
        })
        .collect();
    let pools: std::vec::Vec<PoolAddress> = (0..60)
        .map(|i| PoolAddress {
            pool_id: i % 3,
            addr: Ipv4Addr::new(10, 0, (i / 256) as u8, i as u8),
        })
        .collect();
    let bans: std::vec::Vec<PlayerRecord> = (0..100)
        .map(|i| PlayerRecord {
            tunnel_id: 1,
            addr: Ipv4Addr::from(0xcb00_7100 + i).into(),
        })
        .collect();
    let pages = paginate_session_info(42, &endpoints, &pools, &bans, &bans[..60], 1400).unwrap();
    // An agent that only knows the first list does not serve the others.
    let open: usize = pages.iter().map(|p| p.endpoints.len()).sum();
    assert_eq!(open, 140);
    assert!(pages.len() > 1);
    let mut asm = TunnelListAssembler::new();
    let mut buf = [0u8; 1400];
    let mut done = None;
    // Deliver in reverse with a duplicate, as a lossy path might.
    for p in pages.iter().rev().chain(pages.first()) {
        let msg = p.as_message();
        let n = msg.encode(&mut buf).unwrap();
        assert!(n <= 1400);
        if let ControlMessage::SessionInfo(si) = ControlMessage::decode(&buf[..n]).unwrap() {
            if let Some(l) = asm.add(&si) {
                done = Some(l);
            }
        }
    }
    let list = done.unwrap();
    assert_eq!(list.endpoints, endpoints);
    assert_eq!(list.pools, pools);
    assert_eq!(list.bans, bans);
    assert_eq!(list.allowed, bans[..60]);
    assert!(asm.missing_pages().is_empty());
    let hit = list.lookup(Ipv4Addr::new(10, 0, 0, 4), 17, 20001).unwrap();
    assert_eq!(hit.endpoint.tunnel_id, 1);
    assert!(list.lookup(Ipv4Addr::new(10, 0, 0, 4), 6, 20001).is_none());
    // Empty list is still one page.
    let one = paginate_session_info(1, &[], &[], &[], &[], 1400).unwrap();
    assert_eq!(one.len(), 1);
    assert!(paginate_session_info(1, &[], &[], &[], &[], 10).is_err());
}

/// A short (v1, 21-byte) record stride decodes with the newer fields at
/// their defaults; a stride below the v1 minimum is refused.
#[test]
fn v1_stride_records_default_new_fields() {
    let mut b = std::vec::Vec::new();
    b.push(MessageType::SessionInfo as u8);
    b.push(SESSION_INFO_FORMAT);
    b.extend_from_slice(&5u64.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.push(ENDPOINT_RECORD_V1_LEN as u8);
    let mut rec = [0u8; ENDPOINT_RECORD_V1_LEN];
    rec[..8].copy_from_slice(&3u64.to_be_bytes());
    rec[12] = 6;
    rec[13..15].copy_from_slice(&25565u16.to_be_bytes());
    rec[15..17].copy_from_slice(&1u16.to_be_bytes());
    rec[17..19].copy_from_slice(&40001u16.to_be_bytes());
    rec[19..21].copy_from_slice(&(ENDPOINT_HOSTNAME_ROUTED | ENDPOINT_MESH).to_be_bytes());
    b.extend_from_slice(&rec);
    b.extend_from_slice(&0u16.to_be_bytes());
    b.push(8);
    match ControlMessage::decode(&b).unwrap() {
        ControlMessage::SessionInfo(s) => {
            let e: std::vec::Vec<_> = s.endpoints.iter().collect();
            assert_eq!(e.len(), 1);
            assert!(e[0].profile.is_empty());
            assert!(e[0].label.is_empty() && e[0].domain.is_empty());
            assert!(e[0].mesh());
            assert!(e[0].is_hostname_routed());
            assert!(!e[0].proxy_v2_hint());
        }
        other => panic!("{other:?}"),
    }
    // Stride 20 is shorter than any record version.
    let at = 1 + 1 + 8 + 2 + 2 + 2;
    b[at] = 20;
    assert!(ControlMessage::decode(&b).is_err());
}

/// Agent to PoP: `Keepalive` TLV 2, `TunnelHealth`
/// revision 2 and `StatusReport` TLV 7 work between older and newer
/// readers and writers in both directions.
#[test]
fn design15_agent_fields_are_compatible() {
    // Keepalive: an older agent's body (no TLV 2) reads as rttvar None; a
    // newer one's TLV 2 is a TLV an older PoP skips (unknown tags are
    // skipped, `forward_compatible_extensions`), so the fixed fields and
    // inner MTU still read.
    let old = Keepalive {
        rtt_us: 7,
        inner_mtu: Some(1400),
        ..Keepalive::default()
    };
    let mut buf = [0u8; 64];
    let n = ControlMessage::Keepalive(old).encode(&mut buf).unwrap();
    assert_eq!(
        ControlMessage::decode(&buf[..n]),
        Ok(ControlMessage::Keepalive(old))
    );
    let new = Keepalive {
        rttvar_us: Some(0x0102_0304),
        ..old
    };
    let n = ControlMessage::Keepalive(new).encode(&mut buf).unwrap();
    assert_eq!(&buf[n - 7..n], &[2, 0, 4, 1, 2, 3, 4]);
    // TLV 2 longer than 4 bytes (grown later): first 4 bytes read.
    let mut long = buf[..n].to_vec();
    let at = long.len() - 7;
    long[at + 2] = 6;
    long.extend_from_slice(&[0xee, 0xee]);
    assert_eq!(
        ControlMessage::decode(&long),
        Ok(ControlMessage::Keepalive(new))
    );
    // Shorter than 4 bytes: refused.
    let mut short = buf[..n - 1].to_vec();
    let at = short.len() - 6;
    short[at + 2] = 3;
    assert!(ControlMessage::decode(&short).is_err());
    // Twice: refused, as every known TLV.
    let mut twice = buf[..n].to_vec();
    twice.extend_from_slice(&[2, 0, 4, 0, 0, 0, 1]);
    assert_eq!(
        ControlMessage::decode(&twice),
        Err(DecodeError::DuplicateField(2))
    );

    // StatusReport tunnels: build one record list by hand with a given
    // stride, and decode it.
    fn report_with_stride(stride: u8, extra: &[u8]) -> std::vec::Vec<u8> {
        let mut rec = std::vec::Vec::new();
        rec.extend_from_slice(&9u64.to_be_bytes());
        rec.push(1);
        rec.extend_from_slice(extra);
        assert_eq!(rec.len(), stride as usize);
        let mut b = std::vec![MessageType::StatusReport as u8, 6];
        b.extend_from_slice(&((3 + rec.len()) as u16).to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
        b.push(stride);
        b.extend_from_slice(&rec);
        b
    }
    let tunnels = |b: &[u8]| match ControlMessage::decode(b).unwrap() {
        ControlMessage::StatusReport(s) => s.tunnels.to_vec(),
        other => panic!("{other:?}"),
    };
    // An older agent (stride 9): local RTT unknown.
    assert_eq!(
        tunnels(&report_with_stride(9, &[])),
        [TunnelHealth {
            tunnel_id: 9,
            state: Reachability::Reachable,
            local_rtt_us: 0,
        }]
    );
    // This revision (stride 13).
    assert_eq!(
        tunnels(&report_with_stride(13, &500u32.to_be_bytes()))[0].local_rtt_us(),
        Some(500)
    );
    // A later revision (stride 17): extra bytes ignored.
    let mut later = 500u32.to_be_bytes().to_vec();
    later.extend_from_slice(&[0xab; 4]);
    assert_eq!(
        tunnels(&report_with_stride(17, &later))[0].local_rtt_us,
        500
    );
    // An older PoP reads 9-byte records out of the 13-byte stride: the
    // first 9 bytes of what this version writes are revision 1 exactly.
    let mut out = [0u8; TunnelHealth::WIRE_LEN];
    TunnelHealth {
        tunnel_id: 9,
        state: Reachability::Reachable,
        local_rtt_us: 500,
    }
    .write(&mut out)
    .unwrap();
    assert_eq!(&out[..TUNNEL_HEALTH_V1_LEN], &report_with_stride(9, &[])[7..]);
    // Shorter than revision 1: refused.
    let mut b = report_with_stride(9, &[]);
    b[6] = 8;
    assert!(ControlMessage::decode(&b).is_err());

    // StatusReport TLV 7.
    let f = LastFailover {
        from_pop: 2,
        to_pop: 1,
        gap_ms: 1_180,
        ago_s: 140,
    };
    let r = StatusReport {
        os: Some("linux"),
        last_failover: Some(f),
        ..StatusReport::default()
    };
    let mut buf = [0u8; 128];
    let n = ControlMessage::StatusReport(r).encode(&mut buf).unwrap();
    // An older PoP: tag 7 is unknown and skipped; what it knows still reads.
    // (Simulated by renaming the tag to one nobody knows.)
    let mut renamed = buf[..n].to_vec();
    let at = n - (3 + LastFailover::WIRE_LEN);
    assert_eq!(renamed[at], 7);
    renamed[at] = 200;
    assert_eq!(
        ControlMessage::decode(&renamed),
        Ok(ControlMessage::StatusReport(StatusReport {
            last_failover: None,
            ..r
        }))
    );
    // Grown value: extra bytes ignored. Short value: refused.
    let mut grown = buf[..n].to_vec();
    grown[at + 2] = (LastFailover::WIRE_LEN + 2) as u8;
    grown.extend_from_slice(&[0, 0]);
    assert_eq!(
        ControlMessage::decode(&grown),
        Ok(ControlMessage::StatusReport(r))
    );
    let mut short = buf[..n - 1].to_vec();
    short[at + 2] = (LastFailover::WIRE_LEN - 1) as u8;
    assert!(ControlMessage::decode(&short).is_err());
}

#[test]
fn fixed_text_rules() {
    assert_eq!(FixedText::<8>::new("vanilla").unwrap().as_str(), "vanilla");
    assert!(FixedText::<8>::new("123456789").is_err());
    assert!(FixedText::<8>::new("a b").is_err());
    assert!(FixedText::<8>::new("caf\u{e9}").is_err());
    assert_eq!(FixedText::<4>::lossy("a b\u{e9}xyz").as_str(), "a?b?");
    assert!(FixedText::<4>::EMPTY.is_empty());
    // Bytes after the first NUL must be zero, and text must be visible.
    let mut b = std::vec::Vec::new();
    b.push(MessageType::SessionInfo as u8);
    b.push(SESSION_INFO_FORMAT);
    b.extend_from_slice(&5u64.to_be_bytes());
    b.extend_from_slice(&0u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&1u16.to_be_bytes());
    b.push(EndpointRecord::WIRE_LEN as u8);
    let good = EndpointRecord {
        profile: FixedText::new("minecraft-bedrock").unwrap(),
        label: FixedText::new("survival").unwrap(),
        domain: FixedText::new("example.gg").unwrap(),
        ..EndpointRecord::new(1, 1, 17, 19132, 1)
    };
    let mut rec = [0u8; EndpointRecord::WIRE_LEN];
    super::list::Record::write(&good, &mut rec).unwrap();
    let head = b.len();
    b.extend_from_slice(&rec);
    b.extend_from_slice(&0u16.to_be_bytes());
    b.push(8);
    match ControlMessage::decode(&b).unwrap() {
        ControlMessage::SessionInfo(s) => assert_eq!(s.endpoints.iter().next(), Some(good)),
        other => panic!("{other:?}"),
    }
    let profile_at = head + ENDPOINT_RECORD_V1_LEN;
    let mut bad = b.clone();
    bad[profile_at + 30] = b'x'; // after the NUL padding starts
    assert!(ControlMessage::decode(&bad).is_err());
    let mut bad = b;
    bad[profile_at] = b' ';
    assert!(ControlMessage::decode(&bad).is_err());
}

/// Hostname-routed endpoints are reached only on their alias port; port
/// ranges map to an offset into the range.
#[cfg(feature = "std")]
#[test]
fn lookup_honours_alias_ports_and_ranges() {
    let endpoints = [
        EndpointRecord {
            alias_port: 40001,
            flags: ENDPOINT_HOSTNAME_ROUTED,
            ..EndpointRecord::new(1, 1, 6, 25565, 1)
        },
        EndpointRecord::new(2, 1, 17, 27015, 10),
        EndpointRecord::new(3, 2, 6, 25565, 1),
    ];
    let pools = [
        PoolAddress {
            pool_id: 1,
            addr: Ipv4Addr::new(10, 0, 0, 1),
        },
        PoolAddress {
            pool_id: 2,
            addr: Ipv4Addr::new(10, 0, 0, 2),
        },
    ];
    let pages = paginate_session_info(1, &endpoints, &pools, &[], &[], 1400).unwrap();
    let mut asm = TunnelListAssembler::new();
    let mut buf = [0u8; 1400];
    let mut list = None;
    for p in &pages {
        let n = p.as_message().encode(&mut buf).unwrap();
        if let ControlMessage::SessionInfo(si) = ControlMessage::decode(&buf[..n]).unwrap() {
            list = asm.add(&si).or(list);
        }
    }
    let list = list.unwrap();
    let a = Ipv4Addr::new(10, 0, 0, 1);
    // The shared hostname port is not this endpoint's own address.
    assert!(list.lookup(a, 6, 25565).is_none());
    let hit = list.lookup(a, 6, 40001).unwrap();
    assert_eq!((hit.endpoint.tunnel_id, hit.offset), (1, 0));
    let hit = list.lookup(a, 17, 27019).unwrap();
    assert_eq!((hit.endpoint.tunnel_id, hit.offset), (2, 4));
    assert!(list.lookup(a, 17, 27025).is_none());
    let hit = list.lookup(Ipv4Addr::new(10, 0, 0, 2), 6, 25565).unwrap();
    assert_eq!(hit.endpoint.tunnel_id, 3);
}

/// A peer's page count cannot make the assembler allocate without bound.
#[cfg(feature = "std")]
#[test]
fn assembler_bounds_page_count() {
    let mut asm = TunnelListAssembler::new();
    let info = |page, pages| SessionInfo {
        config_version: 9,
        page,
        pages,
        endpoints: List::Slice(&[]),
        pools: List::Slice(&[]),
        bans: List::empty(),
            guarded: List::empty(),
            allowed: List::empty(),
    };
    assert!(asm.add(&info(0, u16::MAX)).is_none());
    assert!(asm.missing_pages().is_empty());
    assert!(asm.add(&info(0, MAX_SESSION_INFO_PAGES + 1)).is_none());
    assert!(asm.add(&info(0, 0)).is_none());
    assert!(asm.add(&info(5, 2)).is_none());
    assert!(asm.add(&info(1, 2)).is_none());
    assert_eq!(asm.missing_pages(), [0]);
    assert!(asm.add(&info(0, 2)).is_some());
    // Pagination refuses to produce more pages than a receiver accepts.
    let many: std::vec::Vec<PoolAddress> = (0..100_000)
        .map(|i| PoolAddress {
            pool_id: i,
            addr: Ipv4Addr::from(i),
        })
        .collect();
    assert!(paginate_session_info(1, &[], &many, &[], &[], 200).is_err());
}

/// `PlayerReport` and `PlayerSample`.
mod quality_tests {
    use super::*;
    use proptest::prelude::*;

    const fn ep(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port)
    }

    /// TCP through XDP, measured at join, entered at PoP 3 and carried over
    /// the mesh to PoP 1.
    pub(super) const fn sample_tcp_join() -> PlayerSample {
        PlayerSample {
            method: SampleMethod::TcpJoin,
            flags: SAMPLE_MESH_KNOWN,
            player_rtt_us: 31_200,
            player_age_s: 754,
            connected_s: 754,
            mesh_rtt_us: 9_800,
            mesh_rttvar_us: 400,
            mesh_loss_permille: 2,
            ..PlayerSample::new(
                ep(198, 51, 100, 18, 43000),
                ep(203, 0, 113, 19, 25565),
                6,
                3,
                1,
            )
        }
    }

    /// Relayed Minecraft Java, live, with jitter and resend share, stale.
    pub(super) const fn sample_relayed() -> PlayerSample {
        PlayerSample {
            method: SampleMethod::TcpLive,
            flags: SAMPLE_RELAYED | SAMPLE_JITTER_KNOWN | SAMPLE_RESENT_KNOWN | SAMPLE_STALE,
            player_rtt_us: 44_000,
            player_rttvar_us: 2_100,
            player_age_s: 12,
            player_resent_permille: 3,
            connected_s: 60,
            ..PlayerSample::new(
                ep(192, 0, 2, 77, 60001),
                ep(203, 0, 113, 19, 25565),
                6,
                1,
                1,
            )
        }
    }

    fn report(samples: &[PlayerSample]) -> ControlMessage<'_> {
        ControlMessage::PlayerReport(PlayerReport {
            report_id: 1,
            part: 0,
            parts: 1,
            flags: 0,
            samples: List::Slice(samples),
        })
    }

    fn encoded(m: &ControlMessage<'_>) -> std::vec::Vec<u8> {
        let mut buf = [0u8; 4096];
        let n = m.encode(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    /// Offset of the first record in an encoded one-part report.
    const FIRST_RECORD: usize = 1 + 8 + 3;

    #[test]
    fn constants() {
        assert_eq!(PLAYER_SAMPLE_LEN, 46);
        assert_eq!(MAX_SAMPLES_PER_REPORT_PART, 31);
        assert_eq!(MAX_REPORT_PARTS, 8);
        assert_eq!(MAX_SAMPLES_PER_REPORT, 248);
        assert_eq!(MessageType::PlayerReport as u8, 0x0f);
        assert_eq!(MessageType::PlayerReport.auth(), Auth::Mac);
    }

    #[test]
    fn record_layout() {
        let s = sample_tcp_join();
        let b = encoded(&report(core::slice::from_ref(&s)));
        assert_eq!(b.len(), FIRST_RECORD + 46);
        assert_eq!(
            &b[..FIRST_RECORD],
            &[0x0f, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 46]
        );
        let r = &b[FIRST_RECORD..];
        assert_eq!(&r[0..4], &[198, 51, 100, 18]);
        assert_eq!(&r[4..6], &43000u16.to_be_bytes());
        assert_eq!(&r[6..10], &[203, 0, 113, 19]);
        assert_eq!(&r[10..12], &25565u16.to_be_bytes());
        assert_eq!((r[12], r[13]), (6, 1));
        assert_eq!(&r[14..18], &[0, 3, 0, 1]);
        assert_eq!((r[18], r[19]), (SAMPLE_MESH_KNOWN, 0));
        assert_eq!(&r[20..24], &31_200u32.to_be_bytes());
        assert_eq!(&r[28..30], &754u16.to_be_bytes());
        assert_eq!(&r[32..36], &754u32.to_be_bytes());
        assert_eq!(&r[36..40], &9_800u32.to_be_bytes());
        assert_eq!(&r[40..44], &400u32.to_be_bytes());
        assert_eq!(&r[44..46], &2u16.to_be_bytes());
    }

    #[test]
    fn accessors() {
        let a = sample_tcp_join();
        assert_eq!(a.player_rtt_us(), Some(31_200));
        assert_eq!(a.player_rttvar_us(), None);
        assert_eq!(a.player_resent_permille(), None);
        assert_eq!(
            a.mesh(),
            Some(MeshLeg {
                rtt_us: 9_800,
                rttvar_us: 400,
                loss_permille: 2
            })
        );
        assert!(!a.relayed() && !a.stale());
        let b = sample_relayed();
        assert_eq!(
            (b.player_rttvar_us(), b.player_resent_permille(), b.mesh()),
            (Some(2_100), Some(3), None)
        );
        assert!(b.relayed() && b.stale());
        let none = PlayerSample::new(ep(1, 2, 3, 4, 5), ep(5, 6, 7, 8, 9), 17, 2, 2);
        assert_eq!(
            (none.method, none.player_rtt_us()),
            (SampleMethod::None, None)
        );
        for v in 0..=255u8 {
            assert_eq!(SampleMethod::from_u8(v).as_u8(), v);
        }
        assert_eq!(SampleMethod::from_u8(4), SampleMethod::Other(4));
    }

    #[test]
    fn full_part_fits_one_datagram() {
        let many = [sample_relayed(); MAX_SAMPLES_PER_REPORT_PART + 1];
        let m = report(&many[..MAX_SAMPLES_PER_REPORT_PART]);
        let mut out = [0u8; MAX_DATAGRAM_LEN];
        let n = encode_authenticated(&m, 9, Seq::new(1, 1).unwrap(), &[1; 16], &mut out).unwrap();
        assert!(n <= MAX_DATAGRAM_LEN);
        assert_eq!(n, Header::LEN + 1 + 8 + 3 + 31 * 46);
        assert_eq!(decode_packet(&out[..n]).unwrap().message, m);
        // One more does not fit, and is refused either way.
        let mut big = [0u8; 4096];
        assert!(report(&many).encode(&mut big).is_err());
        // A decoder given 32 records (in a buffer larger than a datagram)
        // refuses them: the cap is part of the message.
        let mut b = encoded(&report(&many[..31]));
        b[10] = 32;
        let first = b[FIRST_RECORD..FIRST_RECORD + 46].to_vec();
        b.extend_from_slice(&first);
        assert_eq!(
            ControlMessage::decode(&b),
            Err(DecodeError::Invalid("too many player samples in one part"))
        );
    }

    #[test]
    fn part_numbers_checked() {
        for (part, parts) in [(0u8, 0u8), (1, 1), (8, 8), (0, 9), (9, 9)] {
            let m = ControlMessage::PlayerReport(PlayerReport {
                report_id: 1,
                part,
                parts,
                flags: 0,
                samples: List::empty(),
            });
            let mut buf = [0u8; 64];
            assert_eq!(
                m.encode(&mut buf),
                Err(EncodeError::Invalid("player report part out of range")),
                "{part}/{parts}"
            );
            let mut b = encoded(&report(&[]));
            b[5] = part;
            b[6] = parts;
            assert_eq!(
                ControlMessage::decode(&b),
                Err(DecodeError::Invalid("player report part out of range")),
                "{part}/{parts}"
            );
        }
    }

    #[test]
    fn invalid_records_rejected() {
        let good = sample_tcp_join();
        let bad = [
            (
                PlayerSample { proto: 1, ..good },
                "player sample protocol not TCP or UDP",
            ),
            (
                PlayerSample { proto: 0, ..good },
                "player sample protocol not TCP or UDP",
            ),
            (
                PlayerSample {
                    entry_pop: 0,
                    ..good
                },
                "player sample PoP id zero",
            ),
            (
                PlayerSample { via_pop: 0, ..good },
                "player sample PoP id zero",
            ),
        ];
        for (s, why) in bad {
            let mut buf = [0u8; 128];
            assert_eq!(
                report(core::slice::from_ref(&s)).encode(&mut buf),
                Err(EncodeError::Invalid(why))
            );
        }
        // The same on the wire.
        let b = encoded(&report(core::slice::from_ref(&good)));
        for (at, v, why) in [
            (12, 47u8, "player sample protocol not TCP or UDP"),
            (15, 0, "player sample PoP id zero"),
            (17, 0, "player sample PoP id zero"),
        ] {
            let mut b = b.clone();
            b[FIRST_RECORD + at - 1] = 0;
            b[FIRST_RECORD + at] = v;
            assert_eq!(
                ControlMessage::decode(&b),
                Err(DecodeError::Invalid(why)),
                "offset {at}"
            );
        }
    }

    #[test]
    fn forward_compatible() {
        let s = sample_tcp_join();
        let b = encoded(&report(core::slice::from_ref(&s)));
        // Trailing bytes after the body are ignored.
        let mut t = b.clone();
        t.extend_from_slice(&[0xee; 5]);
        assert_eq!(
            ControlMessage::decode(&t).unwrap(),
            report(core::slice::from_ref(&s))
        );
        // A newer writer's longer record (fields appended): extra bytes
        // ignored. Two records, stride 50.
        let mut w = b[..FIRST_RECORD].to_vec();
        w[10] = 2;
        w[11] = 50;
        for _ in 0..2 {
            w.extend_from_slice(&b[FIRST_RECORD..]);
            w.extend_from_slice(&[0xab; 4]);
        }
        match ControlMessage::decode(&w).unwrap() {
            ControlMessage::PlayerReport(p) => assert_eq!(p.samples.to_vec(), [s, s]),
            other => panic!("{other:?}"),
        }
        // Shorter than the first revision: refused.
        let mut short = b[..FIRST_RECORD].to_vec();
        short[11] = 45;
        short.extend_from_slice(&b[FIRST_RECORD..FIRST_RECORD + 45]);
        assert!(ControlMessage::decode(&short).is_err());
        // Unknown method, flag bits and report flags are kept; the pad byte
        // is ignored on read and written as zero.
        let mut u = b.clone();
        u[7..9].copy_from_slice(&0x8001u16.to_be_bytes());
        u[FIRST_RECORD + 13] = 5;
        u[FIRST_RECORD + 18] = 0xff;
        u[FIRST_RECORD + 19] = 0x77;
        let m = ControlMessage::decode(&u).unwrap();
        let ControlMessage::PlayerReport(p) = m else {
            panic!()
        };
        assert!(p.truncated());
        assert_eq!(p.flags, 0x8001);
        let r = p.samples.iter().next().unwrap();
        assert_eq!((r.method, r.flags), (SampleMethod::Other(5), 0xff));
        let mut back = encoded(&m);
        assert_eq!(back[FIRST_RECORD + 19], 0);
        back[FIRST_RECORD + 19] = 0x77;
        assert_eq!(back, u);
    }

    #[test]
    fn needs_a_session() {
        let m = report(&[]);
        let mut out = [0u8; 128];
        assert!(encode_unauthenticated(&m, &mut out).is_err());
        // Forged as unauthenticated on the wire: refused.
        let mut pkt = std::vec::Vec::from(
            &{
                let mut h = [0u8; Header::LEN];
                Header::unauthenticated_control().encode(&mut h);
                h
            }[..],
        );
        pkt.extend_from_slice(&encoded(&m));
        assert_eq!(decode_packet(&pkt), Err(ControlPacketError::AuthMismatch));
    }

    fn sizes(parts: &[PlayerReport<'_>]) -> std::vec::Vec<usize> {
        parts.iter().map(|p| p.samples.len()).collect()
    }

    #[test]
    fn split_into_parts() {
        let pool = [sample_relayed(); MAX_SAMPLES_PER_REPORT + 5];
        let cases: [(usize, &[usize], bool); 6] = [
            (0, &[0], false),
            (1, &[1], false),
            (31, &[31], false),
            (32, &[31, 1], false),
            (248, &[31; 8], false),
            (253, &[31; 8], true),
        ];
        for (n, want, truncated) in cases {
            let parts: std::vec::Vec<_> = PlayerReport::split(42, &pool[..n], false).collect();
            assert_eq!(sizes(&parts), want, "{n} samples");
            for (i, p) in parts.iter().enumerate() {
                assert_eq!(
                    (p.report_id, p.part as usize, p.parts as usize),
                    (42, i, want.len())
                );
                assert_eq!(p.truncated(), truncated, "{n} samples");
                // Every part goes in one datagram and decodes to itself.
                let m = ControlMessage::PlayerReport(*p);
                let mut out = [0u8; MAX_DATAGRAM_LEN];
                let len = encode_authenticated(&m, 9, Seq::new(1, 1).unwrap(), &[1; 16], &mut out)
                    .unwrap();
                assert_eq!(decode_packet(&out[..len]).unwrap().message, m);
            }
        }
        // The caller's own truncation is passed on.
        assert!(PlayerReport::split(1, &pool[..3], true).all(|p| p.truncated()));
        // Order is kept across parts.
        let mut seq = [sample_tcp_join(); 40];
        for (i, s) in seq.iter_mut().enumerate() {
            s.connected_s = i as u32;
        }
        let order: std::vec::Vec<u32> = PlayerReport::split(1, &seq, false)
            .flat_map(|p| p.samples.iter())
            .map(|s| s.connected_s)
            .collect();
        assert_eq!(order, (0..40).collect::<std::vec::Vec<_>>());
    }

    fn arb_sample() -> impl Strategy<Value = PlayerSample> {
        (
            (
                any::<u32>(),
                any::<u16>(),
                any::<u32>(),
                any::<u16>(),
                prop_oneof![Just(6u8), Just(17u8)],
            ),
            (any::<u8>(), 1..=u16::MAX, 1..=u16::MAX, any::<u8>()),
            (
                any::<u32>(),
                any::<u32>(),
                any::<u16>(),
                any::<u16>(),
                any::<u32>(),
            ),
            (any::<u32>(), any::<u32>(), any::<u16>()),
        )
            .prop_map(
                |(
                    (pa, pp, ua, up, proto),
                    (method, entry, via, flags),
                    (rtt, var, age, resent, conn),
                    (m, mv, ml),
                )| {
                    PlayerSample {
                        player: SocketAddrV4::new(Ipv4Addr::from(pa), pp),
                        public: SocketAddrV4::new(Ipv4Addr::from(ua), up),
                        proto,
                        method: SampleMethod::from_u8(method),
                        entry_pop: entry,
                        via_pop: via,
                        flags,
                        player_rtt_us: rtt,
                        player_rttvar_us: var,
                        player_age_s: age,
                        player_resent_permille: resent,
                        connected_s: conn,
                        mesh_rtt_us: m,
                        mesh_rttvar_us: mv,
                        mesh_loss_permille: ml,
                    }
                },
            )
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

        #[test]
        fn any_report_round_trips(
            samples in proptest::collection::vec(arb_sample(), 0..=MAX_SAMPLES_PER_REPORT_PART),
            id in any::<u32>(), parts in 1..=MAX_REPORT_PARTS, flags in any::<u16>(),
        ) {
            let m = ControlMessage::PlayerReport(PlayerReport {
                report_id: id, part: parts - 1, parts, flags, samples: List::Slice(&samples),
            });
            round_trip(m);
        }

        /// The control decoder's garbage check, aimed at type 0x0F.
        #[test]
        fn garbage_never_panics(body in proptest::collection::vec(any::<u8>(), 0..1600)) {
            let mut b = std::vec::Vec::with_capacity(body.len() + 1);
            b.push(0x0f);
            b.extend_from_slice(&body);
            if let Ok(ControlMessage::PlayerReport(p)) = ControlMessage::decode(&b) {
                prop_assert!(p.samples.len() <= MAX_SAMPLES_PER_REPORT_PART);
                prop_assert!(p.part < p.parts && p.parts <= MAX_REPORT_PARTS);
                let _ = p.samples.iter().count();
            }
        }
    }
}
