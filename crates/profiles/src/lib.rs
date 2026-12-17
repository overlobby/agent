//! Game profiles: what a game needs from a tunnel, described as data.
//!
//! - [`Profile`] and friends: the profile file format (`/profiles/*.toml`),
//!   parsed with [`Profile::parse`], which also enforces
//!   every schema rule.
//! - [`builtin`]: every profile in the repo, embedded and validated at build
//!   time, so binaries need no data files. [`Registry::load_dir`] loads a
//!   directory instead (tests, tools).
//! - [`minecraft`]: the parser of the Minecraft Java handshake.
//! - [`export::to_json`]: the JSON form for the control plane; the
//!   `profiles-export` binary prints it.
//!
//! This crate must not depend on any other crate in the Overlobby repo.

#![forbid(unsafe_code)]

pub mod export;
pub mod minecraft;
mod registry;
mod schema;

#[cfg(test)]
mod test_rng;

pub use registry::{builtin, BundleRevision, Registry};
pub use schema::{
    Error, Issue, Join, JoinAddress, OutboundSet, Port, PortLayout, Probe, Profile, ProxyProtocol,
    Routing, Transport, Validator, Version, Warning, ADMIN_PORTS, ANY_GAME, MAX_ID_LEN, MAX_PORT_NAME_LEN,
    SCHEMA_VERSION, UDP_IDLE_MAX, UDP_IDLE_MIN,
};

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const REPO_PROFILES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../profiles");

    fn issues(text: &str) -> Vec<Issue> {
        match Profile::parse(text) {
            Err(Error::Invalid { issues, .. }) => issues,
            other => panic!("expected validation issues, got {other:?}"),
        }
    }

    fn has(text: &str, pred: impl Fn(&Issue) -> bool) {
        let found = issues(text);
        assert!(found.iter().any(pred), "unexpected issues: {found:?}");
    }

    fn parse_error(text: &str) -> String {
        match Profile::parse(text) {
            Err(e @ Error::Parse { .. }) => e.to_string(),
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    fn with_ports(ports: &str) -> String {
        format!("id = \"t\"\nname = \"T\"\n{ports}")
    }

    const TCP_25565: &str = "[[ports]]\nport = 25565\ntransport = \"tcp\"\n";

    #[test]
    fn every_profile_in_the_repo_parses() {
        let registry = Registry::load_dir(REPO_PROFILES).unwrap_or_else(|e| panic!("{e}"));
        assert!(!registry.is_empty());
        for profile in registry.profiles() {
            assert!(!profile.ports.is_empty());
            assert_eq!(profile.warnings(), [], "{}", profile.id);
            assert!(
                !profile.sources.is_empty(),
                "{} must cite its sources",
                profile.id
            );
        }
    }

    #[test]
    fn builtin_matches_repo_directory() {
        let dir = Registry::load_dir(REPO_PROFILES).unwrap();
        let builtin = builtin();
        assert_eq!(builtin.profiles(), dir.profiles());
        assert_eq!(builtin.revision(), dir.revision());
        for id in [
            "minecraft-java",
            "minecraft-bedrock",
            "terraria",
            "factorio",
            "generic-tcp",
            "generic-tcp-udp",
            "generic-udp",
        ] {
            assert!(builtin.get(id).is_some(), "{id} missing");
        }
        assert!(builtin.get("nope").is_none());
        let ids: Vec<&str> = builtin.ids().collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
    }

    #[test]
    fn builtin_profiles_use_implemented_validators() {
        for profile in builtin().profiles() {
            for port in &profile.ports {
                assert_ne!(port.validation, Validator::SteamA2s, "{}", profile.id);
            }
        }
    }

    /// The agent counts a game's ports up from the first, and lets a tunnel
    /// reach 64 of them (crates/agent/src/tunnels.rs).
    #[test]
    fn ports_count_up_from_the_first() {
        for p in builtin().profiles().iter().filter(|p| p.routing == Routing::Port) {
            let first = u32::from(p.ports[0].port);
            for port in &p.ports {
                assert!(u32::from(port.port) >= first && port.last() < first + 64, "{}", p.id);
            }
            assert!(p.warnings().is_empty(), "{}: {:?}", p.id, p.warnings());
        }
    }

    #[test]
    fn launch_profile_facts() {
        let java = builtin().get("minecraft-java").unwrap();
        assert_eq!(java.routing, Routing::MinecraftHandshake);
        assert_eq!(java.srv.as_deref(), Some("_minecraft._tcp"));
        assert_eq!(
            java.port_entry(25565, Transport::Tcp).map(|p| p.validation),
            Some(Validator::MinecraftJavaHandshake)
        );

        let bedrock = builtin().get("minecraft-bedrock").unwrap();
        assert_eq!(bedrock.routing, Routing::BedrockNethernet);
        assert!(!bedrock.matching_ports);
        assert_eq!(
            bedrock
                .port_entry(19132, Transport::Udp)
                .map(|p| p.validation),
            Some(Validator::StunBinding)
        );

        for (generic, transports) in [
            ("generic-tcp", &[Transport::Tcp][..]),
            ("generic-tcp-udp", &[Transport::Tcp, Transport::Udp]),
            ("generic-udp", &[Transport::Udp]),
        ] {
            let p = builtin().get(generic).unwrap();
            assert!(p.user_ports);
            assert!(p.ports.iter().all(|port| port.port == 0));
            assert!(p.ports.iter().map(|port| port.transport).eq(transports.iter().copied()));
            // Anything can be behind them, so their TCP is always screened.
            let tcp = p.ports.iter().filter(|port| port.transport == Transport::Tcp);
            assert!(tcp.into_iter().all(|port| port.validation == Validator::CustomTcp));
        }
    }

    #[test]
    fn original_minimal_profiles_still_parse_with_defaults() {
        let java = "id = \"minecraft-java\"\nname = \"Minecraft: Java Edition\"\nrouting = \"minecraft-handshake\"\n\n[[ports]]\nport = 25565\ntransport = \"tcp\"\n";
        let p = Profile::parse_file("minecraft-java", java).unwrap();
        assert_eq!((p.schema, p.revision), (1, 1));
        let port = &p.ports[0];
        assert_eq!(port.name, "game");
        assert_eq!(port.count, 1);
        assert!(port.required);
        assert_eq!(
            (port.validation, port.probe, port.proxy_protocol),
            (Validator::None, Probe::None, ProxyProtocol::None)
        );
        assert_eq!(port.udp_idle, None);
        assert_eq!(p.port_layout(), PortLayout::Independent);

        let bedrock = "id = \"minecraft-bedrock\"\nname = \"Minecraft: Bedrock Edition\"\nmatching_ports = true\n\n[[ports]]\nport = 19132\ntransport = \"udp\"\n";
        assert!(Profile::parse_file("minecraft-bedrock", bedrock).is_ok());
    }

    #[test]
    fn toml_round_trip() {
        for profile in builtin().profiles() {
            let text = toml::to_string(profile).unwrap();
            assert_eq!(&Profile::parse(&text).unwrap(), profile, "{text}");
        }
        let full = with_ports("[[ports]]\nport = 5\ntransport = \"udp\"\nudp_idle = \"2m\"\n");
        let p = Profile::parse(&full).unwrap();
        assert_eq!(p.ports[0].udp_idle, Some(Duration::from_secs(120)));
        assert_eq!(Profile::parse(&toml::to_string(&p).unwrap()).unwrap(), p);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let msg = parse_error(&format!("{}colour = \"red\"\n", with_ports(TCP_25565)));
        assert!(msg.contains("colour"), "{msg}");
        let msg = parse_error(&with_ports(
            "[[ports]]\nport = 1\ntransport = \"tcp\"\nrcon = true\n",
        ));
        assert!(msg.contains("rcon"), "{msg}");
        let msg = parse_error(&format!(
            "id = \"t\"\nname = \"T\"\n[join]\naddress = \"host\"\nqr = 1\n{TCP_25565}"
        ));
        assert!(msg.contains("qr"), "{msg}");
    }

    #[test]
    fn unknown_names_are_rejected() {
        for (field, value) in [
            ("validation", "terraria-connect"),
            ("probe", "magic"),
            ("transport", "sctp"),
            ("proxy_protocol", "v1"),
        ] {
            let text = with_ports(&format!(
                "[[ports]]\nport = 1\ntransport = \"tcp\"\n{field} = \"{value}\"\n"
            ));
            let text = if field == "transport" {
                text.replacen("transport = \"tcp\"\n", "", 1)
            } else {
                text
            };
            let msg = parse_error(&text);
            assert!(msg.contains(value), "{field}: {msg}");
        }
        let msg = parse_error(&format!(
            "outbound_via_tunnel = true\noutbound_exclude = [\"epic\"]\n{}",
            with_ports(TCP_25565)
        ));
        assert!(msg.contains("epic"), "{msg}");
        let msg = parse_error(&format!("routing = \"tls-sni\"\n{}", with_ports(TCP_25565)));
        assert!(msg.contains("tls-sni"), "{msg}");
        let msg = parse_error(&format!("min_agent = \"1.2\"\n{}", with_ports(TCP_25565)));
        assert!(msg.contains("MAJOR.MINOR.PATCH"), "{msg}");
        let msg = parse_error(&with_ports(
            "[[ports]]\nport = 1\ntransport = \"udp\"\nudp_idle = \"30\"\n",
        ));
        assert!(msg.contains("duration"), "{msg}");
    }

    #[test]
    fn port_out_of_u16_range_is_a_parse_error() {
        parse_error(&with_ports(
            "[[ports]]\nport = 65536\ntransport = \"tcp\"\n",
        ));
        parse_error(&with_ports("[[ports]]\nport = -1\ntransport = \"tcp\"\n"));
    }

    #[test]
    fn schema_version_checked_before_unknown_fields() {
        let text = format!("schema = 2\nfuture_field = 1\n{}", with_ports(TCP_25565));
        assert_eq!(issues(&text), [Issue::UnsupportedSchema { found: 2 }]);
        let text = format!("schema = 0\n{}", with_ports(TCP_25565));
        assert_eq!(issues(&text), [Issue::UnsupportedSchema { found: 0 }]);
        let msg = Profile::parse(&format!("schema = 9\n{}", with_ports(TCP_25565)))
            .unwrap_err()
            .to_string();
        assert!(msg.contains("schema = 9 is not supported"), "{msg}");
    }

    #[test]
    fn id_rules() {
        for bad in [
            "",
            "Minecraft",
            "a_b",
            "-a",
            "a-",
            "a--b",
            "a b",
            &"a".repeat(65),
        ] {
            let text = format!("id = \"{bad}\"\nname = \"T\"\n{TCP_25565}");
            has(&text, |i| matches!(i, Issue::InvalidId { .. }));
        }
        let err = Profile::parse_file("other", &with_ports(TCP_25565)).unwrap_err();
        assert!(
            matches!(&err, Error::Invalid { issues, .. } if issues == &[Issue::IdMismatch { id: "t".into(), file_stem: "other".into() }])
        );
        assert!(
            err.to_string().contains("must equal the file name"),
            "{err}"
        );
        // Reported together with other issues.
        let text = with_ports("[[ports]]\nport = 0\ntransport = \"tcp\"\n");
        let err = Profile::parse_file("other", &text).unwrap_err();
        assert!(
            matches!(&err, Error::Invalid { issues, .. } if issues.len() == 2),
            "{err}"
        );
    }

    #[test]
    fn name_revision_and_ports_required() {
        has(&format!("id = \"t\"\nname = \" \"\n{TCP_25565}"), |i| {
            *i == Issue::EmptyName
        });
        has(&format!("revision = 0\n{}", with_ports(TCP_25565)), |i| {
            *i == Issue::ZeroRevision
        });
        has(&with_ports("ports = []\n"), |i| *i == Issue::NoPorts);
        parse_error("id = \"t\"\nname = \"T\"\n");
        has(
            &with_ports("[[ports]]\nport = 1\ntransport = \"tcp\"\nrequired = false\n"),
            |i| *i == Issue::NoRequiredPort,
        );
    }

    #[test]
    fn port_number_rules() {
        has(
            &with_ports("[[ports]]\nport = 0\ntransport = \"tcp\"\n"),
            |i| *i == Issue::PortZero { index: 0 },
        );
        has(
            &with_ports("[[ports]]\nport = 10\ncount = 0\ntransport = \"tcp\"\n"),
            |i| *i == Issue::CountZero { index: 0 },
        );
        has(
            &with_ports("[[ports]]\nport = 65535\ncount = 2\ntransport = \"udp\"\n"),
            |i| {
                *i == Issue::PortRangeOverflow {
                    index: 0,
                    port: 65535,
                    count: 2,
                }
            },
        );
        has(
            &with_ports("[[ports]]\nport = 2\ncount = 65535\ntransport = \"udp\"\n"),
            |i| matches!(i, Issue::PortRangeOverflow { .. }),
        );
        // Exactly reaching 65535 is fine.
        assert!(Profile::parse(&with_ports(
            "[[ports]]\nport = 65534\ncount = 2\ntransport = \"udp\"\n"
        ))
        .is_ok());
        assert!(Profile::parse(&with_ports(
            "[[ports]]\nport = 1\ncount = 65535\ntransport = \"udp\"\n"
        ))
        .is_ok());
        has(
            &with_ports("[[ports]]\nname = \"Game\"\nport = 1\ntransport = \"udp\"\n"),
            |i| matches!(i, Issue::InvalidPortName { index: 0, .. }),
        );
    }

    #[test]
    fn overlap_rules() {
        let overlap = |a: &str, b: &str| {
            with_ports(&format!(
                "[[ports]]\n{a}\n[[ports]]\nname = \"query\"\n{b}\n"
            ))
        };
        has(
            &overlap(
                "port = 10\ntransport = \"udp\"",
                "port = 10\ntransport = \"udp\"",
            ),
            |i| {
                *i == Issue::PortOverlap {
                    first: 0,
                    second: 1,
                    transport: Transport::Udp,
                }
            },
        );
        has(
            &overlap(
                "port = 10\ncount = 5\ntransport = \"udp\"",
                "port = 14\ntransport = \"udp\"",
            ),
            |i| matches!(i, Issue::PortOverlap { .. }),
        );
        has(
            &overlap(
                "port = 14\ntransport = \"udp\"",
                "port = 10\ncount = 5\ntransport = \"udp\"",
            ),
            |i| matches!(i, Issue::PortOverlap { .. }),
        );
        // Adjacent blocks and the same number on different transports are fine.
        assert!(Profile::parse(&overlap(
            "port = 10\ncount = 5\ntransport = \"udp\"",
            "port = 15\ntransport = \"udp\""
        ))
        .is_ok());
        assert!(Profile::parse(&overlap(
            "port = 10\ntransport = \"udp\"",
            "port = 10\ntransport = \"tcp\""
        ))
        .is_ok());
    }

    #[test]
    fn transport_rules_for_validators_and_probes() {
        has(&with_ports("[[ports]]\nport = 1\ntransport = \"udp\"\nvalidation = \"minecraft-java-handshake\"\n"), |i| {
            matches!(i, Issue::TransportMismatch { field: "validation", needs: Transport::Tcp, .. })
        });
        has(
            &with_ports(
                "[[ports]]\nport = 1\ntransport = \"tcp\"\nvalidation = \"stun-binding\"\n",
            ),
            |i| {
                matches!(
                    i,
                    Issue::TransportMismatch {
                        field: "validation",
                        needs: Transport::Udp,
                        ..
                    }
                )
            },
        );
        has(
            &with_ports("[[ports]]\nport = 1\ntransport = \"udp\"\nprobe = \"tcp-connect\"\n"),
            |i| matches!(i, Issue::TransportMismatch { field: "probe", .. }),
        );
        has(
            &with_ports("[[ports]]\nport = 1\ntransport = \"tcp\"\nudp_idle = \"30s\"\n"),
            |i| *i == Issue::UdpIdleOnTcp { index: 0 },
        );
        has(
            &with_ports("[[ports]]\nport = 1\ntransport = \"udp\"\nudp_idle = \"0s\"\n"),
            |i| matches!(i, Issue::UdpIdleOutOfRange { .. }),
        );
        has(
            &with_ports("[[ports]]\nport = 1\ntransport = \"udp\"\nudp_idle = \"25h\"\n"),
            |i| matches!(i, Issue::UdpIdleOutOfRange { .. }),
        );
        parse_error(&with_ports(
            "[[ports]]\nport = 1\ntransport = \"udp\"\nudp_idle = \"99999999999999999999h\"\n",
        ));
    }

    #[test]
    fn routing_and_layout_rules() {
        has(
            &format!(
                "matching_ports = true\nport_layout = \"independent\"\n{}",
                with_ports(TCP_25565)
            ),
            |i| *i == Issue::MatchingPortsWithIndependentLayout,
        );
        let handshake =
            |ports: &str| format!("routing = \"minecraft-handshake\"\n{}", with_ports(ports));
        assert!(Profile::parse(&handshake(TCP_25565)).is_ok());
        let needs = |i: &Issue| *i == Issue::HandshakeRoutingNeedsOneTcpGamePort;
        has(
            &handshake("[[ports]]\nport = 25565\ntransport = \"udp\"\n"),
            needs,
        );
        has(
            &handshake("[[ports]]\nport = 25565\ncount = 2\ntransport = \"tcp\"\n"),
            needs,
        );
        has(
            &handshake(&format!(
                "{TCP_25565}[[ports]]\nport = 25566\ntransport = \"tcp\"\n"
            )),
            needs,
        );
        // NetherNet joins on the shared TCP port and plays on a UDP port.
        let nethernet = |ports: &str| format!("routing = \"bedrock-nethernet\"\n{}", with_ports(ports));
        let tcp = "[[ports]]\nport = 19132\ntransport = \"tcp\"\n";
        let udp = "[[ports]]\nname = \"play\"\nport = 19132\ntransport = \"udp\"\n";
        assert!(Profile::parse(&nethernet(&format!("{tcp}{udp}"))).is_ok());
        has(&nethernet(udp), needs);
        for ports in [
            tcp.to_owned(),
            format!("{tcp}{udp}required = false\n"),
            format!("{tcp}{udp}count = 2\n"),
        ] {
            has(&nethernet(&ports), |i| *i == Issue::NethernetNeedsOneUdpPort);
        }

        // An optional UDP voice port next to the game port is fine.
        assert!(Profile::parse(&handshake(&format!("{TCP_25565}[[ports]]\nname = \"voice\"\nport = 24454\ntransport = \"udp\"\nrequired = false\n"))).is_ok());

        let two = with_ports(&format!(
            "{TCP_25565}[[ports]]\nname = \"query\"\nport = 25566\ntransport = \"udp\"\n"
        ));
        assert_eq!(
            Profile::parse(&two).unwrap().port_layout(),
            PortLayout::FixedOffsets
        );
        let two_independent = format!("port_layout = \"independent\"\n{two}");
        assert_eq!(
            Profile::parse(&two_independent).unwrap().port_layout(),
            PortLayout::Independent
        );
    }

    #[test]
    fn user_ports_rules() {
        let generic = "user_ports = true\n";
        assert!(Profile::parse(&format!(
            "{generic}{}",
            with_ports("[[ports]]\nport = 0\ntransport = \"tcp\"\n")
        ))
        .is_ok());
        has(&format!("{generic}{}", with_ports(TCP_25565)), |i| {
            *i == Issue::UserPortNotZero {
                index: 0,
                port: 25565,
            }
        });
        has(
            &format!(
                "{generic}{}",
                with_ports("[[ports]]\nport = 0\ncount = 3\ntransport = \"tcp\"\n")
            ),
            |i| matches!(i, Issue::UserPortCount { .. }),
        );
        has(
            &format!("{generic}{}", with_ports("[[ports]]\nport = 0\ntransport = \"tcp\"\n[[ports]]\nname = \"b\"\nport = 0\ntransport = \"tcp\"\n")),
            |i| matches!(i, Issue::PortOverlap { .. }),
        );
        has(
            &format!(
                "{generic}routing = \"minecraft-handshake\"\n{}",
                with_ports("[[ports]]\nport = 0\ntransport = \"tcp\"\n")
            ),
            |i| *i == Issue::HandshakeRoutingWithUserPorts,
        );
    }

    #[test]
    fn outbound_rules() {
        has(
            &format!(
                "outbound_exclude = [\"playfab\"]\n{}",
                with_ports(TCP_25565)
            ),
            |i| *i == Issue::OutboundExcludeWithoutOutbound,
        );
        has(
            &format!(
                "outbound_via_tunnel = true\noutbound_exclude = [\"playfab\", \"playfab\"]\n{}",
                with_ports(TCP_25565)
            ),
            |i| matches!(i, Issue::DuplicateOutboundExclude { name } if name == "playfab"),
        );
    }

    #[test]
    fn srv_and_join_rules() {
        for bad in [
            "minecraft._tcp",
            "_minecraft",
            "_minecraft._sctp",
            "_._tcp",
            "_Minecraft._tcp",
            "_abcdefghijklmnop._tcp",
        ] {
            has(
                &format!("srv = \"{bad}\"\n{}", with_ports(TCP_25565)),
                |i| matches!(i, Issue::InvalidSrv { .. }),
            );
        }
        has(
            &format!("srv = \"_x._udp\"\n{}", with_ports(TCP_25565)),
            |i| {
                matches!(
                    i,
                    Issue::SrvTransportMissing {
                        transport: Transport::Udp,
                        ..
                    }
                )
            },
        );
        has(
            &format!("id = \"t\"\nname = \"T\"\n[join]\naddress = \"host\"\n{TCP_25565}"),
            |i| *i == Issue::JoinHostNeedsDefaultPort,
        );
        assert!(Profile::parse(&format!(
            "id = \"t\"\nname = \"T\"\n[join]\naddress = \"host-port\"\n{TCP_25565}"
        ))
        .is_ok());
        assert!(Profile::parse(&format!(
            "id = \"t\"\nname = \"T\"\nsrv = \"_x._tcp\"\n[join]\naddress = \"host\"\n{TCP_25565}"
        ))
        .is_ok());
        has(&format!("id = \"t\"\nname = \"T\"\n[join]\naddress = \"host-port\"\nhelp = \"ftp://x\"\n{TCP_25565}"), |i| {
            matches!(i, Issue::InvalidUrl { field: "join.help", .. })
        });
    }

    #[test]
    fn sources_rules() {
        let with = |extra: &str| format!("{extra}\n{}", with_ports(TCP_25565));
        assert!(Profile::parse(&with("sources = [\"unverified: nothing checked yet\"]")).is_ok());
        has(&with("sources = [\"https:// bad\"]"), |i| {
            matches!(
                i,
                Issue::InvalidUrl {
                    field: "sources",
                    ..
                }
            )
        });
        has(&with("sources = [\"https://\"]"), |i| {
            matches!(i, Issue::InvalidUrl { .. })
        });
        has(&with("sources = [\"ftp://example.com\"]"), |i| {
            matches!(i, Issue::InvalidUrl { .. })
        });
        has(&with("sources = [\"  \"]"), |i| *i == Issue::EmptySource);
    }

    #[test]
    fn all_issues_are_reported_together() {
        let text =
            "id = \"Bad\"\nname = \"\"\nrevision = 0\n[[ports]]\nport = 0\ntransport = \"tcp\"\n";
        let found = issues(text);
        assert!(found.len() >= 4, "{found:?}");
        let msg = Profile::parse_named("bad.toml", text)
            .unwrap_err()
            .to_string();
        assert!(msg.starts_with("bad.toml: invalid profile\n  - "), "{msg}");
    }

    #[test]
    fn web_profiles() {
        let web = |extra: &str, port: &str| format!("{extra}\nweb = true\n{}", with_ports(port));
        assert!(Profile::parse(&web("extra_of = [\"*\"]", TCP_25565)).is_ok());
        has(&web("", TCP_25565), |i| *i == Issue::WebNotOneTcpPort);
        has(&web("extra_of = [\"*\"]", "[[ports]]\nport = 1\ntransport = \"udp\"\n"), |i| *i == Issue::WebNotOneTcpPort);
        for (id, port) in [("dynmap", 8123), ("bluemap", 8100), ("website", 80)] {
            let p = builtin().get(id).unwrap();
            assert!(p.web);
            assert_eq!(p.extra_port(Transport::Tcp).map(|p| p.port), Some(port));
        }
    }

    #[test]
    fn admin_port_warnings() {
        let p = Profile::parse(&with_ports(
            "[[ports]]\nport = 25570\ncount = 10\ntransport = \"tcp\"\n",
        ))
        .unwrap();
        let w = p.warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].to_string().contains("25575"), "{}", w[0]);
        let p = Profile::parse(&with_ports(
            "[[ports]]\nport = 25575\ntransport = \"udp\"\n",
        ))
        .unwrap();
        assert!(p.warnings().is_empty());
    }

    #[test]
    fn registry_rules() {
        let a = with_ports(TCP_25565).replace("id = \"t\"", "id = \"a\"");
        let b = with_ports(TCP_25565).replace("id = \"t\"", "id = \"b\"");
        let r = Registry::from_files([("b", b.as_str()), ("a", a.as_str())]).unwrap();
        assert_eq!(r.ids().collect::<Vec<_>>(), ["a", "b"]);

        // Order of input does not change the revision; content does.
        let r2 = Registry::from_files([("a", a.as_str()), ("b", b.as_str())]).unwrap();
        assert_eq!(r.revision(), r2.revision());
        let b_changed = format!("{b}# comment\n");
        let r3 = Registry::from_files([("a", a.as_str()), ("b", b_changed.as_str())]).unwrap();
        assert_ne!(r.revision(), r3.revision());
        // CRLF checkouts produce the same revision.
        let a_crlf = a.replace('\n', "\r\n");
        let r4 = Registry::from_files([("a", a_crlf.as_str()), ("b", b.as_str())]).unwrap();
        assert_eq!(r.revision(), r4.revision());
        assert_eq!(r.revision().to_string().len(), 32);

        let err = Registry::from_files([("a", a.as_str()), ("a", a.as_str())]).unwrap_err();
        assert!(matches!(err, Error::DuplicateId { .. }), "{err}");
        let err = Registry::from_files([("x", a.as_str())]).unwrap_err();
        assert!(err.to_string().starts_with("x.toml: "), "{err}");
    }

    #[test]
    fn load_dir_errors_and_filtering() {
        let base =
            std::env::temp_dir().join(format!("overlobby-profiles-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("t.toml"), with_ports(TCP_25565)).unwrap();
        std::fs::write(base.join("README.txt"), "ignored").unwrap();
        let r = Registry::load_dir(&base).unwrap();
        assert_eq!(r.ids().collect::<Vec<_>>(), ["t"]);

        std::fs::write(base.join("u.toml"), "id = \"u\"\nname = \"U\"\nports = 3\n").unwrap();
        let err = Registry::load_dir(&base).unwrap_err();
        assert!(err.to_string().starts_with("u.toml: "), "{err}");
        std::fs::remove_dir_all(&base).unwrap();

        let err = Registry::load_dir(base.join("missing")).unwrap_err();
        assert!(matches!(err, Error::Io { .. }), "{err}");
    }

    #[test]
    fn version_parsing() {
        assert_eq!(
            "1.20.3".parse::<Version>(),
            Ok(Version {
                major: 1,
                minor: 20,
                patch: 3
            })
        );
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "+1.2.3",
            "1..3",
            "99999999999.0.0",
        ] {
            assert!(bad.parse::<Version>().is_err(), "{bad}");
        }
        assert!("0.9.0".parse::<Version>().unwrap() < "0.10.0".parse::<Version>().unwrap());
    }
}
