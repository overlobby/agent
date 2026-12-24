use std::net::SocketAddrV4;

use overlobby_proto::control::{SAMPLE_JITTER_KNOWN, SAMPLE_MESH_KNOWN, SAMPLE_STALE};

use super::*;
use crate::datapath::flows::Limits;

fn addr(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

const PUBLIC: &str = "198.51.100.7:25565";

fn key(player: &str) -> FlowKey {
    FlowKey {
        proto: PROTO_TCP,
        player: addr(player),
        public: addr(PUBLIC),
    }
}

fn sample(player: &str, entry: u16, via: u16, rtt_us: u32, method: SampleMethod) -> PlayerSample {
    let mut s = PlayerSample::new(addr(player), addr(PUBLIC), PROTO_TCP, entry, via);
    s.method = method;
    s.player_rtt_us = rtt_us;
    s.connected_s = 30;
    if entry != via {
        s.flags |= SAMPLE_MESH_KNOWN;
        s.mesh_rtt_us = 9_800;
        s.mesh_rttvar_us = 400;
    }
    s
}

fn report(id: u32, part: u8, parts: u8, samples: Vec<PlayerSample>) -> Report {
    Report {
        report_id: id,
        part,
        parts,
        truncated: false,
        samples,
    }
}

struct World {
    flows: FlowTable,
    links: Vec<LinkInfo>,
    tunnels: Vec<TunnelView>,
    names: HashMap<u16, String>,
}

impl World {
    fn new(players: &[&str]) -> Self {
        let mut flows = FlowTable::new(Limits::default());
        for p in players {
            flows.inbound(key(p), 7, 1, 0).unwrap();
        }
        Self {
            flows,
            links: vec![LinkInfo {
                pop: Some(1),
                name: "Frankfurt".into(),
                active: true,
                state: "up".into(),
                rtt_us: Some(23_100),
                rttvar_us: Some(1_200),
                loss_permille: 0,
            }],
            tunnels: vec![TunnelView {
                tunnel_id: 7,
                label: "cozy-otter".into(),
                profile: "minecraft-java".into(),
                ..TunnelView::default()
            }],
            names: HashMap::from([(1, "Frankfurt".to_string()), (3, "Amsterdam".to_string())]),
        }
    }

    fn tunnel_of(&self) -> impl Fn(&FlowKey) -> Option<u64> + '_ {
        |k| self.flows.get(k).map(|f| f.tunnel_id)
    }

    fn doc(&self, q: &Quality, now: Ms) -> PlayersDoc {
        q.document(&Inputs {
            now,
            unix_ms: 1_765_622_465_120,
            links: &self.links,
            tunnels: &self.tunnels,
            flows: &self.flows,
            names: &self.names,
            last_failover: None,
        })
    }
}

fn player<'a>(d: &'a PlayersDoc, who: &str) -> &'a PlayerDoc {
    d.players.iter().find(|p| p.player == who).unwrap()
}

#[test]
fn estimate_sums_all_legs_when_known() {
    let w = World::new(&["203.0.113.18:43000"]);
    let mut q = Quality::new();
    q.on_local(7, LocalProbe::Ok { rtt_us: 300, at: 0 });
    let s = sample("203.0.113.18:43000", 3, 1, 31_200, SampleMethod::TcpLive);
    q.on_report(1_000, 1, &report(1, 0, 1, vec![s]), w.tunnel_of());
    let d = w.doc(&q, 1_000);
    assert!(d.reporting);
    let p = player(&d, "203.0.113.18:43000");
    assert_eq!(p.legs.player.state, "ok");
    assert_eq!(p.legs.player.rtt_ms, Some(31.2));
    assert_eq!(p.legs.mesh.rtt_ms, Some(9.8));
    assert_eq!(p.legs.link.rtt_ms, Some(23.1));
    assert_eq!(p.legs.link.jitter_ms, Some(1.2));
    assert_eq!(p.legs.local.rtt_ms, Some(0.3));
    assert_eq!(p.estimate_ms, Some(64.4));
    assert!(p.estimate_excludes.is_empty());
    assert!(!p.estimate_at_join);
    assert_eq!(p.entry_name.as_deref(), Some("Amsterdam"));
    assert_eq!(p.via_name.as_deref(), Some("Frankfurt"));
    assert_eq!(p.history.player_rtt_ms, vec![Some(31.2)]);
}

#[test]
fn estimate_rules_of_4_3_9() {
    let ok = |v: f64| LegDoc {
        state: "ok".into(),
        rtt_ms: Some(v),
        ..LegDoc::default()
    };
    let none = LegDoc {
        state: "none".into(),
        ..LegDoc::default()
    };
    let unknown = LegDoc::unknown("not_measured_yet");
    let stale = LegDoc {
        state: "stale".into(),
        rtt_ms: Some(40.0),
        ..LegDoc::default()
    };
    // No mesh leg: player + link + local.
    assert_eq!(estimate(&ok(30.0), &none, &ok(20.0), &ok(1.0)), (Some(51.0), vec![]));
    // Only the local leg unknown: given without it, and says so.
    assert_eq!(estimate(&ok(30.0), &none, &ok(20.0), &unknown), (Some(50.0), vec!["local".to_string()]));
    assert_eq!(estimate(&ok(30.0), &none, &ok(20.0), &stale), (Some(50.0), vec!["local".to_string()]));
    // Any of player, mesh (when it applies), link unknown or stale: none.
    assert_eq!(estimate(&unknown, &none, &ok(20.0), &ok(1.0)).0, None);
    assert_eq!(estimate(&stale, &none, &ok(20.0), &ok(1.0)).0, None);
    assert_eq!(estimate(&ok(30.0), &unknown, &ok(20.0), &ok(1.0)).0, None);
    assert_eq!(estimate(&ok(30.0), &none, &LegDoc::unknown("link_down"), &ok(1.0)).0, None);
}

#[test]
fn join_time_and_stale_samples() {
    let w = World::new(&["203.0.113.18:43000", "203.0.113.19:43000"]);
    let mut q = Quality::new();
    let join = sample("203.0.113.18:43000", 1, 1, 44_000, SampleMethod::TcpJoin);
    let mut old = sample("203.0.113.19:43000", 1, 1, 50_000, SampleMethod::TcpLive);
    old.flags |= SAMPLE_STALE | SAMPLE_JITTER_KNOWN;
    old.player_rttvar_us = 3_000;
    q.on_report(0, 1, &report(1, 0, 1, vec![join, old]), w.tunnel_of());
    let d = w.doc(&q, 0);
    let p = player(&d, "203.0.113.18:43000");
    assert_eq!(p.legs.mesh.state, "none");
    assert_eq!(p.legs.local.reason.as_deref(), Some("not_measured_yet"));
    assert_eq!(p.estimate_ms, Some(67.1));
    assert_eq!(p.estimate_excludes, vec!["local"]);
    assert!(p.estimate_at_join);
    assert!(p.history.player_rtt_ms.is_empty(), "no history for join-time methods");
    let p = player(&d, "203.0.113.19:43000");
    assert_eq!(p.legs.player.state, "stale");
    assert_eq!(p.legs.player.jitter_ms, Some(3.0));
    assert_eq!(p.estimate_ms, None);
}

#[test]
fn samples_for_unknown_flows_or_other_pops_are_dropped() {
    let w = World::new(&["203.0.113.18:43000"]);
    let mut q = Quality::new();
    let stranger = sample("192.0.2.1:1000", 1, 1, 10_000, SampleMethod::TcpLive);
    // Says it is via PoP 2 but came on PoP 1's link.
    let wrong = sample("203.0.113.18:43000", 1, 2, 10_000, SampleMethod::TcpLive);
    q.on_report(0, 1, &report(1, 0, 1, vec![stranger, wrong]), w.tunnel_of());
    assert_eq!(q.counters.unknown_flow, 1);
    assert_eq!(q.counters.wrong_via, 1);
    let d = w.doc(&q, 0);
    assert_eq!(d.players.len(), 1, "only the agent's own flow is listed");
    assert!(d.players.iter().all(|p| p.player != "192.0.2.1:1000"));
    let p = player(&d, "203.0.113.18:43000");
    assert_eq!(p.legs.player.state, "unknown");
    assert_eq!(p.estimate_ms, None);
    assert_eq!(p.via_pop, Some(1), "unsampled flows still show the link they came on");
}

#[test]
fn link_leg_follows_the_via_link() {
    let mut w = World::new(&["203.0.113.18:43000"]);
    let mut q = Quality::new();
    let s = sample("203.0.113.18:43000", 1, 1, 30_000, SampleMethod::TcpLive);
    q.on_report(0, 1, &report(1, 0, 1, vec![s]), w.tunnel_of());
    w.links[0].state = "backoff".into();
    let d = w.doc(&q, 0);
    let p = player(&d, "203.0.113.18:43000");
    assert_eq!(p.legs.link.reason.as_deref(), Some("link_down"));
    assert_eq!(p.estimate_ms, None);
}

#[test]
fn samples_expire_and_whole_reports_replace() {
    let w = World::new(&["203.0.113.18:43000", "203.0.113.19:43000"]);
    let mut q = Quality::new();
    let a = sample("203.0.113.18:43000", 1, 1, 30_000, SampleMethod::TcpLive);
    let b = sample("203.0.113.19:43000", 1, 1, 40_000, SampleMethod::TcpLive);
    // Two parts: nothing is replaced until both arrived.
    q.on_report(0, 1, &report(1, 0, 2, vec![a]), w.tunnel_of());
    q.on_report(0, 1, &report(1, 1, 2, vec![b]), w.tunnel_of());
    assert_eq!(q.entries.len(), 2);
    // Next report lists only `a`: `b` goes at once.
    q.on_report(2_000, 1, &report(2, 0, 1, vec![a]), w.tunnel_of());
    assert_eq!(q.entries.len(), 1);
    assert!(q.entries.contains_key(&key("203.0.113.18:43000")));
    // Part 0 of a 2-part report alone replaces nothing.
    q.on_report(4_000, 1, &report(3, 1, 2, vec![]), w.tunnel_of());
    assert_eq!(q.entries.len(), 1);
    // Not refreshed for 6 s: gone, and reporting stops.
    q.expire(8_001);
    assert!(q.entries.is_empty());
    q.expire(10_001);
    assert!(!q.reporting(10_001));
    // Bad part numbers are ignored.
    q.on_report(11_000, 1, &report(4, 2, 2, vec![a]), w.tunnel_of());
    q.on_report(11_000, 1, &report(4, 0, 9, vec![a]), w.tunnel_of());
    assert!(q.entries.is_empty());
}

#[test]
fn table_is_bounded() {
    let mut flows = FlowTable::new(Limits::default());
    let mut samples = Vec::new();
    for i in 0..(MAX_SAMPLES + 10) {
        let p = SocketAddrV4::new(std::net::Ipv4Addr::from(0x0a00_0000 + i as u32), 40_000);
        flows
            .inbound(
                FlowKey {
                    proto: PROTO_TCP,
                    player: p,
                    public: addr(PUBLIC),
                },
                7,
                1,
                0,
            )
            .unwrap();
        samples.push(PlayerSample::new(p, addr(PUBLIC), PROTO_TCP, 1, 1));
    }
    let mut q = Quality::new();
    for (n, chunk) in samples.chunks(200).enumerate() {
        q.on_report(0, 1, &report(n as u32, 0, 1, chunk.to_vec()), |k| flows.get(k).map(|f| f.tunnel_id));
    }
    assert!(q.entries.len() <= MAX_SAMPLES);
}

#[test]
fn local_leg_states() {
    let mut q = Quality::new();
    assert_eq!(q.local_leg(0, 1).reason.as_deref(), Some("not_measured_yet"));
    q.on_local(1, LocalProbe::NotMeasurable);
    assert_eq!(q.local_leg(0, 1).reason.as_deref(), Some("not_measurable"));
    q.on_local(1, LocalProbe::Failed { at: 0 });
    assert_eq!(q.local_leg(0, 1).reason.as_deref(), Some("probe_failed"));
    assert_eq!(q.local_rtt_us(0, 1), 0);
    q.on_local(1, LocalProbe::Ok { rtt_us: 250, at: 0 });
    assert_eq!(q.local_leg(1_000, 1).state, "ok");
    assert_eq!(q.local_rtt_us(1_000, 1), 250);
    assert_eq!(q.local_leg(LOCAL_STALE_MS + 1, 1).state, "stale");
    assert_eq!(q.local_rtt_us(LOCAL_STALE_MS + 1, 1), 0);
}

#[test]
fn history_steps_and_gaps() {
    let mut h = History::default();
    h.record(0, Some(30.0));
    h.record(5_000, Some(31.0)); // Same step: latest wins.
    h.record(20_000, Some(32.0)); // One step missed.
    assert_eq!(h.values(20_000), vec![Some(31.0), None, Some(32.0)]);
    assert_eq!(h.values(30_000), vec![Some(31.0), None, Some(32.0), None]);
    for i in 0..200 {
        h.record(30_000 + i * HISTORY_STEP_MS, Some(1.0));
    }
    assert_eq!(h.values(30_000 + 199 * HISTORY_STEP_MS).len(), HISTORY_POINTS);
}

#[test]
fn text_form_reads_like_the_design() {
    let w = World::new(&["203.0.113.18:43000"]);
    let mut q = Quality::new();
    q.on_local(7, LocalProbe::Ok { rtt_us: 300, at: 0 });
    let s = sample("203.0.113.18:43000", 3, 1, 31_200, SampleMethod::TcpLive);
    q.on_report(0, 1, &report(1, 0, 1, vec![s]), w.tunnel_of());
    let t = render_text(&w.doc(&q, 0));
    assert!(t.contains("cozy-otter (Minecraft: Java Edition)   your computer to the game: 0.3 ms"), "{t}");
    assert!(t.contains("via Amsterdam → Frankfurt (between locations 9.8 ms) → your computer 23.1 ms"), "{t}");
    assert!(t.contains("203.0.113.18:43000    ping 31.2 ms (live)   about 64 ms end to end"), "{t}");
}

// ----------------------------------------------------------------- schema

/// Checks `v` against the subset of JSON Schema that players.v1.json uses
/// (a keyword outside it fails the test, so the check cannot silently
/// skip one). Stricter than the schema in one way: every field the agent
/// sends must be listed, so the schema documents all of them.
fn check(root: &serde_json::Value, schema: &serde_json::Value, v: &serde_json::Value, at: &str) {
    use serde_json::Value;
    let schema = match schema.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let name = r.strip_prefix("#/$defs/").expect("local $ref");
            &root["$defs"][name]
        }
        None => schema,
    };
    let obj = schema.as_object().expect("schema object");
    for k in obj.keys() {
        assert!(
            [
                "$schema", "$id", "$defs", "$ref", "title", "description", "type", "required", "properties", "items", "enum",
                "const", "minimum", "maximum", "maxItems"
            ]
            .contains(&k.as_str()),
            "schema keyword {k} at {at} is not checked"
        );
    }
    if let Some(t) = obj.get("type") {
        let types: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => panic!("type at {at}"),
        };
        let ok = types.iter().any(|t| match *t {
            "object" => v.is_object(),
            "array" => v.is_array(),
            "string" => v.is_string(),
            "boolean" => v.is_boolean(),
            "null" => v.is_null(),
            "integer" => v.is_u64() || v.is_i64(),
            "number" => v.is_number(),
            other => panic!("type {other}"),
        });
        assert!(ok, "{at}: {v} is not {types:?}");
    }
    if let Some(c) = obj.get("const") {
        assert_eq!(v, c, "{at}");
    }
    if let Some(Value::Array(e)) = obj.get("enum") {
        assert!(e.contains(v), "{at}: {v} not in {e:?}");
    }
    if let Some(n) = v.as_f64() {
        if let Some(min) = obj.get("minimum").and_then(Value::as_f64) {
            assert!(n >= min, "{at}: {n} < {min}");
        }
        if let Some(max) = obj.get("maximum").and_then(Value::as_f64) {
            assert!(n <= max, "{at}: {n} > {max}");
        }
    }
    if let Some(o) = v.as_object() {
        if let Some(Value::Array(req)) = obj.get("required") {
            for r in req {
                assert!(o.contains_key(r.as_str().unwrap()), "{at}: missing {r}");
            }
        }
        if let Some(Value::Object(props)) = obj.get("properties") {
            for (k, val) in o {
                let p = props.get(k).unwrap_or_else(|| panic!("{at}: field {k} is not in the schema"));
                check(root, p, val, &format!("{at}.{k}"));
            }
        }
    }
    if let Some(a) = v.as_array() {
        if let Some(max) = obj.get("maxItems").and_then(Value::as_u64) {
            assert!(a.len() as u64 <= max, "{at}: too many items");
        }
        if let Some(items) = obj.get("items") {
            for (i, x) in a.iter().enumerate() {
                check(root, items, x, &format!("{at}[{i}]"));
            }
        }
    }
}

#[test]
fn documents_match_the_schema() {
    let schema: serde_json::Value = serde_json::from_str(include_str!("../../schema/players.v1.json")).unwrap();
    let mut w = World::new(&["203.0.113.18:43000", "203.0.113.19:43000", "203.0.113.20:43000"]);
    w.links.push(LinkInfo {
        pop: None,
        name: "backup".into(),
        state: "backoff".into(),
        ..LinkInfo::default()
    });
    let mut q = Quality::new();
    let check_doc = |q: &Quality, w: &World, last_failover: Option<FailoverView>| {
        let d = q.document(&Inputs {
            now: 30_000,
            unix_ms: 1_765_622_465_120,
            links: &w.links,
            tunnels: &w.tunnels,
            flows: &w.flows,
            names: &w.names,
            last_failover,
        });
        let v = serde_json::to_value(&d).unwrap();
        check(&schema, &schema, &v, "$");
        // And it reads back (the CLI parses it).
        let back: PlayersDoc = serde_json::from_value(v).unwrap();
        assert_eq!(back.players.len(), d.players.len());
    };
    // Nothing reported yet.
    check_doc(&q, &w, None);
    // Every leg state and reason.
    q.on_local(7, LocalProbe::Ok { rtt_us: 300, at: 0 });
    let live = sample("203.0.113.18:43000", 3, 1, 31_200, SampleMethod::TcpLive);
    let mut join = sample("203.0.113.19:43000", 1, 1, 44_000, SampleMethod::TcpJoin);
    join.flags |= SAMPLE_STALE | overlobby_proto::control::SAMPLE_RESENT_KNOWN | overlobby_proto::control::SAMPLE_RELAYED;
    join.player_resent_permille = 3;
    let mut none = sample("203.0.113.20:43000", 3, 1, 0, SampleMethod::None);
    none.flags = 0;
    q.on_report(29_000, 1, &report(1, 0, 1, vec![live, join, none]), w.tunnel_of());
    check_doc(
        &q,
        &w,
        Some(FailoverView {
            from_pop: Some(2),
            to_pop: Some(1),
            gap_ms: 1180,
            ago_s: 140,
        }),
    );
}

#[test]
fn schema_check_catches_mistakes() {
    let schema: serde_json::Value = serde_json::from_str(include_str!("../../schema/players.v1.json")).unwrap();
    let w = World::new(&["203.0.113.18:43000"]);
    let good = serde_json::to_value(w.doc(&Quality::new(), 0)).unwrap();
    check(&schema, &schema, &good, "$");
    let mutations: [fn(&mut serde_json::Value); 4] = [
        |v| v["surprise"] = serde_json::json!(1),
        |v| v["players"][0]["legs"]["player"]["state"] = serde_json::json!("great"),
        |v| v["format"] = serde_json::json!(2),
        |v| {
            v["players"][0].as_object_mut().unwrap().remove("legs");
        },
    ];
    for m in mutations {
        let mut bad = good.clone();
        m(&mut bad);
        let r = std::panic::catch_unwind(|| check(&schema, &schema, &bad, "$"));
        assert!(r.is_err(), "{bad}");
    }
}
