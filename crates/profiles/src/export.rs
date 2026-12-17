//! JSON export of a registry for the TypeScript control plane, so that it
//! never parses the TOML itself (4.5.2).
//!
//! The shape is described by [`JSON_SCHEMA`]
//! (`crates/profiles/schema/profiles-export.schema.json`). Field names are
//! stable within an [`EXPORT_FORMAT`]; removing or renaming a field, or
//! changing its meaning, bumps it. Unlike the TOML, every field is present
//! (no omitted defaults) and defaults are resolved:
//!
//! ```text
//! {
//!   "format": 1,                       // EXPORT_FORMAT
//!   "schema_version": 1,               // newest profile schema of the exporter
//!   "bundle_revision": "<32 hex>",     // Registry::revision
//!   "profiles": [                      // sorted by id
//!     {
//!       "id", "name": string,
//!       "schema", "revision": integer,
//!       "routing": "port" | "minecraft-handshake" | "bedrock-nethernet",
//!       "matching_ports": bool,
//!       "port_layout": "independent" | "fixed-offsets",   // resolved
//!       "outbound_via_tunnel": bool,
//!       "outbound_exclude": ["steam-sdr" | "playfab"],
//!       "user_ports": bool,
//!       "extra_of": [string],          // ids of games, "*" for all; empty: a game itself
//!       "web": bool,                   // an extra that is a website
//!       "srv": string | null,
//!       "join": null | { "address": "host" | "host-port" | "ip-port",
//!                        "steam_connect": bool, "help": string | null },
//!       "sources": [string],
//!       "min_agent", "min_edge": "MAJOR.MINOR.PATCH" | null,
//!       "ports": [ { "name": string, "port": integer (0 = user-chosen),
//!                    "count": integer, "transport": "tcp" | "udp",
//!                    "required": bool, "validation": string, "probe": string,
//!                    "proxy_protocol": "none" | "v2",
//!                    "udp_idle_seconds": integer | null } ]
//!     }
//!   ]
//! }
//! ```

use serde::Serialize;

use crate::registry::Registry;
use crate::schema::{
    Error, Join, JoinAddress, OutboundSet, Port, PortLayout, Probe, Profile, ProxyProtocol,
    Routing, Transport, Validator, SCHEMA_VERSION,
};

/// Version of the JSON export shape.
pub const EXPORT_FORMAT: u32 = 1;

/// JSON Schema (draft 2020-12) of the export.
pub const JSON_SCHEMA: &str = include_str!("../schema/profiles-export.schema.json");

#[derive(Serialize)]
struct ExportDoc<'a> {
    format: u32,
    schema_version: u16,
    bundle_revision: String,
    profiles: Vec<ExportProfile<'a>>,
}

#[derive(Serialize)]
struct ExportProfile<'a> {
    id: &'a str,
    name: &'a str,
    schema: u16,
    revision: u32,
    routing: Routing,
    matching_ports: bool,
    port_layout: PortLayout,
    outbound_via_tunnel: bool,
    outbound_exclude: &'a [OutboundSet],
    user_ports: bool,
    extra_of: &'a [String],
    web: bool,
    srv: Option<&'a str>,
    join: Option<ExportJoin<'a>>,
    sources: &'a [String],
    min_agent: Option<String>,
    min_edge: Option<String>,
    ports: Vec<ExportPort<'a>>,
}

#[derive(Serialize)]
struct ExportJoin<'a> {
    address: JoinAddress,
    steam_connect: bool,
    help: Option<&'a str>,
}

#[derive(Serialize)]
struct ExportPort<'a> {
    name: &'a str,
    port: u16,
    count: u16,
    transport: Transport,
    required: bool,
    validation: Validator,
    probe: Probe,
    proxy_protocol: ProxyProtocol,
    udp_idle_seconds: Option<u64>,
}

impl<'a> ExportProfile<'a> {
    fn new(p: &'a Profile) -> Self {
        ExportProfile {
            id: &p.id,
            name: &p.name,
            schema: p.schema,
            revision: p.revision,
            routing: p.routing,
            matching_ports: p.matching_ports,
            port_layout: p.port_layout(),
            outbound_via_tunnel: p.outbound_via_tunnel,
            outbound_exclude: &p.outbound_exclude,
            user_ports: p.user_ports,
            extra_of: &p.extra_of,
            web: p.web,
            srv: p.srv.as_deref(),
            join: p.join.as_ref().map(|j: &'a Join| ExportJoin {
                address: j.address,
                steam_connect: j.steam_connect,
                help: j.help.as_deref(),
            }),
            sources: &p.sources,
            min_agent: p.min_agent.map(|v| v.to_string()),
            min_edge: p.min_edge.map(|v| v.to_string()),
            ports: p.ports.iter().map(ExportPort::new).collect(),
        }
    }
}

impl<'a> ExportPort<'a> {
    fn new(p: &'a Port) -> Self {
        ExportPort {
            name: &p.name,
            port: p.port,
            count: p.count,
            transport: p.transport,
            required: p.required,
            validation: p.validation,
            probe: p.probe,
            proxy_protocol: p.proxy_protocol,
            udp_idle_seconds: p.udp_idle.map(|d| d.as_secs()),
        }
    }
}

/// Renders `registry` as pretty-printed JSON with a trailing newline. The
/// output is deterministic for a given registry.
pub fn to_json(registry: &Registry) -> Result<String, Error> {
    let doc = ExportDoc {
        format: EXPORT_FORMAT,
        schema_version: SCHEMA_VERSION,
        bundle_revision: registry.revision().to_string(),
        profiles: registry.profiles().iter().map(ExportProfile::new).collect(),
    };
    let mut json = serde_json::to_string_pretty(&doc).map_err(|e| Error::Export(e.to_string()))?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    /// Checks `value` against the subset of JSON Schema used by
    /// `profiles-export.schema.json`: type (string or list), properties,
    /// required, additionalProperties: false, items, enum, minimum, maximum,
    /// pattern-free strings, $ref to #/$defs.
    fn check(schema: &Value, root: &Value, value: &Value, path: &str) -> Result<(), String> {
        let schema = match schema.get("$ref").and_then(Value::as_str) {
            Some(r) => {
                let name = r
                    .strip_prefix("#/$defs/")
                    .ok_or(format!("{path}: bad $ref {r}"))?;
                &root["$defs"][name]
            }
            None => schema,
        };
        if let Some(t) = schema.get("type") {
            let types: Vec<&str> = match t {
                Value::String(s) => vec![s.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => return Err(format!("{path}: bad type in schema")),
            };
            let ok = types.iter().any(|t| match *t {
                "object" => value.is_object(),
                "array" => value.is_array(),
                "string" => value.is_string(),
                "boolean" => value.is_boolean(),
                "integer" => value.is_u64() || value.is_i64(),
                "null" => value.is_null(),
                _ => false,
            });
            if !ok {
                return Err(format!("{path}: {value} is not of type {types:?}"));
            }
        }
        if let Some(allowed) = schema.get("enum").and_then(Value::as_array) {
            if !allowed.contains(value) {
                return Err(format!("{path}: {value} not in enum"));
            }
        }
        if let (Some(min), Some(n)) = (
            schema.get("minimum").and_then(Value::as_i64),
            value.as_i64(),
        ) {
            if n < min {
                return Err(format!("{path}: {n} < {min}"));
            }
        }
        if let (Some(max), Some(n)) = (
            schema.get("maximum").and_then(Value::as_i64),
            value.as_i64(),
        ) {
            if n > max {
                return Err(format!("{path}: {n} > {max}"));
            }
        }
        if let Some(obj) = value.as_object() {
            let props = schema.get("properties").and_then(Value::as_object);
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for key in required.iter().filter_map(Value::as_str) {
                    if !obj.contains_key(key) {
                        return Err(format!("{path}: missing required `{key}`"));
                    }
                }
            }
            for (key, v) in obj {
                match props.and_then(|p| p.get(key)) {
                    Some(sub) => check(sub, root, v, &format!("{path}.{key}"))?,
                    None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                        return Err(format!("{path}: unexpected property `{key}`"));
                    }
                    None => {}
                }
            }
        }
        if let (Some(items), Some(arr)) = (schema.get("items"), value.as_array()) {
            for (i, v) in arr.iter().enumerate() {
                check(items, root, v, &format!("{path}[{i}]"))?;
            }
        }
        Ok(())
    }

    fn validate(json: &str) -> Result<(), String> {
        let schema: Value = serde_json::from_str(JSON_SCHEMA).map_err(|e| e.to_string())?;
        let value: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        check(&schema, &schema, &value, "$")
    }

    const FULL: &str = r#"
        id = "full"
        name = "Full"
        revision = 3
        matching_ports = true
        outbound_via_tunnel = true
        outbound_exclude = ["playfab", "steam-sdr"]
        srv = "_full._udp"
        sources = ["https://example.com/docs", "note"]
        min_agent = "1.2.3"
        min_edge = "0.4.0"
        [join]
        address = "host"
        steam_connect = true
        help = "https://example.com/join"
        [[ports]]
        port = 2000
        count = 2
        transport = "udp"
        udp_idle = "2m"
        validation = "stun-binding"
        probe = "steam-a2s-info"
        proxy_protocol = "v2"
        [[ports]]
        name = "query"
        port = 2000
        transport = "tcp"
        required = false
    "#;

    #[test]
    fn export_of_every_field_matches_schema() {
        let registry = Registry::from_files([("full", FULL)]).unwrap();
        let json = to_json(&registry).unwrap();
        validate(&json).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        let p = &v["profiles"][0];
        assert_eq!(v["format"], 1);
        assert_eq!(v["bundle_revision"].as_str().unwrap().len(), 32);
        assert_eq!(p["port_layout"], "fixed-offsets");
        assert_eq!(
            p["outbound_exclude"],
            serde_json::json!(["playfab", "steam-sdr"])
        );
        assert_eq!(p["join"]["address"], "host");
        assert_eq!(p["min_agent"], "1.2.3");
        assert_eq!(p["ports"][0]["udp_idle_seconds"], 120);
        assert_eq!(p["ports"][0]["validation"], "stun-binding");
        assert_eq!(p["ports"][0]["proxy_protocol"], "v2");
        assert_eq!(p["ports"][1]["udp_idle_seconds"], Value::Null);
        assert_eq!(p["ports"][1]["required"], false);
    }

    #[test]
    fn export_of_builtin_matches_schema_and_is_deterministic() {
        let a = to_json(crate::builtin()).unwrap();
        validate(&a).unwrap();
        assert_eq!(a, to_json(crate::builtin()).unwrap());
        assert!(a.ends_with('\n'));
    }

    #[test]
    fn schema_checker_rejects_bad_documents() {
        let registry = Registry::from_files([("full", FULL)]).unwrap();
        let mut v: Value = serde_json::from_str(&to_json(&registry).unwrap()).unwrap();
        v["profiles"][0]["extra"] = Value::Bool(true);
        assert!(validate(&v.to_string()).is_err());
        let mut v: Value = serde_json::from_str(&to_json(&registry).unwrap()).unwrap();
        v["profiles"][0]["ports"][0]["transport"] = Value::String("sctp".into());
        assert!(validate(&v.to_string()).is_err());
        let mut v: Value = serde_json::from_str(&to_json(&registry).unwrap()).unwrap();
        v["profiles"][0].as_object_mut().unwrap().remove("srv");
        assert!(validate(&v.to_string()).is_err());
    }

    /// Every property the exporter emits must be declared in the schema, and
    /// every declared enum must list exactly the values the Rust enums have.
    #[test]
    fn schema_enums_match_rust_enums() {
        fn values<T: Serialize>(all: &[T]) -> Value {
            serde_json::to_value(all).unwrap()
        }
        let schema: Value = serde_json::from_str(JSON_SCHEMA).unwrap();
        let defs = &schema["$defs"];
        let cases = [
            (
                "routing",
                values(&[
                    Routing::Port,
                    Routing::MinecraftHandshake,
                    Routing::BedrockNethernet,
                ]),
            ),
            (
                "port_layout",
                values(&[PortLayout::Independent, PortLayout::FixedOffsets]),
            ),
            (
                "outbound_set",
                values(&[OutboundSet::SteamSdr, OutboundSet::Playfab]),
            ),
            ("transport", values(&[Transport::Tcp, Transport::Udp])),
            (
                "proxy_protocol",
                values(&[ProxyProtocol::None, ProxyProtocol::V2]),
            ),
            (
                "join_address",
                values(&[JoinAddress::Host, JoinAddress::HostPort, JoinAddress::IpPort]),
            ),
            (
                "validation",
                values(&[
                    Validator::None,
                    Validator::MinecraftJavaHandshake,
                    Validator::StunBinding,
                    Validator::CustomTcp,
                    Validator::NotWeb,
                    Validator::Satisfactory,
                    Validator::Fivem,
                    Validator::Terraria,
                    Validator::Starbound,
                    Validator::Openttd,
                    Validator::Veloren,
                    Validator::Beammp,
                    Validator::VintageStory,
                    Validator::SteamA2s,
                ]),
            ),
            (
                "probe",
                values(&[
                    Probe::None,
                    Probe::TcpConnect,
                    Probe::MinecraftJavaStatus,
                    Probe::BedrockJoin,
                    Probe::SteamA2sInfo,
                ]),
            ),
        ];
        for (def, expected) in cases {
            assert_eq!(defs[def]["enum"], expected, "$defs.{def}");
        }
    }
}
