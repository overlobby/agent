//! Changing a game's settings on this computer, from the app: its port
//! (`POST /local/v1/servers/port`) and its PROXY protocol
//! (`POST /local/v1/servers/proxy-protocol`).
//!
//! Of the address only the port can change here, never the host: the app may point a tunnel
//! at another program on the computer it already uses, but not at the rest of
//! the network (local target safety). The settings file is
//! written first, keeping its comments and layout, so the running agent and
//! the next start never disagree.
//!
//! The Windows service may only read the settings file, so there the change
//! goes into `state/ports.toml` instead. An entry says which value it
//! replaces, and counts only while the settings file still says that: what
//! the host writes there by hand later wins.

use std::num::NonZeroU16;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use toml_edit::{value, ArrayOfTables, DocumentMut, Item, Table};

use crate::config::{Config, LocalTarget, ProxySetting, TunnelConfig};
use crate::paths::write_atomic;
use crate::tunnels::Pin;

#[derive(Debug, PartialEq, Eq)]
pub enum SaveError {
    /// The file has a mistake, or a layout this does not change.
    Broken(String),
    /// Reading or writing it failed: often a system service or a container,
    /// where the file is not the agent's to change.
    Io(String),
}

/// Far more than any computer's games need; anything larger is not ours.
const MAX_SAVED: u64 = 256 * 1024;

#[derive(Default, Serialize, Deserialize)]
struct SavedPorts {
    #[serde(default, rename = "tunnel")]
    tunnels: Vec<SavedPort>,
    #[serde(default)]
    proxy: Vec<SavedProxy>,
    #[serde(default)]
    extra: Vec<SavedExtra>,
}

#[derive(Serialize, Deserialize)]
struct SavedPort {
    id: String,
    port: NonZeroU16,
    /// What the settings file said then; none: the tunnel had no `local`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instead_of: Option<String>,
    /// The ports the host confirmed with it.
    #[serde(default)]
    pin: Pin,
}

#[derive(Serialize, Deserialize)]
struct SavedProxy {
    id: String,
    to: ProxySetting,
    /// What the settings file said then.
    instead_of: ProxySetting,
}

#[derive(Serialize, Deserialize)]
struct SavedExtra {
    id: String,
    profile: String,
    port: NonZeroU16,
    /// What the settings file said then; none: nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instead_of: Option<NonZeroU16>,
}

impl SavedExtra {
    fn is_for(&self, id: u64, profile: &str) -> bool {
        self.id.parse() == Ok(id) && self.profile == profile
    }
}

impl SavedProxy {
    fn is_for(&self, id: u64, like: ProxySetting) -> bool {
        self.id.parse() == Ok(id) && std::mem::discriminant(&self.to) == std::mem::discriminant(&like)
    }
}

fn load_saved(file: &Path) -> SavedPorts {
    if std::fs::metadata(file).map_or(true, |m| m.len() > MAX_SAVED) {
        return SavedPorts::default();
    }
    let parsed = std::fs::read_to_string(file).map_err(|e| e.to_string()).and_then(|t| toml::from_str(&t).map_err(|e| e.to_string()));
    parsed.unwrap_or_else(|e| {
        tracing::warn!("ignoring the settings in {}: {e}", file.display());
        SavedPorts::default()
    })
}

/// Puts the changes saved in `file` into the settings. Of an address only the
/// port: the host comes from the settings, or is the one to look for games on.
pub fn apply_saved(file: &Path, cfg: &mut Config) {
    let saved = load_saved(file);
    for s in saved.tunnels {
        let Ok(id) = s.id.parse::<u64>() else { continue };
        let at = cfg.tunnels.iter().position(|t| t.id.trim().parse() == Ok(id));
        let now = at.and_then(|i| cfg.tunnels[i].local.clone());
        if now != s.instead_of {
            continue;
        }
        let Ok(host) = host_of(now.as_deref(), cfg.game_host.as_deref()) else { continue };
        let local = Some(LocalTarget { host, port: s.port.get() }.to_string());
        let at = at.unwrap_or_else(|| {
            cfg.tunnels.push(TunnelConfig { id: id.to_string(), ..TunnelConfig::default() });
            cfg.tunnels.len() - 1
        });
        let t = &mut cfg.tunnels[at];
        t.local = local;
        (t.tcp_ports, t.udp_ports) = (Some(s.pin.tcp), Some(s.pin.udp));
    }
    for s in saved.proxy {
        let Ok(id) = s.id.parse::<u64>() else { continue };
        let at = cfg.tunnels.iter().position(|t| t.id.trim().parse() == Ok(id)).unwrap_or_else(|| {
            cfg.tunnels.push(TunnelConfig { id: id.to_string(), ..TunnelConfig::default() });
            cfg.tunnels.len() - 1
        });
        if cfg.tunnels[at].proxy(s.to) == s.instead_of {
            cfg.tunnels[at].set_proxy(s.to);
        }
    }
    for s in saved.extra {
        let Ok(id) = s.id.parse::<u64>() else { continue };
        let at = cfg.tunnels.iter().position(|t| t.id.trim().parse() == Ok(id)).unwrap_or_else(|| {
            cfg.tunnels.push(TunnelConfig { id: id.to_string(), ..TunnelConfig::default() });
            cfg.tunnels.len() - 1
        });
        let ports = &mut cfg.tunnels[at].extra_ports;
        if ports.get(&s.profile).copied() == s.instead_of {
            ports.insert(s.profile, s.port);
        }
    }
}

fn store_saved(file: &Path, all: &SavedPorts) -> std::io::Result<()> {
    let text = toml::to_string(all).map_err(std::io::Error::other)?;
    write_atomic(file, text.as_bytes(), 0o600)
}

/// Replaces the saved port of tunnel `id`; `None` removes it.
fn store_port(file: &Path, id: u64, port: Option<SavedPort>) -> std::io::Result<()> {
    let mut all = load_saved(file);
    let before = all.tunnels.len();
    all.tunnels.retain(|t| t.id.parse() != Ok(id));
    if port.is_none() && all.tunnels.len() == before {
        return Ok(());
    }
    all.tunnels.extend(port);
    store_saved(file, &all)
}

/// The same for its PROXY protocol on the transport of `like`.
fn store_proxy(file: &Path, id: u64, like: ProxySetting, to: Option<SavedProxy>) -> std::io::Result<()> {
    let mut all = load_saved(file);
    let before = all.proxy.len();
    all.proxy.retain(|t| !t.is_for(id, like));
    if to.is_none() && all.proxy.len() == before {
        return Ok(());
    }
    all.proxy.extend(to);
    store_saved(file, &all)
}

/// The same for the port of its extra `profile`.
fn store_extra(file: &Path, id: u64, profile: &str, to: Option<SavedExtra>) -> std::io::Result<()> {
    let mut all = load_saved(file);
    let before = all.extra.len();
    all.extra.retain(|t| !t.is_for(id, profile));
    if to.is_none() && all.extra.len() == before {
        return Ok(());
    }
    all.extra.extend(to);
    store_saved(file, &all)
}

/// The host in a tunnel's `local`, or where games without one are.
fn host_of(local: Option<&str>, game_host: Option<&str>) -> Result<String, String> {
    match local {
        Some(l) => Ok(LocalTarget::parse(l).map_err(|e| format!("{e:#}"))?.host),
        None => Ok(game_host.unwrap_or("127.0.0.1").to_string()),
    }
}

fn io(e: std::io::Error) -> SaveError {
    SaveError::Io(e.to_string())
}

/// The settings file's real path and its text ("" without a file).
fn read(config: &Path) -> Result<(PathBuf, String), SaveError> {
    // Through a link, change the file it points to, not the link.
    let path = std::fs::canonicalize(config).unwrap_or_else(|_| config.to_path_buf());
    match std::fs::read_to_string(&path) {
        Ok(t) => Ok((path, t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((path, String::new())),
        Err(e) => Err(io(e)),
    }
}

/// Writes the settings file. False: it may only be read, and `elsewhere`
/// says there is another place for the change.
fn write(path: &Path, text: &str, elsewhere: bool) -> Result<bool, SaveError> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    match write_atomic(path, text.as_bytes(), mode(path)) {
        Ok(()) => Ok(true),
        Err(e) if elsewhere && e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false),
        Err(e) => Err(io(e)),
    }
}

/// Sets the port of tunnel `id` in the settings file, or in `saved` when
/// that file may only be read, and returns its new target. A host that is
/// already set stays; otherwise it is `game_host`, or this computer. `pin` is what the host
/// saw the game use when it chose the port; it is saved with it, so that
/// nothing else is reachable after a restart either.
pub fn save(config: &Path, saved: Option<&Path>, game_host: Option<&str>, id: u64, port: u16, pin: Pin) -> Result<LocalTarget, SaveError> {
    let (path, text) = read(config)?;
    let Edited { text, target, before } = edit(&text, game_host, id, port, pin).map_err(SaveError::Broken)?;
    let in_file = write(&path, &text, saved.is_some())?;
    if let Some(f) = saved {
        // Once the file has it, an older one must not come back when the
        // file says the same again.
        let entry = match in_file {
            true => None,
            false => Some(SavedPort {
                id: id.to_string(),
                port: NonZeroU16::new(port).ok_or_else(|| SaveError::Broken("port 0".into()))?,
                instead_of: before,
                pin,
            }),
        };
        store_port(f, id, entry).map_err(io)?;
    }
    Ok(target)
}

/// Sets the PROXY protocol of tunnel `id` for one transport, in the same
/// places as [`save`].
pub fn save_proxy(config: &Path, saved: Option<&Path>, id: u64, to: ProxySetting) -> Result<(), SaveError> {
    let (path, text) = read(config)?;
    let (text, before) = edit_proxy(&text, id, to).map_err(SaveError::Broken)?;
    let in_file = write(&path, &text, saved.is_some())?;
    if let Some(f) = saved {
        let entry = (!in_file).then(|| SavedProxy { id: id.to_string(), to, instead_of: before });
        store_proxy(f, id, to, entry).map_err(io)?;
    }
    Ok(())
}

/// Sets the local port of one of tunnel `id`'s extra ports, in the same
/// places as [`save`].
pub fn save_extra(config: &Path, saved: Option<&Path>, id: u64, profile: &str, port: NonZeroU16) -> Result<(), SaveError> {
    let (path, text) = read(config)?;
    let (text, before) = edit_extra(&text, id, profile, port).map_err(SaveError::Broken)?;
    let in_file = write(&path, &text, saved.is_some())?;
    if let Some(f) = saved {
        let entry = (!in_file).then(|| SavedExtra { id: id.to_string(), profile: profile.into(), port, instead_of: before });
        store_extra(f, id, profile, entry).map_err(io)?;
    }
    Ok(())
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).map_or(0o644, |m| m.permissions().mode() & 0o777)
}

#[cfg(windows)]
fn mode(_: &Path) -> u32 {
    0
}

#[derive(Debug)]
struct Edited {
    text: String,
    target: LocalTarget,
    /// The tunnel's `local` in the text as it was.
    before: Option<String>,
}

fn edit(text: &str, game_host: Option<&str>, id: u64, port: u16, pin: Pin) -> Result<Edited, String> {
    let origin = Path::new("agent.toml");
    let cfg = Config::parse(text, origin).map_err(|e| format!("{e:#}"))?;
    let before = cfg.tunnel_ids().into_iter().find(|(i, _)| *i == id).and_then(|(_, t)| t.local.clone());
    let target = LocalTarget {
        host: host_of(before.as_deref(), game_host)?,
        port,
    };
    let out = set_key(text, id, "local", target.to_string())?;
    let out = set_key(&out, id, "tcp_ports", i64::from(pin.tcp))?;
    let out = set_key(&out, id, "udp_ports", i64::from(pin.udp))?;
    // Never save a file the next start would refuse.
    let check = Config::parse(&out, origin).map_err(|e| format!("{e:#}"))?;
    let want = target.to_string();
    let took = |t: &TunnelConfig| t.local.as_deref() == Some(want.as_str()) && (t.tcp_ports, t.udp_ports) == (Some(pin.tcp), Some(pin.udp));
    if !check.tunnel_ids().iter().any(|(i, t)| *i == id && took(t)) {
        return Err("the change did not take".into());
    }
    Ok(Edited { text: out, target, before })
}

/// The same for PROXY protocol: the new text, and what it said before.
fn edit_proxy(text: &str, id: u64, to: ProxySetting) -> Result<(String, ProxySetting), String> {
    let now = |text: &str| -> Result<ProxySetting, String> {
        let cfg = Config::parse(text, Path::new("agent.toml")).map_err(|e| format!("{e:#}"))?;
        Ok(cfg.tunnel_ids().into_iter().find(|(i, _)| *i == id).map_or_else(|| TunnelConfig::default().proxy(to), |(_, t)| t.proxy(to)))
    };
    let before = now(text)?;
    let (key, to_text) = to.key_value();
    let out = set_key(text, id, key, to_text)?;
    if now(&out)? != to {
        return Err("the change did not take".into());
    }
    Ok((out, before))
}

/// The same for the port of an extra.
fn edit_extra(text: &str, id: u64, profile: &str, port: NonZeroU16) -> Result<(String, Option<NonZeroU16>), String> {
    let now = |text: &str| -> Result<_, String> {
        let cfg = Config::parse(text, Path::new("agent.toml")).map_err(|e| format!("{e:#}"))?;
        Ok(cfg.tunnel_ids().into_iter().find(|(i, _)| *i == id).map(|(_, t)| t.extra_ports.clone()).unwrap_or_default())
    };
    let mut ports = now(text)?;
    let before = ports.insert(profile.into(), port);
    let all: toml_edit::InlineTable = ports.iter().map(|(p, n)| (p.as_str(), i64::from(n.get()))).collect();
    let out = set_key(text, id, "extra_ports", all)?;
    if now(&out)? != ports {
        return Err("the change did not take".into());
    }
    Ok((out, before))
}

/// Sets one key in the block of tunnel `id`, adding the block if needed, and
/// keeps comments and layout.
fn set_key(text: &str, id: u64, key: &str, to: impl Into<toml_edit::Value>) -> Result<String, String> {
    let to: toml_edit::Value = to.into();
    let mut doc: DocumentMut = text.parse().map_err(|e: toml_edit::TomlError| e.to_string())?;
    let list = doc
        .entry("tunnel")
        .or_insert_with(|| Item::ArrayOfTables(ArrayOfTables::new()))
        .as_array_of_tables_mut()
        .ok_or("the tunnels are not written as [[tunnel]] blocks")?;
    let at = list.iter().position(|t| t.get("id").and_then(Item::as_str).and_then(|s| s.trim().parse().ok()) == Some(id));
    match at.and_then(|i| list.get_mut(i)) {
        Some(t) => match t.get_mut(key).and_then(Item::as_value_mut) {
            // Keeps a comment after the value.
            Some(old) => {
                let decor = old.decor().clone();
                *old = to.decorated("", "");
                *old.decor_mut() = decor;
            }
            None => {
                t.insert(key, value(to));
            }
        },
        None => {
            let mut t = Table::new();
            t.insert("id", value(id.to_string()));
            t.insert(key, value(to));
            list.push(t);
        }
    }
    Ok(doc.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: Pin = Pin { tcp: 1, udp: 0 };
    use crate::config::{ProxyProtocol, UdpProxyProtocol};

    #[test]
    fn changes_one_port_and_keeps_the_rest() {
        let text = "# mine\nlog_level = \"info\"\n\n[[tunnel]]\nid = \"7\"\nlocal = \"192.168.1.5:25565\" # the NAS\nproxy_protocol = \"v2\"\n\n[[tunnel]]\nid = \"8\"\nlocal = \"127.0.0.1:7777\"\n";
        let Edited { text: out, target: t, .. } = edit(text, None, 7, 25570, PIN).unwrap();
        assert_eq!(t.to_string(), "192.168.1.5:25570", "the host stays");
        let want = text.replace("192.168.1.5:25565", "192.168.1.5:25570").replace("\"v2\"\n", "\"v2\"\ntcp_ports = 1\nudp_ports = 0\n");
        assert_eq!(out, want, "with the ports the host confirmed");
        let cfg = Config::parse(&out, Path::new("agent.toml")).unwrap();
        let locals = crate::tunnels::locals_from_config(&cfg);
        assert_eq!(locals[&7].pin, Some(PIN), "kept for the next start");
        assert_eq!(locals[&8].pin, None, "a block written by hand has none");
    }

    #[test]
    fn sets_the_proxy_protocol_and_keeps_the_rest() {
        let text = "[[tunnel]]\nid = \"7\"\nlocal = \"127.0.0.1:1\"\nproxy_protocol = \"v2\" # Paper\n";
        let (out, before) = edit_proxy(text, 7, ProxySetting::Tcp(ProxyProtocol::V1)).unwrap();
        assert_eq!(before, ProxySetting::Tcp(ProxyProtocol::V2));
        assert_eq!(out, text.replace("\"v2\"", "\"v1\""));
        let (out, before) = edit_proxy(text, 7, ProxySetting::Udp(UdpProxyProtocol::V2)).unwrap();
        assert_eq!(before, ProxySetting::Udp(UdpProxyProtocol::Off));
        assert_eq!(out, format!("{text}proxy_protocol_udp = \"v2\"\n"));
        let (out, _) = edit_proxy("", 9, ProxySetting::Tcp(ProxyProtocol::V2)).unwrap();
        assert!(out.contains("id = \"9\"\nproxy_protocol = \"v2\""), "no address is made up: {out}");
    }

    #[test]
    fn sets_the_port_of_an_extra_and_keeps_the_rest() {
        let port = |n| NonZeroU16::new(n).unwrap();
        let text = "[[tunnel]]\nid = \"7\"\nlocal = \"127.0.0.1:1\" # Paper\n";
        let (out, before) = edit_extra(text, 7, "simple-voice-chat", port(24455)).unwrap();
        assert_eq!((out.as_str(), before), (format!("{text}extra_ports = {{ simple-voice-chat = 24455 }}\n").as_str(), None));
        let (out, _) = edit_extra(&out, 7, "generic-udp", port(9987)).unwrap();
        let (out, before) = edit_extra(&out, 7, "simple-voice-chat", port(1)).unwrap();
        assert_eq!(before, Some(port(24455)));
        assert_eq!(out, format!("{text}extra_ports = {{ generic-udp = 9987, simple-voice-chat = 1 }}\n"));
        assert!(edit_extra("", 9, "generic-udp", port(5)).unwrap().0.contains("id = \"9\"\nextra_ports"));
    }

    #[test]
    fn adds_a_game_that_is_not_listed() {
        let text = "# mine\n[api]\nurl = \"http://127.0.0.1:1\"\n";
        let Edited { text: out, target: t, .. } = edit(text, None, 9, 30001, PIN).unwrap();
        assert_eq!(t.to_string(), "127.0.0.1:30001");
        assert!(out.starts_with(text), "{out}");
        assert!(out.contains("[[tunnel]]\nid = \"9\"\nlocal = \"127.0.0.1:30001\""), "{out}");
        // A block without `local`, and then a second change.
        let out = edit("[[tunnel]]\nid = \"9\"\n", None, 9, 1, PIN).unwrap().text;
        let out = edit(&out, None, 9, 2, PIN).unwrap().text;
        assert_eq!(out.matches("[[tunnel]]").count(), 1);
        assert!(out.contains("127.0.0.1:2"));
    }

    #[test]
    fn leaves_a_broken_file_alone() {
        let d = std::env::temp_dir().join(format!("overlobby-port-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let f = d.join("agent.toml");
        // No file and no folder yet: both are made.
        save(&f, None, None, 7, 25566, PIN).unwrap();
        assert!(std::fs::read_to_string(&f).unwrap().contains("127.0.0.1:25566"));
        std::fs::write(&f, "log_level = nonsense").unwrap();
        assert!(matches!(save(&f, None, None, 7, 25567, PIN), Err(SaveError::Broken(_))));
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "log_level = nonsense");
        let inline = "tunnel = [{ id = \"7\" }]\n";
        assert!(edit(inline, None, 7, 1, PIN).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    fn locals(cfg: &Config) -> Vec<(u64, &str)> {
        cfg.tunnel_ids().into_iter().map(|(i, t)| (i, t.local.as_deref().unwrap_or(""))).collect()
    }

    /// The Windows service: it can read its settings, not change them.
    #[cfg(unix)]
    #[test]
    fn a_read_only_settings_file_keeps_the_port_in_the_state_folder() {
        use std::os::unix::fs::PermissionsExt;
        if crate::platform::is_root() {
            return; // Root may write anywhere.
        }
        let d = std::env::temp_dir().join(format!("overlobby-port-saved-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (conf, state) = (d.join("conf"), d.join("state"));
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let (file, saved) = (conf.join("agent.toml"), state.join("ports.toml"));
        let text = "[[tunnel]]\nid = \"7\"\nlocal = \"192.168.1.5:25565\"\n";
        std::fs::write(&file, text).unwrap();
        let access = |m| std::fs::set_permissions(&conf, std::fs::Permissions::from_mode(m)).unwrap();
        let start = || {
            let mut cfg = Config::load(&file).unwrap();
            apply_saved(&saved, &mut cfg);
            cfg
        };
        assert_eq!(locals(&start()), [(7, "192.168.1.5:25565")], "nothing saved yet");

        access(0o555);
        assert!(matches!(save(&file, None, None, 7, 25566, PIN), Err(SaveError::Io(_))), "elsewhere it is refused");
        save(&file, Some(&saved), None, 7, 25566, PIN).unwrap();
        save(&file, Some(&saved), None, 7, 25567, PIN).unwrap();
        assert_eq!(save(&file, Some(&saved), None, 9, 7777, PIN).unwrap().to_string(), "127.0.0.1:7777");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        assert_eq!(locals(&start()), [(7, "192.168.1.5:25567"), (9, "127.0.0.1:7777")]);

        // PROXY protocol goes next to it, for a game listed or not.
        let proxies = |cfg: &Config| cfg.tunnels.iter().map(|t| (t.proxy_protocol, t.proxy_protocol_udp)).collect::<Vec<_>>();
        use {ProxyProtocol as P, UdpProxyProtocol as U};
        save_proxy(&file, Some(&saved), 7, ProxySetting::Tcp(P::V1)).unwrap();
        save_proxy(&file, Some(&saved), 7, ProxySetting::Tcp(P::V2)).unwrap();
        save_proxy(&file, Some(&saved), 9, ProxySetting::Udp(U::V2)).unwrap();
        assert_eq!(proxies(&start()), [(P::V2, U::Off), (P::Off, U::V2)]);
        assert_eq!(locals(&start()), [(7, "192.168.1.5:25567"), (9, "127.0.0.1:7777")], "the ports stay");
        save_proxy(&file, Some(&saved), 7, ProxySetting::Tcp(P::Off)).unwrap();
        save_proxy(&file, Some(&saved), 9, ProxySetting::Udp(U::Off)).unwrap();
        assert_eq!(proxies(&start()), [(P::Off, U::Off); 2]);

        // So does an extra port.
        let voice = |cfg: &Config| cfg.tunnels[0].extra_ports.clone().into_iter().map(|(p, n)| (p, n.get())).collect::<Vec<_>>();
        save_extra(&file, Some(&saved), 7, "simple-voice-chat", NonZeroU16::new(24455).unwrap()).unwrap();
        save_extra(&file, Some(&saved), 7, "simple-voice-chat", NonZeroU16::new(24456).unwrap()).unwrap();
        assert_eq!(voice(&start()), [("simple-voice-chat".to_string(), 24456)]);

        // What an administrator writes later wins.
        access(0o755);
        std::fs::write(&file, text.replace("25565", "4000")).unwrap();
        assert_eq!(locals(&start())[0], (7, "192.168.1.5:4000"));
        // So does a change that reaches the file, even back to the first port.
        save(&file, Some(&saved), None, 7, 25565, PIN).unwrap();
        assert_eq!(locals(&start())[0], (7, "192.168.1.5:25565"));

        std::fs::write(&saved, "tunnel = 3").unwrap();
        assert_eq!(locals(&start()), [(7, "192.168.1.5:25565")], "a broken file is ignored");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_new_port_is_on_the_game_host() {
        let host = Some("minecraft");
        let t = edit("", host, 9, 25566, PIN).unwrap().target;
        assert_eq!(t.to_string(), "minecraft:25566");
        // One that the file already names stays.
        let t = edit("[[tunnel]]\nid = \"9\"\nlocal = \"nas:1\"\n", host, 9, 25566, PIN).unwrap().target;
        assert_eq!(t.to_string(), "nas:25566");

        // A saved port without a host follows the variable.
        let f = std::env::temp_dir().join(format!("overlobby-port-host-{}", std::process::id()));
        let port = std::num::NonZeroU16::new(25566).unwrap();
        store_port(&f, 9, Some(SavedPort { id: "9".into(), port, instead_of: None, pin: PIN })).unwrap();
        for (host, want) in [(None, "127.0.0.1:25566"), (Some("minecraft"), "minecraft:25566")] {
            let mut cfg = Config { game_host: host.map(str::to_string), ..Config::default() };
            apply_saved(&f, &mut cfg);
            assert_eq!(cfg.tunnels[0].local.as_deref(), Some(want));
        }
        let _ = std::fs::remove_file(&f);
    }

    #[cfg(unix)]
    #[test]
    fn keeps_the_mode_and_follows_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("overlobby-port-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let real = d.join("real.toml");
        std::fs::write(&real, "").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o640)).unwrap();
        let link = d.join("agent.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        save(&link, None, None, 7, 25566, PIN).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(std::fs::read_to_string(&real).unwrap().contains("25566"));
        assert_eq!(std::fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o640);
        let _ = std::fs::remove_dir_all(&d);
    }
}
