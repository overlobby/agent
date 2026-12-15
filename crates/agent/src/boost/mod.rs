//! Boost routing: games on this computer reach servers hosted
//! with us by the fastest PoP, without the player doing anything.
//!
//! The PoP list names every address that players connect to. Those, and
//! nothing else, are routed into an adapter of ours. Each connection that
//! arrives there ends here and goes on, through an ordinary socket, to the
//! same port at the PoP that makes the shortest way to the host. All PoPs
//! serve a game on the same port of their pool, so for the PoP this is
//! a player like any other.
//!
//! Runs apart from the agent, in the system's account, because an adapter
//! needs that. They share files only: the agent writes the setting and the
//! PoP list, which is signed; this writes `status.json`.

//! A PoP may have one address for games, links and its public endpoint.
//! Then the agent's links and everybody's measuring
//! would end up in the adapter too, so those sockets go around it
//! ([`go_around`]), and what still arrives for a port of the PoP itself is
//! passed on as it is.

mod engine;
mod front;
mod live;
mod lookup;
mod pick;

pub use engine::{run, Options};
pub use live::History;

use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::paths::{write_atomic, Paths};
use crate::platform::{boost as os, RawSocket};

/// Our end of the adapter. Private, and unlikely to be in use at home. Who
/// would send from it is about to send into the adapter.
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 255, 79, 1);
/// Any address far away that is no PoP's: only its route is looked at.
const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// The interface that traffic to `to` would leave by without the adapter.
fn outside(to: Ipv4Addr) -> Option<u32> {
    match os::route(to) {
        Some((_, source)) if source == ADDRESS => os::route(ELSEWHERE).filter(|(_, s)| *s != ADDRESS).map(|(i, _)| i),
        r => r.map(|(i, _)| i),
    }
}

/// Makes `s` send by this interface whatever the routes say.
pub fn bind_outside<S: RawSocket>(s: &S, index: u32) -> std::io::Result<()> {
    if index == 0 {
        return Err(std::io::ErrorKind::NetworkUnreachable.into());
    }
    os::bind_interface(s, index)
}

/// Keeps what `s` sends to the PoP address `to` out of the adapter. For a
/// socket that lives on, again before each use: networks change.
pub fn go_around<S: RawSocket>(s: &S, to: Ipv4Addr) {
    let r = match os::route(to) {
        Some((_, source)) if source == ADDRESS => bind_outside(s, outside(to).unwrap_or(0)),
        _ => os::bind_interface(s, 0),
    };
    if let Err(e) = r {
        tracing::debug!("cannot go around the boost adapter: {e}");
    }
}

const SETTING_MAX: u64 = 4096;
/// Some kilobytes while a game is open.
const STATUS_MAX: u64 = 256 << 10;

/// What the user chose, in `boost.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    pub on: bool,
    /// The PoP to enter at; `None`: the best one for each game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<u16>,
}

/// Reads a small file that another account may have written.
fn read_small(path: &Path, max: u64) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut s = String::new();
    f.take(max).read_to_string(&mut s).ok()?;
    Some(s)
}

/// What the user wants: on, with the location left to us, unless they said
/// otherwise.
pub fn wanted(paths: &Paths) -> Setting {
    let said = read_small(&paths.boost_setting(), SETTING_MAX).and_then(|t| toml::from_str(&t).ok());
    said.unwrap_or(Setting { on: true, location: None })
}

pub fn set_wanted(paths: &Paths, s: Setting) -> std::io::Result<()> {
    let text = toml::to_string(&s).map_err(std::io::Error::other)?;
    write_atomic(&paths.boost_setting(), text.as_bytes(), 0o600)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Off,
    /// No PoP list yet.
    Waiting,
    On,
    /// The adapter could not be made; tried again by itself.
    Failed,
}

/// A location of ours, seen from this computer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Place {
    /// The PoP's id, to choose it by. 0: written by an older version.
    #[serde(default)]
    pub id: u16,
    pub name: String,
    /// `None`: it did not answer the last time.
    pub ping_ms: Option<u32>,
}

/// The way of the latest connection that is still open.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Way {
    /// The location the game chose, where it would enter without us.
    pub usual: Option<String>,
    /// The location the host is connected to.
    pub home: Option<String>,
    /// From where it enters to `home`; 0: they are the same.
    pub between_ms: Option<f64>,
    /// From `home` to the host.
    pub host_ms: Option<f64>,
    /// From this computer to where it enters, and what games send.
    pub history: History,
}

/// What `status.json` says.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    #[serde(default)]
    pub error: Option<String>,
    /// The latest connection that is still open: where it enters.
    #[serde(default)]
    pub location: Option<String>,
    /// Round trip it saves; `None`: not known.
    #[serde(default)]
    pub saved_ms: Option<u32>,
    #[serde(default)]
    pub way: Option<Way>,
    /// Where games can enter, as last measured. Empty while it is not on.
    #[serde(default)]
    pub places: Vec<Place>,
}

impl Status {
    const FILE: &str = "status.json";

    /// `None`: boost routing has not run on this computer.
    pub fn read(paths: &Paths) -> Option<Self> {
        serde_json::from_str(&read_small(&paths.boost().join(Self::FILE), STATUS_MAX)?).ok()
    }

    fn write(&self, paths: &Paths) -> std::io::Result<()> {
        let text = serde_json::to_vec(self)?;
        write_atomic(&paths.boost().join(Self::FILE), &text, 0o644)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_unless_switched_off() {
        let d = std::env::temp_dir().join(format!("overlobby-boost-{}", std::process::id()));
        let p = Paths::with(Some(&d.join("agent.toml")), Some(&d.join("state")), Some(&d.join("run")));
        std::fs::create_dir_all(&p.state).unwrap();
        std::fs::create_dir_all(p.boost()).unwrap();
        let default = Setting { on: true, location: None };
        assert_eq!(wanted(&p), default);
        for s in [Setting { on: false, location: Some(5) }, Setting { on: true, location: Some(5) }, default] {
            set_wanted(&p, s).unwrap();
            assert_eq!(wanted(&p), s);
        }
        std::fs::write(p.boost_setting(), "on = false\n").unwrap();
        assert_eq!(wanted(&p), Setting { on: false, location: None });
        std::fs::write(p.boost_setting(), "nonsense").unwrap();
        assert_eq!(wanted(&p), default);

        assert_eq!(Status::read(&p), None);
        let s = Status { state: State::On, location: Some("Frankfurt".into()), saved_ms: Some(23), ..Status::default() };
        s.write(&p).unwrap();
        assert_eq!(Status::read(&p), Some(s));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
