//! The games this version knows (`/local/v1/games`), and which of them look
//! like they run on this computer: something listens on the game's usual
//! port. Only port numbers are read, never which program it is. With
//! `$OVERLOBBY_GAME_HOST` elsewhere that is unknown.

use serde::Serialize;

use crate::platform::{listening_ports, Listening};

#[derive(Debug, Serialize)]
pub struct GamesV1 {
    pub games: Vec<KnownGame>,
    /// The website page that adds a server; `null` before setup or when the
    /// account was linked by an older version.
    pub add_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct KnownGame {
    /// The profile id, as in `game.profile` of `/local/v1/servers`.
    pub profile: String,
    pub name: String,
    /// The game's usual port; `null` for the generic profiles.
    pub port: Option<u16>,
    /// "tcp" or "udp".
    pub protocol: &'static str,
    /// Something listens on that port. `null`: no usual port, another game
    /// uses the same one, or unknown.
    pub running: Option<bool>,
}

fn known(open: Option<&[Listening]>) -> Vec<KnownGame> {
    let profiles = overlobby_profiles::builtin().profiles();
    // What each game listens on at its usual port: TCP, UDP or both.
    let usual: Vec<Vec<Listening>> = profiles
        .iter()
        .map(|p| {
            let first = p.ports.first().map_or(0, |m| m.port);
            p.required_ports()
                .filter(|q| q.port != 0 && q.port == first)
                .map(|q| Listening {
                    tcp: q.transport == overlobby_profiles::Transport::Tcp,
                    port: q.port,
                })
                .collect()
        })
        .collect();
    profiles
        .iter()
        .zip(&usual)
        // One that is only an extra port of a game is not added by itself.
        .filter(|(p, _)| p.extra_of.is_empty())
        .filter_map(|(p, ports)| {
            let main = p.ports.first()?;
            let tcp = main.transport == overlobby_profiles::Transport::Tcp;
            let port = (main.port != 0).then_some(main.port);
            Some(KnownGame {
                profile: p.id.clone(),
                name: p.name.clone(),
                port,
                protocol: if tcp { "tcp" } else { "udp" },
                running: port.zip(open).and_then(|_| running(ports, &usual, open?)),
            })
        })
        .collect()
}

/// Whether the game that uses `ports` runs here. Many games share a port
/// (27015 above all): `None` when another one fits as well, and no when
/// another one fits better (TCP and UDP both open, and this uses only one).
fn running(ports: &[Listening], usual: &[Vec<Listening>], open: &[Listening]) -> Option<bool> {
    let all_in = |a: &[Listening], b: &[Listening]| a.iter().all(|p| b.contains(p));
    if !all_in(ports, open) {
        return Some(false);
    }
    let rivals = || usual.iter().filter(|u| all_in(ports, u) && all_in(u, open));
    if rivals().any(|u| u.len() > ports.len()) {
        return Some(false);
    }
    // This game is one of them.
    (rivals().count() == 1).then_some(true)
}

/// The mods that run on their usual port here and can be an extra port of one
/// of `games` (profile ids): each listens on every port its profile has.
pub fn addons(games: &[String], open: &[Listening]) -> Vec<&'static str> {
    overlobby_profiles::builtin()
        .profiles()
        .iter()
        .filter(|p| p.extra_of.iter().any(|g| games.contains(g)))
        .filter(|p| {
            p.ports.iter().all(|q| {
                open.contains(&Listening {
                    tcp: q.transport == overlobby_profiles::Transport::Tcp,
                    port: q.port,
                })
            })
        })
        .map(|p| p.id.as_str())
        .collect()
}

pub fn games(website: Option<String>, game_host: Option<&str>) -> GamesV1 {
    let here = game_host.is_none_or(|h| h == "localhost" || h.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_loopback()));
    GamesV1 {
        games: known(here.then(listening_ports).flatten().as_deref()),
        add_url: website.map(|w| format!("{w}/tunnels/new")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_game_runs_when_its_port_and_protocol_are_open() {
        let open = [
            Listening {
                tcp: true,
                port: 25565,
            },
            Listening {
                tcp: true,
                port: 19133,
            },
        ];
        let g = known(Some(&open));
        let get = |id: &str| g.iter().find(|g| g.profile == id).unwrap();
        assert_eq!(get("minecraft-java").running, Some(true));
        assert_eq!(get("minecraft-bedrock").running, Some(false));
        assert_eq!(
            (get("generic-udp").port, get("generic-udp").running),
            (None, None)
        );
        assert!(known(None).iter().all(|g| g.running.is_none()));
        assert!(!g.iter().any(|g| g.profile == "simple-voice-chat"), "goes with a game");
    }

    #[test]
    fn a_mod_is_found_next_to_its_game() {
        let games = |g: &str| vec!["valheim".to_owned(), g.to_owned()];
        let open = |tcp| [Listening { tcp, port: 24454 }];
        assert_eq!(addons(&games("minecraft-java"), &open(false)), ["simple-voice-chat"]);
        assert!(addons(&games("minecraft-java"), &open(true)).is_empty(), "another protocol");
        assert!(addons(&games("minecraft-bedrock"), &open(false)).is_empty(), "not its game");
        assert!(addons(&games("minecraft-java"), &[]).is_empty());
    }

    #[test]
    fn this_computers_ports_say_nothing_about_another_host() {
        let unknown = |h| games(None, h).games.iter().all(|g| g.running.is_none());
        assert!(unknown(Some("minecraft")) && unknown(Some("192.168.1.20")));
        assert!(!unknown(None) && !unknown(Some("127.0.0.1")));
    }

    #[test]
    fn games_that_share_a_port_are_told_apart_or_left_open() {
        let on = |open: &[(bool, u16)], id: &str| {
            let open: Vec<_> = open.iter().map(|&(tcp, port)| Listening { tcp, port }).collect();
            known(Some(&open)).into_iter().find(|g| g.profile == id).unwrap().running
        };
        // On 7777 Terraria has TCP, SCP: Secret Laboratory UDP, and
        // Satisfactory both.
        assert_eq!(on(&[(true, 7777)], "terraria"), Some(true));
        assert_eq!(on(&[(true, 7777)], "satisfactory"), Some(false));
        let both = [(true, 7777), (false, 7777)];
        assert_eq!(on(&both, "terraria"), Some(false));
        assert_eq!(on(&both, "satisfactory"), Some(true));
        assert_eq!(on(&both, "scp-secret-laboratory"), Some(false));
        assert_eq!(on(&[(false, 27015)], "garrys-mod"), None);
        assert_eq!(on(&[(false, 2456)], "valheim"), Some(true));
    }

    #[test]
    fn sees_real_sockets() {
        let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let t6 = std::net::TcpListener::bind("[::1]:0").ok();
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let open = listening_ports().unwrap();
        assert!(open.contains(&Listening {
            tcp: true,
            port: t.local_addr().unwrap().port()
        }));
        assert!(open.contains(&Listening {
            tcp: false,
            port: u.local_addr().unwrap().port()
        }));
        if let Some(t6) = t6 {
            assert!(open.contains(&Listening {
                tcp: true,
                port: t6.local_addr().unwrap().port()
            }));
        }
    }
}
