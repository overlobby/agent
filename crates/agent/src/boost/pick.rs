//! Which PoP a connection should enter at. Pure. The score
//! is the one a game's share page shows: player to PoP, PoP to
//! the one holding the host's link, and that one to the host.

use std::collections::HashMap;

use serde_json::Value;

/// A difference smaller than this is measuring noise, and no reason to leave
/// the PoP the game chose.
const MIN_GAIN_MS: f64 = 5.0;

#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub pop: u16,
    pub active: bool,
    pub rtt_ms: Option<f64>,
}

/// What a PoP says about the host behind an endpoint.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Host {
    pub mesh: bool,
    pub links: Vec<Link>,
    /// Round trips from the answering PoP to others.
    pub pop_rtt: HashMap<u16, f64>,
}

impl Host {
    /// The PoP that carries the host's traffic.
    pub fn home(&self) -> Option<&Link> {
        self.links.iter().find(|l| l.active).or(self.links.first())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Host(Host),
    /// Many games share this port; their hostname tells them apart.
    Shared,
    /// No such game, or its host is away.
    Nobody,
}

/// Reads `/v1/endpoint/...` and `/v1/status/...` answers.
pub fn parse(body: &[u8]) -> Option<Answer> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let ms = |v: &Value| v.as_f64().filter(|m| m.is_finite() && *m >= 0.0);
    match v.get("state")?.as_str()? {
        "shared" => Some(Answer::Shared),
        "online" => Some(Answer::Host(Host {
            mesh: v.get("mesh")?.as_bool()?,
            links: v
                .get("links")?
                .as_array()?
                .iter()
                .filter_map(|l| {
                    Some(Link {
                        pop: l.get("pop_id")?.as_u64()?.try_into().ok()?,
                        active: l.get("role")?.as_str()? == "active",
                        rtt_ms: l.get("agent_rtt_ms").and_then(ms),
                    })
                })
                .collect(),
            pop_rtt: v
                .get("pop_rtt_ms")?
                .as_object()?
                .iter()
                .filter_map(|(k, r)| Some((k.parse().ok()?, ms(r)?)))
                .collect(),
        })),
        _ => Some(Answer::Nobody),
    }
}

/// A PoP that could be entered at: it takes players for the tunnel's pool.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    pub pop: u16,
    pub site: &'a str,
    /// Measured from this computer, loss included; `None`: no answer.
    pub rtt_ms: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Choice {
    pub pop: u16,
    /// Round trip saved against the PoP the game chose, when both are known.
    /// Below 0 where the player's own choice is the longer way.
    pub saved_ms: Option<f64>,
}

fn between(pop: u16, home: u16, to_home: &HashMap<u16, f64>) -> Option<f64> {
    if pop == home { Some(0.0) } else { to_home.get(&pop).copied() }
}

/// Mesh off: the link that carries what enters at `pop`, which it holds
/// itself or a neighbour in its site.
fn link_at<'a>(places: &[Place], pop: u16, host: &'a Host) -> Option<&'a Link> {
    let site_of = |id| places.iter().find(|p| p.pop == id).map_or("", |p| p.site);
    let site = site_of(pop);
    let holds = |l: &&Link| !site.is_empty() && site_of(l.pop) == site;
    host.links.iter().find(|l| l.pop == pop).or(host.links.iter().find(holds))
}

/// How a connection goes on from the PoP it entered at.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Onward {
    /// The PoP with the host's link.
    pub home: Option<u16>,
    pub between_ms: Option<f64>,
    /// From `home` to the host.
    pub host_ms: Option<f64>,
}

pub fn onward(places: &[Place], pop: u16, host: &Host, to_home: &HashMap<u16, f64>) -> Onward {
    let link = if host.mesh { host.home() } else { link_at(places, pop, host) };
    let Some(link) = link else { return Onward::default() };
    // Neighbours in a site are next to each other.
    let between_ms = if host.mesh { between(pop, link.pop, to_home) } else { Some(0.0) };
    Onward { home: Some(link.pop), between_ms, host_ms: link.rtt_ms }
}

/// Where to enter, for a game that chose `from`: at `wanted`, the player's own
/// choice, while it answers and may carry the game, else at the best place.
/// `to_home`: round trips between PoPs and the host's home PoP.
pub fn choose(places: &[Place], from: u16, wanted: Option<u16>, host: &Host, to_home: &HashMap<u16, f64>) -> Choice {
    let stay = Choice { pop: from, saved_ms: None };
    let Some(home) = host.home() else { return stay };
    let blind = !host.mesh && host.links.iter().any(|l| l.rtt_ms.is_none());
    let score = |p: &Place| -> Option<f64> {
        let mine = p.rtt_ms?;
        if host.mesh {
            return Some(mine + between(p.pop, home.pop, to_home)?);
        }
        let link = link_at(places, p.pop, host)?;
        Some(if blind { mine } else { mine + link.rtt_ms.unwrap_or(0.0) })
    };
    let usable = |p: &&Place| Some(p.pop) == wanted && p.rtt_ms.is_some() && (host.mesh || link_at(places, p.pop, host).is_some());
    if let Some(p) = places.iter().find(usable) {
        let now = places.iter().find(|p| p.pop == from).and_then(score);
        return Choice { pop: p.pop, saved_ms: now.zip(score(p)).map(|(now, ms)| now - ms) };
    }
    let best = places
        .iter()
        .filter_map(|p| Some((p.pop, score(p)?)))
        .min_by(|a, b| a.1.total_cmp(&b.1).then(a.0.cmp(&b.0)));
    let Some((pop, ms)) = best else { return stay };
    match places.iter().find(|p| p.pop == from).map(|p| (p.rtt_ms, score(p))) {
        // It works, and is as good.
        Some((_, Some(now))) if now - ms < MIN_GAIN_MS => Choice { pop: from, saved_ms: Some(0.0) },
        Some((_, Some(now))) => Choice { pop, saved_ms: Some(now - ms) },
        // It answers, but how far it is from the host is not known.
        Some((Some(_), None)) if host.mesh => stay,
        // It does not answer, or may not carry this game.
        _ => Choice { pop, saved_ms: None },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(pop: u16, rtt: f64) -> Place<'static> {
        Place { pop, site: "", rtt_ms: Some(rtt) }
    }

    fn host(mesh: bool, links: &[(u16, Option<f64>)]) -> Host {
        let links = links.iter().enumerate().map(|(i, (pop, rtt_ms))| Link { pop: *pop, active: i == 0, rtt_ms: *rtt_ms }).collect();
        Host { mesh, links, pop_rtt: HashMap::new() }
    }

    #[test]
    fn the_whole_way_counts_not_the_nearest_pop() {
        let places = [place(1, 10.0), place(2, 20.0), place(3, 90.0)];
        // 1 is near the player but far from the host at 3.
        let to_home = HashMap::from([(1, 150.0), (2, 80.0)]);
        let c = choose(&places, 1, None, &host(true, &[(3, Some(5.0))]), &to_home);
        assert_eq!(c, Choice { pop: 3, saved_ms: Some(70.0) });
    }

    #[test]
    fn the_rest_of_the_way() {
        let mut places = [place(1, 10.0), place(2, 20.0), place(3, 90.0)];
        let to_home = HashMap::from([(1, 150.0)]);
        let h = host(true, &[(3, Some(5.0))]);
        let way = |pop, h: &Host, places: &[Place]| {
            let o = onward(places, pop, h, &to_home);
            (o.home, o.between_ms, o.host_ms)
        };
        assert_eq!(way(1, &h, &places), (Some(3), Some(150.0), Some(5.0)));
        assert_eq!(way(3, &h, &places), (Some(3), Some(0.0), Some(5.0)));
        assert_eq!(way(2, &h, &places), (Some(3), None, Some(5.0)));
        // Mesh off: by the link the PoP has itself, or its neighbour's.
        let h = host(false, &[(3, Some(5.0)), (2, Some(7.0))]);
        assert_eq!(way(2, &h, &places), (Some(2), Some(0.0), Some(7.0)));
        assert_eq!(way(1, &h, &places), (None, None, None));
        (places[0].site, places[2].site) = ("lon", "lon");
        assert_eq!(way(1, &h, &places), (Some(3), Some(0.0), Some(5.0)));
    }

    #[test]
    fn a_small_gain_changes_nothing() {
        let places = [place(1, 12.0), place(2, 8.0)];
        let c = choose(&places, 1, None, &host(true, &[(1, None)]), &HashMap::from([(2, 1.0)]));
        assert_eq!(c, Choice { pop: 1, saved_ms: Some(0.0) });
    }

    #[test]
    fn unknown_legs_never_win() {
        let places = [place(1, 50.0), place(2, 1.0)];
        assert_eq!(choose(&places, 1, None, &host(true, &[(1, None)]), &HashMap::new()).pop, 1);
        // Nothing known about the PoP in use but its own ping: stay.
        assert_eq!(choose(&places, 2, None, &host(true, &[(1, None)]), &HashMap::new()), Choice { pop: 2, saved_ms: None });
        assert_eq!(choose(&places, 2, None, &Host::default(), &HashMap::new()).pop, 2);
    }

    #[test]
    fn a_silent_pop_is_left() {
        let places = [Place { pop: 1, site: "", rtt_ms: None }, place(2, 30.0)];
        let c = choose(&places, 1, None, &host(true, &[(2, None)]), &HashMap::new());
        assert_eq!(c, Choice { pop: 2, saved_ms: None });
    }

    #[test]
    fn without_mesh_only_link_holders_and_their_site() {
        let mut places = [place(1, 1.0), place(2, 40.0), place(3, 60.0), place(4, 20.0)];
        let h = host(false, &[(3, Some(5.0)), (2, Some(5.0))]);
        assert_eq!(choose(&places, 3, None, &h, &HashMap::new()), Choice { pop: 2, saved_ms: Some(20.0) });
        // 1 may not carry the game at all.
        assert_eq!(choose(&places, 1, None, &h, &HashMap::new()), Choice { pop: 2, saved_ms: None });
        places[1].site = "lon";
        places[3].site = "lon";
        assert_eq!(choose(&places, 3, None, &h, &HashMap::new()).pop, 4);
    }

    #[test]
    fn the_players_choice_wins_while_it_works() {
        let mut places = [place(1, 10.0), place(2, 20.0), place(3, 90.0)];
        let to_home = HashMap::from([(1, 80.0), (3, 85.0)]);
        let h = host(true, &[(2, Some(5.0))]);
        let pick = |places: &[Place], wanted, h: &Host| choose(places, 1, wanted, h, &to_home);
        assert_eq!(pick(&places, None, &h).pop, 2);
        assert_eq!(pick(&places, Some(3), &h), Choice { pop: 3, saved_ms: Some(-85.0) });
        assert_eq!(pick(&places, Some(1), &h), Choice { pop: 1, saved_ms: Some(0.0) });
        // Not in the list any more, or silent: the best one.
        assert_eq!(pick(&places, Some(9), &h).pop, 2);
        places[2].rtt_ms = None;
        assert_eq!(pick(&places, Some(3), &h).pop, 2);
        // Mesh off: only where the host's link is.
        places[2].rtt_ms = Some(90.0);
        let h = host(false, &[(2, Some(5.0))]);
        assert_eq!(pick(&places, Some(3), &h).pop, 2);
        let h = host(false, &[(2, Some(5.0)), (3, Some(5.0))]);
        assert_eq!(pick(&places, Some(3), &h).pop, 3);
    }

    #[test]
    fn answers() {
        let on = br#"{"state":"online","pop_id":1,"mesh":true,"links":[{"pop_id":2,"role":"active","agent_rtt_ms":12},{"pop_id":3,"role":"standby","agent_rtt_ms":null}],"pop_rtt_ms":{"2":7.5}}"#;
        let Some(Answer::Host(h)) = parse(on) else { panic!() };
        assert_eq!(h.home().unwrap(), &Link { pop: 2, active: true, rtt_ms: Some(12.0) });
        assert_eq!(h.pop_rtt[&2], 7.5);
        assert_eq!(parse(br#"{"state":"shared"}"#), Some(Answer::Shared));
        assert_eq!(parse(br#"{"state":"not_found"}"#), Some(Answer::Nobody));
        assert_eq!(parse(b"<html>"), None);
        assert_eq!(parse(br#"{"state":"online"}"#), None);
    }
}
