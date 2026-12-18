//! The PoP list: Ed25519-signed by
//! the operator, verified against pinned keys, never accepted with a serial
//! at or below the cached one, cached with its signature, and refreshed from
//! any PoP's `GET /v1/poplist` or a mirror so the control plane is not
//! needed. While no PoP can be reached it comes from [`FALLBACK_URL`], so an
//! agent whose PoPs all moved finds the new ones by itself. Unsigned JSON only with `--insecure-pop-list`.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

use anyhow::{anyhow, bail, Context};
use overlobby_proto::keys::PublicKey;
use overlobby_proto::poplist::{PopEntry, PopList, PopListError, PopListVerifyingKey, PopState, SignedPopList};
use serde::{Deserialize, Serialize};

use crate::link::PopTarget;
use crate::linkmgr::Candidate;
use crate::paths::{write_atomic, Paths};
use crate::time::Ms;

pub const MAX_FILE: u64 = 4 << 20;

/// Our keys. Development networks add theirs with
/// `[poplist] trusted_keys` or `--pop-list-key`.
pub const BUILTIN_KEYS: &[&str] = &["KEkiS9ZBrSj0Z1XMpts6LoQtheQ1YS1ol1e0IqBFZbw="];

/// The list a fresh install starts with; it then fetches newer ones from the
/// PoPs. A copy of the list published last; the release build checks that.
const BUILTIN_LIST: &[u8] = include_bytes!("../assets/poplist.signed");

/// The newest list, away from the PoPs. Programs out there ask it for years:
/// it must stay where it is.
pub const FALLBACK_URL: &str = "https://dl.overlobby.com/poplist.signed";

const LOST_FIRST_GAP_MS: Ms = 2 * 60_000;
const LOST_LAST_GAP_MS: Ms = 30 * 60_000;

/// When to ask for a list elsewhere while no PoP can be reached: at once,
/// then after 2 minutes, 4, 8, up to every 30.
#[derive(Debug, Default)]
pub struct WhileLost {
    /// The next time, and the wait after it. `None`: a PoP can be reached.
    next: Option<(Ms, Ms)>,
}

impl WhileLost {
    pub fn due(&mut self, now: Ms, lost: bool) -> bool {
        if !lost {
            self.next = None;
            return false;
        }
        let (at, gap) = self.next.unwrap_or((now, LOST_FIRST_GAP_MS));
        if now < at {
            return false;
        }
        self.next = Some((now + gap, (gap * 2).min(LOST_LAST_GAP_MS)));
        true
    }
}

/// Where to ask while no PoP can be reached: mirrors, then ours, which a
/// network with keys of its own has no use for.
pub fn lost_urls(trusted: &[PopListVerifyingKey], mirrors: &[String]) -> Vec<String> {
    let ours = (trusted.len() == BUILTIN_KEYS.len()).then(|| FALLBACK_URL.to_owned());
    mirrors.iter().cloned().chain(ours).collect()
}

/// `None` on a network with keys of its own: our PoPs are not part of it.
pub fn builtin(trusted: &[PopListVerifyingKey]) -> Option<Loaded> {
    if trusted.len() != BUILTIN_KEYS.len() {
        return None;
    }
    parse(BUILTIN_LIST, "the built-in PoP list", trusted, false)
        .inspect_err(|e| tracing::error!("{e:#}"))
        .ok()
}

#[derive(Clone, Debug)]
pub struct Loaded {
    pub list: PopList,
    /// The signed form, when the list was signed (cached and re-verified).
    pub signed: Option<SignedPopList>,
    /// Ports per PoP id from an unsigned list; signed lists use 7844.
    pub ports: HashMap<u16, u16>,
    pub source: String,
}

impl Loaded {
    pub fn candidates(&self) -> Vec<Candidate> {
        candidates(&self.list, &self.ports)
    }
}

pub fn candidates(list: &PopList, ports: &HashMap<u16, u16>) -> Vec<Candidate> {
    list.pops
        .iter()
        .filter(|p| p.state.accepts_new_links() && p.id != 0)
        .filter_map(|p| {
            let addr = *p.agent_addrs_v4.first()?;
            let port = ports.get(&p.id).copied().unwrap_or(overlobby_proto::EDGE_PORT);
            Some(Candidate {
                target: PopTarget {
                    id: Some(p.id),
                    addr: SocketAddrV4::new(addr, port),
                    key: p.static_key,
                    name: p.name.clone(),
                },
                site: p.site.clone(),
                score: None,
            })
        })
        .collect()
}

pub fn trusted_keys(extra: &[String]) -> anyhow::Result<Vec<PopListVerifyingKey>> {
    let mut keys = Vec::new();
    for k in BUILTIN_KEYS.iter().copied().chain(extra.iter().map(String::as_str)) {
        let k = k.trim();
        keys.push(PopListVerifyingKey::from_base64(k).map_err(|_| anyhow!("PoP list key `{k}` is not a base64 Ed25519 public key"))?);
    }
    Ok(keys)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsignedFile {
    serial: u64,
    pops: Vec<UnsignedPop>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnsignedPop {
    id: u16,
    #[serde(default)]
    name: String,
    addr: Ipv4Addr,
    #[serde(default)]
    port: Option<u16>,
    key: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    region: String,
    #[serde(default)]
    site: String,
}

fn parse_unsigned(bytes: &[u8], source: &str) -> anyhow::Result<Loaded> {
    let f: UnsignedFile = serde_json::from_slice(bytes).with_context(|| format!("{source}: not a valid PoP list JSON file"))?;
    if f.pops.len() > 1024 {
        bail!("{source}: too many PoPs");
    }
    let mut pops = Vec::new();
    let mut ports = HashMap::new();
    for p in f.pops {
        if p.id == 0 || p.id > 32_767 {
            bail!("{source}: PoP id {} is out of range (1-32767)", p.id);
        }
        let static_key = PublicKey::from_base64(&p.key).map_err(|_| anyhow!("{source}: PoP {} key is not base64 of 32 bytes", p.id))?;
        let state = match p.state.as_deref() {
            None | Some("active") => PopState::Active,
            Some("draining") => PopState::Draining,
            Some("retired") => PopState::Retired,
            Some(o) => bail!("{source}: PoP {} has unknown state {o:?}", p.id),
        };
        if let Some(port) = p.port.filter(|p| *p != 0) {
            ports.insert(p.id, port);
        }
        pops.push(PopEntry {
            id: p.id,
            state,
            static_key,
            name: p.name.chars().take(64).collect(),
            region: p.region.chars().take(64).collect(),
            https_host: String::new(),
            agent_addrs_v4: vec![p.addr],
            agent_addrs_v6: vec![],
            pool_addrs: vec![],
            site: p.site,
        });
    }
    Ok(Loaded {
        list: PopList {
            serial: f.serial,
            issued_at: 0,
            pops,
            extensions: Default::default(),
        },
        signed: None,
        ports,
        source: source.into(),
    })
}

/// Decodes the signed form: raw binary (as `/v1/poplist` serves it) or
/// base64 text.
pub fn decode_signed(bytes: &[u8]) -> Result<SignedPopList, PopListError> {
    if bytes.starts_with(&overlobby_proto::poplist::MAGIC) {
        return SignedPopList::from_bytes(bytes);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| PopListError::BadSignature)?;
    SignedPopList::from_base64(text.trim())
}

/// Parses a PoP list file's bytes. `min_serial` is the cached serial; a
/// signed list must be strictly newer, except when it is the very same list.
pub fn parse(bytes: &[u8], source: &str, trusted: &[PopListVerifyingKey], insecure: bool) -> anyhow::Result<Loaded> {
    let first = bytes.iter().find(|b| !b.is_ascii_whitespace());
    if first == Some(&b'{') {
        if !insecure {
            bail!("{source} is an unsigned PoP list. It is accepted only for testing, with --insecure-pop-list");
        }
        return parse_unsigned(bytes, source);
    }
    if trusted.is_empty() {
        bail!("{source} is a signed PoP list but no PoP list key is configured. Add one with --pop-list-key or [poplist] trusted_keys");
    }
    let signed = decode_signed(bytes).map_err(|e| anyhow!("{source}: {e}"))?;
    let list = signed.verify(trusted).map_err(|e| anyhow!("{source}: {e}"))?;
    Ok(Loaded {
        list,
        signed: Some(signed),
        ports: HashMap::new(),
        source: source.into(),
    })
}

pub fn read_file(path: &Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    // The settings name it, so it may be a link; it may still grow meanwhile.
    let f = std::fs::File::open(path).with_context(|| format!("cannot read PoP list {}", path.display()))?;
    let mut bytes = Vec::new();
    f.take(MAX_FILE + 1).read_to_end(&mut bytes).with_context(|| format!("cannot read PoP list {}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE {
        bail!("PoP list {} is too large", path.display());
    }
    Ok(bytes)
}

#[derive(Serialize, Deserialize)]
struct CacheFile {
    serial: u64,
    fetched_at: u64,
    signed: String,
}

/// Loads `pops.toml`, re-verifying the signature.
pub fn load_cache(paths: &Paths, trusted: &[PopListVerifyingKey]) -> Option<(Loaded, u64)> {
    // Boost routing's service reads it too, with more rights than the agent
    // that writes it.
    let text = String::from_utf8(crate::update::read_bounded(&paths.pops(), MAX_FILE)?).ok()?;
    let c: CacheFile = toml::from_str(&text).ok()?;
    let signed = SignedPopList::from_base64(&c.signed).ok()?;
    match signed.verify(trusted) {
        Ok(list) => Some((
            Loaded {
                list,
                signed: Some(signed),
                ports: HashMap::new(),
                source: paths.pops().display().to_string(),
            },
            c.fetched_at,
        )),
        Err(e) => {
            tracing::warn!("ignoring cached PoP list {}: {e}", paths.pops().display());
            None
        }
    }
}

pub fn store_cache(paths: &Paths, loaded: &Loaded, now_secs: u64) -> anyhow::Result<()> {
    let Some(signed) = &loaded.signed else {
        return Ok(());
    };
    crate::paths::ensure_private_dir(&paths.state)?;
    let c = CacheFile {
        serial: loaded.list.serial,
        fetched_at: now_secs,
        signed: signed.to_base64(),
    };
    write_atomic(&paths.pops(), toml::to_string(&c)?.as_bytes(), 0o644)?;
    Ok(())
}

/// Checks a downloaded list against the current serial (rollback rule).
pub fn accept_update(bytes: &[u8], source: &str, trusted: &[PopListVerifyingKey], current: u64) -> anyhow::Result<Loaded> {
    let signed = decode_signed(bytes).map_err(|e| anyhow!("{source}: {e}"))?;
    let list = signed.verify_newer(trusted, Some(current)).map_err(|e| anyhow!("{source}: {e}"))?;
    Ok(Loaded {
        list,
        signed: Some(signed),
        ports: HashMap::new(),
        source: source.into(),
    })
}

/// URLs a newer list can be fetched from: mirrors first, then each PoP.
pub fn refresh_urls(list: &PopList, mirrors: &[String]) -> Vec<String> {
    let mut urls: Vec<String> = mirrors.to_vec();
    for p in &list.pops {
        let h = p.https_host.trim();
        // With the port, if it has one.
        if !h.is_empty() && h.len() <= 260 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)) {
            urls.push(format!("https://{h}/v1/poplist"));
        }
    }
    urls
}

/// Tries each URL until one gives a newer valid list. `Ok(None)` when every
/// source answered with the same or an older list.
pub fn refresh(http: &dyn crate::api::Http, urls: &[String], trusted: &[PopListVerifyingKey], current: u64) -> anyhow::Result<Option<Loaded>> {
    let mut last_err = None;
    for url in urls {
        match http.get(url, None) {
            Ok(r) if r.status == 200 => match accept_update(&r.body, url, trusted, current) {
                Ok(l) => return Ok(Some(l)),
                Err(e) if e.to_string().contains("not newer") => continue,
                Err(e) => last_err = Some(e),
            },
            Ok(r) => last_err = Some(anyhow!("{url}: HTTP {}", r.status)),
            Err(e) => last_err = Some(anyhow!("{url}: {e}")),
        }
    }
    match last_err {
        Some(e) if !urls.is_empty() => Err(e),
        _ => Ok(None),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use overlobby_proto::control::PoolAddress;
    use overlobby_proto::poplist::PopListSigningKey;

    pub fn list(serial: u64) -> PopList {
        PopList {
            serial,
            issued_at: 1,
            pops: vec![
                PopEntry {
                    id: 1,
                    state: PopState::Active,
                    static_key: PublicKey::from_bytes([1; 32]),
                    name: "fra".into(),
                    region: "eu".into(),
                    https_host: "fra.example.net:444".into(),
                    agent_addrs_v4: vec![Ipv4Addr::new(192, 0, 2, 1)],
                    agent_addrs_v6: vec![],
                    pool_addrs: vec![PoolAddress {
                        pool_id: 1,
                        addr: Ipv4Addr::new(198, 51, 100, 1),
                    }],
                    site: String::new(),
                },
                PopEntry {
                    id: 2,
                    state: PopState::Draining,
                    static_key: PublicKey::from_bytes([2; 32]),
                    name: "ams".into(),
                    region: "eu".into(),
                    https_host: "bad host/".into(),
                    agent_addrs_v4: vec![Ipv4Addr::new(192, 0, 2, 2)],
                    agent_addrs_v6: vec![],
                    pool_addrs: vec![],
                    site: String::new(),
                },
            ],
            extensions: Default::default(),
        }
    }

    #[test]
    fn signed_list_verify_cache_and_rollback() {
        let sk = PopListSigningKey::from_seed(&[5; 32]);
        let other = PopListSigningKey::from_seed(&[6; 32]);
        let trusted = trusted_keys(&[sk.verifying_key().to_base64()]).unwrap();
        let s10 = list(10).sign(&sk).unwrap();
        // Binary and base64 forms both load.
        let l = parse(&s10.to_bytes(), "f", &trusted, false).unwrap();
        assert_eq!(l.list.serial, 10);
        assert!(parse(s10.to_base64().as_bytes(), "f", &trusted, false).is_ok());
        // Only active PoPs become candidates.
        let c = l.candidates();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].target.addr, SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 7844));
        // Wrong key, no key, tampered.
        assert!(parse(&list(10).sign(&other).unwrap().to_bytes(), "f", &trusted, false).is_err());
        assert!(parse(&s10.to_bytes(), "f", &[], false).unwrap_err().to_string().contains("--pop-list-key"));
        let mut bad = s10.to_bytes();
        bad[10] ^= 1;
        assert!(parse(&bad, "f", &trusted, false).is_err());
        // Rollback protection.
        assert!(accept_update(&list(9).sign(&sk).unwrap().to_bytes(), "u", &trusted, 10).is_err());
        assert!(accept_update(&s10.to_bytes(), "u", &trusted, 10).is_err());
        assert_eq!(accept_update(&list(11).sign(&sk).unwrap().to_bytes(), "u", &trusted, 10).unwrap().list.serial, 11);
        // Cache round trip with signature re-check.
        let d = std::env::temp_dir().join(format!("overlobby-pl-{}", std::process::id()));
        let paths = Paths {
            config: d.join("a.toml"),
            state: d.clone(),
            runtime: d.clone(),
        };
        store_cache(&paths, &l, 42).unwrap();
        let (back, at) = load_cache(&paths, &trusted).unwrap();
        assert_eq!((back.list.serial, at), (10, 42));
        let other_trusted = trusted_keys(&[other.verifying_key().to_base64()]).unwrap();
        assert!(load_cache(&paths, &other_trusted).is_none());
        let _ = std::fs::remove_dir_all(&d);
        // Refresh URLs: mirrors, then well-formed PoP hosts only.
        assert_eq!(refresh_urls(&l.list, &["https://m/x".into()]), vec!["https://m/x".to_string(), "https://fra.example.net:444/v1/poplist".into()]);
    }

    #[test]
    fn asks_elsewhere_while_no_pop_can_be_reached() {
        let mut w = WhileLost::default();
        assert!(!w.due(0, false));
        let asked = |w: &mut WhileLost, from: Ms| (0..7200).map(|s| from + s * 1000).filter(|&t| w.due(t, true)).map(|t| (t - from) / 60_000).collect::<Vec<_>>();
        assert_eq!(asked(&mut w, 5_000), [0, 2, 6, 14, 30, 60, 90]);
        // It starts over once a PoP was reached.
        assert!(!w.due(8_000_000, false));
        assert!(w.due(8_001_000, true));

        let mirror = ["https://m/x".to_string()];
        assert_eq!(lost_urls(&trusted_keys(&[]).unwrap(), &mirror), ["https://m/x", FALLBACK_URL]);
        let dev = PopListSigningKey::from_seed(&[5; 32]).verifying_key().to_base64();
        assert_eq!(lost_urls(&trusted_keys(&[dev]).unwrap(), &mirror), mirror);
    }

    #[test]
    fn a_fresh_install_knows_our_pops() {
        let l = builtin(&trusted_keys(&[]).unwrap()).unwrap();
        assert!(!l.candidates().is_empty());
        assert!(!refresh_urls(&l.list, &[]).is_empty());
        let dev = PopListSigningKey::from_seed(&[5; 32]).verifying_key().to_base64();
        assert!(builtin(&trusted_keys(&[dev]).unwrap()).is_none());
    }

    #[test]
    fn unsigned_only_when_allowed() {
        let json = format!(
            r#"{{"serial":1,"pops":[{{"id":1,"name":"edge1","addr":"10.99.1.1","port":7844,"key":"{}"}},{{"id":2,"name":"edge2","addr":"10.99.2.1","port":7845,"key":"{}"}}]}}"#,
            PublicKey::from_bytes([1; 32]).to_base64(),
            PublicKey::from_bytes([2; 32]).to_base64()
        );
        assert!(parse(json.as_bytes(), "f", &[], false).unwrap_err().to_string().contains("--insecure-pop-list"));
        let l = parse(json.as_bytes(), "f", &[], true).unwrap();
        let c = l.candidates();
        assert_eq!(c[1].target.addr.port(), 7845);
        assert!(parse(br#"{"serial":1,"pops":[{"id":0,"addr":"1.2.3.4","key":"x"}]}"#, "f", &[], true).is_err());
        assert!(parse(b"{garbage", "f", &[], true).is_err());
        assert!(parse(b"\x00\x01garbage", "f", &trusted_keys(&[PopListSigningKey::from_seed(&[1; 32]).verifying_key().to_base64()]).unwrap(), false).is_err());
    }

    #[test]
    fn refresh_from_test_server() {
        let sk = PopListSigningKey::from_seed(&[5; 32]);
        let trusted = trusted_keys(&[sk.verifying_key().to_base64()]).unwrap();
        let srv = crate::api::testserver::start(vec![
            (500, vec![], vec![]),
            (200, vec![], list(3).sign(&sk).unwrap().to_bytes()),
            (200, vec![], list(12).sign(&sk).unwrap().to_bytes()),
        ]);
        let http = crate::api::UreqHttp::new(std::time::Duration::from_secs(5));
        let urls = vec![format!("{}/a", srv.url), format!("{}/b", srv.url), format!("{}/c", srv.url)];
        let got = refresh(&http, &urls, &trusted, 10).unwrap().unwrap();
        assert_eq!(got.list.serial, 12);
    }
}
