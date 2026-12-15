//! The PoPs the agent was linked to, kept for the next start so that it can
//! connect without measuring first. Only their public keys
//! are saved: addresses and trust come from the signed PoP list.

use overlobby_proto::keys::PublicKey;
use serde::{Deserialize, Serialize};

use crate::linkmgr::WARM_LINKS;
use crate::paths::{write_atomic, Paths};

/// Far more than two keys need; anything larger is not ours.
const MAX_FILE: u64 = 4096;

#[derive(Serialize, Deserialize)]
struct File {
    /// Base64, the active one first.
    pops: Vec<String>,
}

/// Empty when there is nothing usable: the agent then measures first.
pub fn load(paths: &Paths) -> Vec<PublicKey> {
    let path = paths.last_links();
    if std::fs::metadata(&path).map_or(true, |m| m.len() > MAX_FILE) {
        return Vec::new();
    }
    let Ok(text) = std::fs::read_to_string(&path) else { return Vec::new() };
    match toml::from_str::<File>(&text) {
        Ok(f) => f.pops.iter().take(WARM_LINKS).filter_map(|k| PublicKey::from_base64(k).ok()).collect(),
        Err(e) => {
            tracing::debug!("ignoring {}: {e}", path.display());
            Vec::new()
        }
    }
}

pub fn store(paths: &Paths, pops: &[PublicKey]) {
    let f = File { pops: pops.iter().map(PublicKey::to_base64).collect() };
    let saved = toml::to_string(&f)
        .map_err(std::io::Error::other)
        .and_then(|text| write_atomic(&paths.last_links(), text.as_bytes(), 0o600));
    if let Err(e) = saved {
        tracing::debug!("cannot save the last links: {e}");
    }
}

/// Whether `now` is worth a write over what is `saved`. A lost standby is
/// not: it may well be back by the next start.
pub fn changed(saved: &[PublicKey], now: &[PublicKey]) -> bool {
    !saved.starts_with(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bad_files() {
        let d = std::env::temp_dir().join(format!("overlobby-lastlinks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let paths = Paths { config: d.join("agent.toml"), state: d.clone(), runtime: d.clone() };
        assert!(load(&paths).is_empty(), "no file yet");
        let k = [[1u8; 32], [2u8; 32]].map(PublicKey::from_bytes);
        store(&paths, &k);
        assert_eq!(load(&paths), k);
        for bad in ["", "pops = 3", "pops = [\"x\"]", &" ".repeat(5000)] {
            std::fs::write(paths.last_links(), bad).unwrap();
            assert!(load(&paths).is_empty(), "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_a_real_change_is_written() {
        let [a, b] = [[1u8; 32], [2u8; 32]].map(PublicKey::from_bytes);
        assert!(changed(&[], &[a]));
        assert!(changed(&[a], &[a, b]));
        assert!(changed(&[a, b], &[b, a]), "the active one moved");
        assert!(!changed(&[a, b], &[a, b]));
        assert!(!changed(&[a, b], &[a]), "the standby is down");
        assert!(!changed(&[a, b], &[]), "nothing is up");
    }
}
