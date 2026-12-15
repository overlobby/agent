//! The PoPs the host chose on the Connection screen, in
//! `<state>/locations.toml`. No file: the agent picks them. Only public keys
//! are saved, as in [`crate::lastlinks`].

use overlobby_proto::keys::PublicKey;
use serde::{Deserialize, Serialize};

use crate::linkmgr::Choice;
use crate::paths::{write_atomic, Paths};

/// Far more than two keys need; anything larger is not ours.
const MAX_FILE: u64 = 4096;

#[derive(Serialize, Deserialize)]
struct File {
    /// Base64.
    primary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup: Option<String>,
}

/// `None` as well when the file is broken: the agent then picks.
pub fn load(paths: &Paths) -> Option<Choice> {
    let path = paths.locations();
    if std::fs::metadata(&path).ok()?.len() > MAX_FILE {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let parsed = toml::from_str::<File>(&text).ok().and_then(|f| {
        let backup = match f.backup {
            Some(k) => Some(PublicKey::from_base64(&k).ok()?),
            None => None,
        };
        Some(Choice { primary: PublicKey::from_base64(&f.primary).ok()?, backup })
    });
    if parsed.is_none() {
        tracing::warn!("ignoring the chosen locations in {}: the file is broken", path.display());
    }
    parsed
}

pub fn store(paths: &Paths, choice: Option<&Choice>) -> std::io::Result<()> {
    let path = paths.locations();
    let Some(c) = choice else {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    };
    let f = File { primary: c.primary.to_base64(), backup: c.backup.as_ref().map(PublicKey::to_base64) };
    let text = toml::to_string(&f).map_err(std::io::Error::other)?;
    write_atomic(&path, text.as_bytes(), 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bad_files() {
        let d = std::env::temp_dir().join(format!("overlobby-chosen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let paths = Paths { config: d.join("agent.toml"), state: d.clone(), runtime: d.clone() };
        assert_eq!(load(&paths), None, "no file yet");
        store(&paths, None).unwrap();
        let [primary, b] = [[1u8; 32], [2u8; 32]].map(PublicKey::from_bytes);
        for backup in [Some(b), None] {
            let c = Choice { primary, backup };
            store(&paths, Some(&c)).unwrap();
            assert_eq!(load(&paths), Some(c));
        }
        store(&paths, None).unwrap();
        assert_eq!(load(&paths), None);
        for bad in ["", "primary = 3", "primary = \"x\"", &" ".repeat(5000)] {
            std::fs::write(paths.locations(), bad).unwrap();
            assert_eq!(load(&paths), None, "{bad:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
