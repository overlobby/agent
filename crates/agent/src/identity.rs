//! The agent's static keypair. Generated on first use,
//! stored owner-only in the state directory, never in arguments, logs or
//! error messages. The public key is the agent's only credential on the data
//! path.

use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context};
use overlobby_proto::keys::{PublicKey, StaticKeypair, StaticSecret};
use overlobby_proto::rand::OsRandom;
use serde::{Deserialize, Serialize};

use crate::paths::{ensure_private_dir, write_atomic, write_new, Paths};

pub struct Identity {
    pub keypair: StaticKeypair,
    pub created: bool,
}

impl Identity {
    pub fn public(&self) -> PublicKey {
        self.keypair.public()
    }
}

/// The fingerprint shown to people: crates/proto's format,
/// `xxxx-xxxx-xxxx-xxxx` (first 8 bytes of SHA-256 of the raw key).
pub fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint().to_string()
}

/// Loads the identity, creating it if the file does not exist.
pub fn load_or_create(paths: &Paths) -> anyhow::Result<Identity> {
    let path = paths.identity();
    match load(&path) {
        Ok(kp) => Ok(Identity {
            keypair: kp,
            created: false,
        }),
        Err(e) if is_not_found(&e) => {
            ensure_private_dir(&paths.state).with_context(|| {
                format!(
                    "cannot create the state directory {}. Run as the user that owns it, or pass --state-dir",
                    paths.state.display()
                )
            })?;
            let kp = StaticKeypair::generate(&mut OsRandom).map_err(|_| anyhow::anyhow!("the system random source failed"))?;
            create(&path, kp.secret())?;
            Ok(Identity {
                keypair: kp,
                created: true,
            })
        }
        Err(e) => Err(e),
    }
}

fn is_not_found(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>().is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
}

fn create(path: &Path, secret: &StaticSecret) -> anyhow::Result<()> {
    // Whole or not at all: half a key would stop every later start.
    let text = zeroize::Zeroizing::new(format!("{}\n", secret.to_base64().as_str()));
    write_new(path, text.as_bytes(), 0o600).with_context(|| format!("cannot create {}", path.display()))
}

pub fn load(path: &Path) -> anyhow::Result<StaticKeypair> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    // Root may be reading a directory of the agent's unprivileged user.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = match o.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e.into()),
        Err(e) => bail!(
            "cannot read the agent key {}: {e}. {}",
            path.display(),
            if cfg!(windows) { "Run this in a terminal opened as administrator" } else { "Run Overlobby as the user that owns it (or with sudo)" }
        ),
    };
    #[cfg(unix)]
    check_private(path, &f)?;
    let mut text = zeroize::Zeroizing::new(String::with_capacity(256));
    f.take(256).read_to_string(&mut text)?;
    let secret = StaticSecret::from_base64(text.trim())
        .map_err(|_| anyhow::anyhow!("the agent key {} is damaged. Move it away to create a new identity (the agent must then be claimed again)", path.display()))?;
    Ok(StaticKeypair::from_secret(secret))
}

/// The key file must be readable by its owner only; repaired if it is ours.
#[cfg(unix)]
fn check_private(path: &Path, f: &std::fs::File) -> anyhow::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = f.metadata()?;
    if !meta.is_file() {
        bail!("the agent key {} is not a file", path.display());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        if meta.uid() == crate::platform::euid() {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            tracing::warn!("{} was readable by other users; permissions fixed to 0600", path.display());
        } else {
            bail!(
                "the agent key {} is readable by other users. Fix it with: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
    Ok(())
}

/// Far more than a claim record takes.
const MAX_CLAIM: u64 = 16 * 1024;

/// What a completed claim leaves on disk (`claim.toml`). No secrets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimRecord {
    pub agent_id: String,
    pub account_label: String,
    pub claimed_at: u64,
    pub api_url: String,
    /// The website's origin, where servers are added. Missing in records
    /// written by older versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
}

impl ClaimRecord {
    pub fn load(paths: &Paths) -> Option<Self> {
        // Also read by root and the system, from the agent's folder.
        let text = crate::update::read_bounded(&paths.claim(), MAX_CLAIM)?;
        toml::from_str(std::str::from_utf8(&text).ok()?).ok()
    }

    pub fn save(&self, paths: &Paths) -> anyhow::Result<()> {
        ensure_private_dir(&paths.state)?;
        let text = toml::to_string(self)?;
        write_atomic(&paths.claim(), text.as_bytes(), 0o600)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("overlobby-id-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[cfg(unix)]
    #[test]
    fn created_0600_then_reused() {
        let d = tmp("a");
        let p = Paths {
            config: d.join("agent.toml"),
            state: d.join("state"),
            runtime: d.join("run"),
        };
        let a = load_or_create(&p).unwrap();
        assert!(a.created);
        let mode = std::fs::metadata(p.identity()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dmode = std::fs::metadata(&p.state).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o700);
        let b = load_or_create(&p).unwrap();
        assert!(!b.created);
        assert_eq!(a.public(), b.public());
        // Loosened permissions are repaired.
        std::fs::set_permissions(p.identity(), std::fs::Permissions::from_mode(0o644)).unwrap();
        load(&p.identity()).unwrap();
        assert_eq!(std::fs::metadata(p.identity()).unwrap().permissions().mode() & 0o777, 0o600);
        // Root never follows a link that the service's user planted there.
        let victim = d.join("victim");
        std::fs::write(&victim, "x").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&victim, d.join("link")).unwrap();
        assert!(load(&d.join("link")).is_err());
        assert_eq!(std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777, 0o644);
        // Nor is an existing key ever replaced.
        assert!(create(&p.identity(), a.keypair.secret()).is_err());
        assert_eq!(std::fs::read_dir(&p.state).unwrap().count(), 1, "no temporary file is left");
        // A damaged key is reported without echoing its content.
        std::fs::write(p.identity(), "not-a-key-SECRETSECRET").unwrap();
        let e = load(&p.identity()).err().unwrap().to_string();
        assert!(e.contains("damaged") && !e.contains("SECRET"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn fingerprint_is_protos_format() {
        let k = PublicKey::from_bytes([7; 32]);
        let f = fingerprint(&k);
        assert_eq!(f.len(), 19);
        assert_eq!(f.matches('-').count(), 3);
    }
}
