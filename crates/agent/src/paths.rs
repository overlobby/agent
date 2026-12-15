//! Where files live. systemd's `CONFIGURATION_DIRECTORY`,
//! `STATE_DIRECTORY` and `RUNTIME_DIRECTORY` win, so the service finds its
//! directories even though it runs as an unprivileged user. On Windows
//! everything is under `%ProgramData%\overlobby` once the service is installed,
//! and under `%LOCALAPPDATA%\overlobby` for an agent run as the signed-in user.

use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub config: PathBuf,
    pub state: PathBuf,
    pub runtime: PathBuf,
}

#[cfg(unix)]
fn env_dir(name: &str) -> Option<PathBuf> {
    // systemd may pass several colon-separated directories; use the first.
    std::env::var_os(name)
        .and_then(|v| v.to_str().map(|s| s.split(':').next().unwrap_or("").to_string()))
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

#[cfg(windows)]
fn windows_dir(var: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from("."))
        .join(crate::names::FOLDER)
}

#[cfg(unix)]
fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute())
}

impl Paths {
    /// The service's files when it is installed, else this user's.
    #[cfg(windows)]
    pub fn defaults() -> Self {
        if crate::platform::windows::service::installed() {
            Self::service()
        } else {
            Self::user()
        }
    }

    /// The files of an agent run as the signed-in user.
    #[cfg(windows)]
    pub fn user() -> Self {
        Self::under(&windows_dir("LOCALAPPDATA"))
    }

    /// The files of the Windows service.
    #[cfg(windows)]
    pub fn service() -> Self {
        Self::under(&windows_dir("ProgramData"))
    }

    /// The files of an agent whose files are all in one folder.
    #[cfg(windows)]
    pub fn under(base: &Path) -> Self {
        Self {
            config: base.join("agent.toml"),
            state: base.join("state"),
            runtime: base.join("run"),
        }
    }

    #[cfg(unix)]
    pub fn defaults() -> Self {
        let root = crate::platform::is_root();
        let config = env_dir("CONFIGURATION_DIRECTORY")
            .map(|d| d.join("agent.toml"))
            .unwrap_or_else(|| {
                if root {
                    PathBuf::from("/etc/overlobby/agent.toml")
                } else {
                    env_dir("XDG_CONFIG_HOME")
                        .or_else(|| home().map(|h| h.join(".config")))
                        .unwrap_or_else(|| PathBuf::from("."))
                        .join("overlobby/agent.toml")
                }
            });
        let state = env_dir("STATE_DIRECTORY").unwrap_or_else(|| {
            if root {
                PathBuf::from("/var/lib/overlobby")
            } else {
                env_dir("XDG_STATE_HOME")
                    .or_else(|| home().map(|h| h.join(".local/state")))
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("overlobby")
            }
        });
        let runtime = env_dir("RUNTIME_DIRECTORY").unwrap_or_else(|| {
            if root {
                PathBuf::from("/run/overlobby")
            } else if let Some(x) = env_dir("XDG_RUNTIME_DIR") {
                x.join("overlobby")
            } else {
                std::env::temp_dir().join(format!("overlobby-{}", crate::platform::euid()))
            }
        });
        Self {
            config,
            state,
            runtime,
        }
    }

    pub fn with(config: Option<&Path>, state: Option<&Path>, runtime: Option<&Path>) -> Self {
        let d = Self::defaults();
        Self {
            config: config.map(Path::to_path_buf).unwrap_or(d.config),
            state: state.map(Path::to_path_buf).unwrap_or(d.state),
            runtime: runtime.map(Path::to_path_buf).unwrap_or(d.runtime),
        }
    }

    pub fn identity(&self) -> PathBuf {
        self.state.join("identity.key")
    }
    pub fn claim(&self) -> PathBuf {
        self.state.join("claim.toml")
    }
    pub fn pops(&self) -> PathBuf {
        self.state.join("pops.toml")
    }
    pub fn last_links(&self) -> PathBuf {
        self.state.join("last-links.toml")
    }
    pub fn last_handshake(&self) -> PathBuf {
        self.state.join("last-handshake")
    }
    /// The PoPs the host chose; no file while the agent picks them.
    pub fn locations(&self) -> PathBuf {
        self.state.join("locations.toml")
    }
    /// Ports set in the app where `agent.toml` is not the agent's to change.
    pub fn saved_ports(&self) -> PathBuf {
        self.state.join("ports.toml")
    }
    /// Which 127.x address each player has.
    pub fn player_addresses(&self) -> PathBuf {
        self.state.join("player-addresses.txt")
    }
    /// Who played and when.
    pub fn player_history(&self) -> PathBuf {
        self.state.join("player-history.txt")
    }
    pub fn tunnels(&self) -> PathBuf {
        self.state.join("tunnels.toml")
    }
    /// Whether the user wants boost routing.
    pub fn boost_setting(&self) -> PathBuf {
        self.state.join("boost.toml")
    }
    /// The folder of boost routing's own service, which the agent only reads.
    pub fn boost(&self) -> PathBuf {
        self.state.with_file_name("boost")
    }
    /// Whether the host wants updates to install by themselves.
    pub fn update_setting(&self) -> PathBuf {
        self.state.join("update.toml")
    }
    /// The version the host asked for with "Update now".
    pub fn update_request(&self) -> PathBuf {
        self.state.join("update-now")
    }
    /// The updater's own folder, which the agent only reads.
    pub fn update(&self) -> PathBuf {
        self.state.with_file_name(if cfg!(windows) { "update" } else { "overlobby-update" })
    }
    /// The user who installed the service.
    #[cfg(windows)]
    pub fn installed_by(&self) -> PathBuf {
        self.state.with_file_name("installed-by")
    }
    #[cfg(unix)]
    pub fn socket(&self) -> PathBuf {
        self.runtime.join("agent.sock")
    }
    /// Where the log of an agent without a console goes.
    #[cfg(windows)]
    pub fn logs(&self) -> PathBuf {
        self.state.with_file_name("logs")
    }
    pub fn lock(&self) -> PathBuf {
        self.runtime.join("agent.lock")
    }
}

/// Creates a directory (and parents) with owner-only permissions for the
/// last component.
#[cfg(windows)]
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.exists() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::platform::windows::security::create_private_dir(dir)
}

/// Creates a directory (and parents) with owner-only permissions for the
/// last component, or checks the one that is there: a real directory (not a
/// link) of this user, which it then makes 0700. Anything else is an error,
/// such as a `/tmp/overlobby-<uid>` another user made first.
///
/// Root may also use a directory that another user owns if it is private to
/// them: `sudo overlobby claim` writes into the service's state directory,
/// which belongs to the service's user.
#[cfg(unix)]
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    check_private_dir(dir, crate::platform::euid())
}

#[cfg(unix)]
fn check_private_dir(dir: &Path, me: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let refuse = |why: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, format!("{} {why}", dir.display()));
    // Opened without following a link, so the checks and the change of mode
    // are about the same directory.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP | libc::ENOTDIR) => refuse("is not a directory (a link or a file is there)"),
            _ => e,
        })?;
    let meta = f.metadata()?;
    if meta.uid() == me {
        if meta.mode() & 0o077 != 0 {
            f.set_permissions(std::fs::Permissions::from_mode(0o700))?;
        }
        return Ok(());
    }
    if me == 0 && meta.mode() & 0o077 == 0 {
        return Ok(());
    }
    Err(refuse(&format!("belongs to another user (uid {}); remove it, or pass another directory", meta.uid())))
}

/// Gives a file that root made to the owner of its directory: `sudo overlobby
/// claim` writes into the state directory of the service, which does not run
/// as root and must read it.
#[cfg(unix)]
pub fn own_like_dir(f: &std::fs::File, dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt};
    if crate::platform::is_root() {
        let d = std::fs::metadata(dir)?;
        if d.uid() != 0 {
            fchown(f, Some(d.uid()), Some(d.gid()))?;
        }
    }
    Ok(())
}

/// Writes a file atomically (temp file then rename) with the given mode.
/// The temp file is always a new one: root writes into directories that the
/// agent's unprivileged user owns, and must not follow a link planted there.
/// Windows has no modes: the file takes the private directory's access list.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = write_temp(path, bytes, mode)?;
    std::fs::rename(&tmp, path)
}

/// The same, but an error if the file exists.
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = write_temp(path, bytes, mode)?;
    let linked = std::fs::hard_link(&tmp, path);
    match linked {
        // Some file systems have no hard links.
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists && !path.exists() => std::fs::rename(&tmp, path),
        r => {
            let _ = std::fs::remove_file(&tmp);
            r
        }
    }
}

fn write_temp(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    // Left by a crash, or not ours.
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
    #[cfg(windows)]
    let _ = mode;
    let mut f = o.open(&tmp)?;
    let written = (|| {
        f.write_all(bytes)?;
        #[cfg(unix)]
        own_like_dir(&f, dir)?;
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = written {
        // A full disk gets its space back.
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_does_not_follow_a_planted_link() {
        let d = std::env::temp_dir().join(format!("overlobby-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, d.join(format!(".state.toml.tmp{}", std::process::id()))).unwrap();
        write_atomic(&d.join("state.toml"), b"new", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(d.join("state.toml")).unwrap(), "new");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn private_dirs_must_be_ours() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("overlobby-private-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let me = crate::platform::euid();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;

        // Made, then made private again.
        let dir = d.join("a/b");
        ensure_private_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);

        // Not a directory: a link to one, or a file.
        let link = d.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(ensure_private_dir(&link).is_err());
        let file = d.join("file");
        std::fs::write(&file, "").unwrap();
        assert!(ensure_private_dir(&file).is_err());

        // Someone else's, as another user would see this one.
        let other = if me == 0 { 1 } else { me + 1 };
        assert!(check_private_dir(&dir, other).is_err());
        // Root may use another user's private directory, not an open one.
        if me != 0 {
            assert!(check_private_dir(&dir, 0).is_ok());
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(check_private_dir(&dir, 0).is_err());
            assert_eq!(mode(&dir), 0o755, "not changed when it is not ours");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
