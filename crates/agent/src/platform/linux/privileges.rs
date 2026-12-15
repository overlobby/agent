//! The agent needs no privileges. Started as root, it gives them all up
//! before it handles any network traffic. Must run before any thread is
//! started: capabilities are per thread.

use std::ffi::CString;
use std::io;

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn capget() -> io::Result<[CapData; 2]> {
    let mut h = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut d = [CapData::default(); 2];
    // SAFETY: header and a two-element data array, as capget(2) requires
    // for version 3.
    let r = unsafe { libc::syscall(libc::SYS_capget, &mut h as *mut CapHeader, d.as_mut_ptr()) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(d)
}

/// Whether this thread has any capability, or could get one back.
fn any() -> bool {
    capget().map_or(true, |d| d.iter().any(|d| d.effective | d.permitted != 0))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
}

fn lookup_user(name: &str) -> Option<Target> {
    let c = CString::new(name).ok()?;
    // SAFETY: `passwd` is a plain C struct of integers and pointers, for
    // which all zeroes is a valid value; getpwnam_r fills it in.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call; buf outlives the use of pw.
    let r = unsafe { libc::getpwnam_r(c.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) };
    if r != 0 || out.is_null() {
        return None;
    }
    Some(Target {
        uid: pw.pw_uid,
        gid: pw.pw_gid,
        name: name.to_string(),
    })
}

/// Who to become: the user who ran sudo, else an `overlobby` system user.
/// `None` (a container): stay uid 0 without capabilities.
pub fn target() -> Option<Target> {
    let sudo = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    if let (Some(uid), Some(gid)) = (sudo("SUDO_UID"), sudo("SUDO_GID")) {
        if uid != 0 {
            return Some(Target {
                uid,
                gid,
                name: std::env::var("SUDO_USER").unwrap_or_else(|_| uid.to_string()),
            });
        }
    }
    lookup_user("overlobby")
}

fn last_cap() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(40)
}

/// Drops to `target` (or, without one, keeps uid 0 but empties every
/// capability set and the bounding set), then sets no_new_privs.
pub fn drop_all(target: Option<&Target>) -> io::Result<()> {
    // SAFETY: prctl/setgroups/setgid/setuid/syscall with valid arguments;
    // results are checked.
    unsafe {
        for cap in 0..=last_cap() {
            // EINVAL for caps this kernel does not know is fine.
            libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
        }
        libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0);
        if let Some(t) = target {
            if libc::setgroups(0, std::ptr::null()) < 0 || libc::setgid(t.gid) < 0 || libc::setuid(t.uid) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let mut h = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let d = [CapData::default(); 2];
        if libc::syscall(libc::SYS_capset, &mut h as *mut CapHeader, d.as_ptr()) < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if any() {
        return Err(io::Error::other("capabilities still present after dropping privileges"));
    }
    Ok(())
}

/// Makes `dir` root's own, with `group` (if any) allowed to enter it, so
/// what root makes there (the status socket) cannot be swapped by the user
/// the agent becomes.
pub fn own_dir(dir: &std::path::Path, group: Option<u32>) -> io::Result<()> {
    use std::os::unix::fs::{fchown, OpenOptionsExt, PermissionsExt};
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(dir)?;
    fchown(&f, Some(0), Some(group.unwrap_or(0)))?;
    f.set_permissions(std::fs::Permissions::from_mode(if group.is_some() { 0o750 } else { 0o700 }))
}

/// Home directory of a user id, from the user database.
pub fn home_of(uid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: `passwd` is a plain C struct of integers and pointers, for
    // which all zeroes is a valid value; getpwuid_r fills it in.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut out: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid for the call; buf outlives the use of pw,
    // whose pw_dir is a C string inside it after success.
    unsafe {
        if libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut out) != 0 || out.is_null() || pw.pw_dir.is_null() {
            return None;
        }
        Some(std::ffi::OsStr::from_bytes(std::ffi::CStr::from_ptr(pw.pw_dir).to_bytes()).into())
    }
}

/// Gives a directory that root used, and the plain files directly in it, to
/// the target user. Nothing is followed: a link, or a file with another name
/// elsewhere (a hard link), planted there keeps its owner.
pub fn hand_over_dir(dir: &std::path::Path, t: &Target) -> io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt};
    let open = |p: &std::path::Path, flags| std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | flags).open(p);
    let d = open(dir, libc::O_DIRECTORY)?;
    fchown(&d, Some(t.uid), Some(t.gid))?;
    for e in std::fs::read_dir(dir)?.flatten() {
        // Opening a FIFO must not wait for a writer.
        let Ok(f) = open(&e.path(), libc::O_NONBLOCK) else { continue };
        if f.metadata().is_ok_and(|m| m.is_file() && m.nlink() == 1) {
            let _ = fchown(&f, Some(t.uid), Some(t.gid));
        }
    }
    Ok(())
}

/// Changes ownership of a path we created for the target user.
pub fn chown(path: &std::path::Path, t: &Target) {
    use std::os::unix::ffi::OsStrExt;
    if let Ok(c) = CString::new(path.as_os_str().as_bytes()) {
        // SAFETY: c is a valid path string.
        unsafe {
            libc::chown(c.as_ptr(), t.uid, t.gid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As anyone: a file is given to its owner, which changes nothing, while
    /// what is not a plain file of its own is left alone. Root's case is in
    /// the netns tests.
    #[test]
    fn only_plain_files_are_handed_over() {
        use std::os::unix::fs::MetadataExt;
        let d = std::env::temp_dir().join(format!("overlobby-handover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("state")).unwrap();
        let state = d.join("state");
        std::fs::write(state.join("claim.toml"), "x").unwrap();
        std::fs::write(d.join("elsewhere"), "x").unwrap();
        std::fs::hard_link(d.join("elsewhere"), state.join("hard")).unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), state.join("soft")).unwrap();
        let me = std::fs::metadata(&state).unwrap();
        let t = Target { uid: me.uid(), gid: me.gid(), name: "me".into() };
        hand_over_dir(&state, &t).unwrap();
        // A link as the directory is refused.
        std::os::unix::fs::symlink(&state, d.join("link")).unwrap();
        assert!(hand_over_dir(&d.join("link"), &t).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
