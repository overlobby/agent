//! Access control for what the agent creates: only the user running it,
//! administrators and the system may open it.

use std::io;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, GetTokenInformation, LookupAccountNameW, TokenUser, ACL,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

/// `s` as NUL-terminated UTF-16.
pub fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain([0]).collect()
}

/// The SID of the user this process runs as, as text (`S-1-5-21-...`).
pub fn user_sid() -> io::Result<String> {
    // SAFETY: the pseudo handle of this process is always valid.
    unsafe { sid_of(GetCurrentProcess()) }
}

/// The SID of the user process `pid` runs as, as text.
pub fn process_user_sid(pid: u32) -> io::Result<String> {
    // SAFETY: the handle is open while it is used, and closed once.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let sid = sid_of(process);
        CloseHandle(process);
        sid
    }
}

/// # Safety
/// `process` must be a process handle that may be asked for its token.
unsafe fn sid_of(process: HANDLE) -> io::Result<String> {
    // SAFETY: every pointer is valid for the call it is passed to; the token
    // handle is released once.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        // TOKEN_USER plus the largest SID is well under this; u64 keeps it aligned.
        let mut buf = [0u64; 32];
        let mut len = 0;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut len,
        );
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        sid_text(user.User.Sid)
    }
}

/// A SID as text.
///
/// # Safety
/// `sid` must point to a valid SID.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text: *mut u16 = null_mut();
    // SAFETY: the caller vouches for `sid`; the returned string is
    // NUL-terminated and released once.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let n = (0..).take_while(|i| *text.add(*i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// Whether `s` looks like a SID, so it can go into an access list's text.
pub fn is_sid(s: &str) -> bool {
    s.len() <= 184
        && s.strip_prefix("S-1-")
            .is_some_and(|r| r.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
}

/// The SID of a named account, such as `NT SERVICE\x`.
pub fn account_sid(name: &str) -> io::Result<String> {
    let name = wide(name);
    let mut sid = [0u64; 32];
    let mut domain = [0u16; 256];
    let (mut sid_len, mut domain_len) = (std::mem::size_of_val(&sid) as u32, domain.len() as u32);
    let mut kind = 0;
    // SAFETY: the name is NUL-terminated and both buffers have the lengths
    // given; on success `sid` holds a valid SID.
    unsafe {
        if LookupAccountNameW(
            std::ptr::null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        sid_text(sid.as_mut_ptr().cast())
    }
}

/// Whether this process has administrator rights now (not just an account
/// that could ask for them).
pub fn is_elevated() -> bool {
    // SAFETY: no arguments.
    unsafe { IsUserAnAdmin() != 0 }
}

/// Who owns a file or directory, as a SID.
pub fn owner(path: &Path) -> io::Result<String> {
    let path = wide(path);
    let (mut sid, mut descriptor): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
    // SAFETY: the path is NUL-terminated; `sid` points into `descriptor`,
    // which is released after use.
    unsafe {
        let r = GetNamedSecurityInfoW(
            path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        let text = sid_text(sid);
        LocalFree(descriptor.cast());
        text
    }
}

/// Security attributes allowing only this user, administrators and the
/// system. `inherit`: also for everything created inside (directories).
pub struct Private {
    descriptor: PSECURITY_DESCRIPTOR,
}

impl Private {
    pub fn new(inherit: bool) -> io::Result<Self> {
        let sid = user_sid()?;
        let f = if inherit { "OICI" } else { "" };
        Self::from_sddl(&format!(
            "D:P(A;{f};GA;;;SY)(A;{f};GA;;;BA)(A;{f};GA;;;{sid})"
        ))
    }

    /// As [`Private::new`], plus `access` for one more user (a SID).
    pub fn for_pipe(user: Option<&str>, access: u32) -> io::Result<Self> {
        let Some(user) = user else { return Self::new(false) };
        if !is_sid(user) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a SID"));
        }
        let me = user_sid()?;
        Self::from_sddl(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{me})(A;;{access:#x};;;{user})"
        ))
    }

    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: the string is NUL-terminated; the descriptor is freed in Drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { descriptor })
    }

    /// The descriptor, valid for as long as `self` lives.
    pub fn descriptor(&self) -> PSECURITY_DESCRIPTOR {
        self.descriptor
    }

    /// Gives an existing directory this owner and access list, including
    /// what is inside and inherits from it.
    pub fn apply_to(&self, dir: &Path) -> io::Result<()> {
        let path = wide(dir);
        let (mut owner, mut dacl): (PSID, *mut ACL) = (null_mut(), null_mut());
        let (mut present, mut defaulted) = (0, 0);
        // SAFETY: the descriptor is valid and outlives the pointers into it.
        unsafe {
            if GetSecurityDescriptorDacl(self.descriptor, &mut present, &mut dacl, &mut defaulted) == 0
                || GetSecurityDescriptorOwner(self.descriptor, &mut owner, &mut defaulted) == 0
            {
                return Err(io::Error::last_os_error());
            }
            if present == 0 || dacl.is_null() || owner.is_null() {
                // A missing list would let everyone in.
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "no owner or access list"));
            }
            let r = SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                null_mut(),
                dacl,
                null_mut(),
            );
            if r != 0 {
                return Err(io::Error::from_raw_os_error(r as i32));
            }
        }
        Ok(())
    }

    /// Valid for as long as `self` lives.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion call, freed once.
        unsafe { LocalFree(self.descriptor.cast()) };
    }
}

/// Creates one directory that only this user, administrators and the system
/// can open. Files made inside inherit that. Fine if it already exists.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    create_dir(dir, &Private::new(true)?)
}

/// Creates one directory with this access. Fine if it already exists.
pub fn create_dir(dir: &Path, access: &Private) -> io::Result<()> {
    let sa = access.attributes();
    let path = wide(dir);
    // SAFETY: the path is NUL-terminated and `sa` points at a live descriptor.
    if unsafe { CreateDirectoryW(path.as_ptr(), &sa) } == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sids() {
        assert!(is_sid(&user_sid().unwrap()));
        assert_eq!(account_sid("NT AUTHORITY\\SYSTEM").unwrap(), "S-1-5-18");
        for bad in ["", "S-1-", "S-1-5-", "S-1-5-18)(A;;GA;;;WD", "WD"] {
            assert!(!is_sid(bad), "{bad}");
        }
    }

    #[test]
    fn access_lists_apply_to_directories() {
        let dir = std::env::temp_dir().join(format!("overlobby-acl-{}", std::process::id()));
        let me = user_sid().unwrap();
        let access = Private::from_sddl(&format!("O:{me}D:P(A;OICI;FA;;;{me})")).unwrap();
        create_dir(&dir, &access).unwrap();
        access.apply_to(&dir).unwrap();
        assert_eq!(owner(&dir).unwrap(), me);
        std::fs::write(dir.join("x"), "x").unwrap();
        assert!(Private::from_sddl("D:P(A;;FA;;;SY)").unwrap().apply_to(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
