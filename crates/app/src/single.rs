//! One copy per user in a sign-in session: a second start wakes the first
//! one through a named event and exits.
//!
//! The event's name holds the user's SID, so another account's copy in the
//! same session (started with "Run as different user") has a name of its
//! own, and its access list lets only this user and the system open it, so
//! a copy run as administrator by this user still wakes the normal one and
//! the other way round.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, SetEvent, WaitForSingleObject, INFINITE,
};

/// The first copy's event. Kept open until the process ends.
pub struct First(HANDLE);

// SAFETY: event handles may be used from any thread.
unsafe impl Send for First {}

pub enum Start {
    /// This is the only copy.
    First(First),
    /// Another copy runs, and was asked to show its window if `show`.
    Second,
    /// Another program holds the name but won't let this user open it.
    Blocked,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// The SID of the user this process runs as, as text.
fn user_sid() -> Option<String> {
    // SAFETY: every pointer is valid for the call it is passed to; the token
    // and the string are released once.
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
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
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut text: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return None;
        }
        let n = (0..).take_while(|i| *text.add(*i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Some(sid)
    }
}

/// Finds out whether another copy runs; with `show`, that one shows its window.
pub fn acquire(show: bool) -> Start {
    // It goes into a name and an access list. Without one, run without the
    // check rather than not at all.
    let is_sid = |s: &String| {
        s.strip_prefix("S-1-")
            .is_some_and(|r| r.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
    };
    let Some(sid) = user_sid().filter(is_sid) else {
        return Start::First(First(null_mut()));
    };
    // "Local\" keeps the name within this sign-in session.
    let name = wide(&format!("Local\\overlobby-app-show-{sid}"));
    let sddl = wide(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)"));
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the strings are NUL-terminated; the descriptor is freed below;
    // the event handle is used or kept on purpose until the process exits.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        ) == 0
        {
            descriptor = null_mut();
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let h = CreateEventW(
            if descriptor.is_null() { std::ptr::null() } else { &sa },
            0,
            0,
            name.as_ptr(),
        );
        let err = GetLastError();
        if !descriptor.is_null() {
            LocalFree(descriptor.cast());
        }
        if h.is_null() {
            // Only another account can have made a name this user may not open.
            if err == ERROR_ACCESS_DENIED {
                return Start::Blocked;
            }
            return Start::First(First(null_mut()));
        }
        if err == ERROR_ALREADY_EXISTS {
            if show {
                SetEvent(h);
            }
            CloseHandle(h);
            return Start::Second;
        }
        Start::First(First(h))
    }
}

impl First {
    /// Calls `show` each time another copy is started.
    pub fn on_show(self, show: impl Fn() + Send + 'static) {
        if self.0.is_null() {
            return;
        }
        // Without the thread, a second start shows nothing; this one still runs.
        let _ = std::thread::Builder::new().spawn(move || {
            let first = self;
            // SAFETY: the handle stays open for the life of the process.
            while unsafe { WaitForSingleObject(first.0, INFINITE) } == WAIT_OBJECT_0 {
                show();
            }
        });
    }
}
