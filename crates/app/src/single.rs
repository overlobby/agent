//! One copy per user in a sign-in session: a second start wakes the first
//! one through a named event and exits.
//!
//! The event's name holds the user's SID, so another account's copy in the
//! same session (started with "Run as different user") has a name of its
//! own, and its access list lets only this user and the system open it, so
//! a copy run as administrator by this user still wakes the normal one and
//! the other way round.

use std::ptr::{null, null_mut};

use overlobby_agent::embed::security::{is_sid, user_sid, wide, Private};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, SetEvent, WaitForSingleObject, INFINITE,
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

/// Finds out whether another copy runs; with `show`, that one shows its window.
pub fn acquire(show: bool) -> Start {
    // It goes into a name and an access list. Without one, run without the
    // check rather than not at all.
    let Some(sid) = user_sid().ok().filter(|s| is_sid(s)) else {
        return Start::First(First(null_mut()));
    };
    // "Local\" keeps the name within this sign-in session.
    let name = wide(format!("Local\\overlobby-app-show-{sid}"));
    let access = Private::from_sddl(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)")).ok();
    let sa = access.as_ref().map(Private::attributes);
    // SAFETY: the name is NUL-terminated and `access` outlives the call; the
    // event handle is used or kept on purpose until the process exits.
    unsafe {
        let h = CreateEventW(sa.as_ref().map_or(null(), |a| a), 0, 0, name.as_ptr());
        let err = GetLastError();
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
