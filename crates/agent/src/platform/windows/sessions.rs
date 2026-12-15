//! The app in the sessions of people who are signed in. An installation
//! closes it, and one that nobody watches has to open it again.

use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
use windows_sys::Win32::System::Threading::{CreateProcessAsUserW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW};

use super::security::wide;

struct Closing(HANDLE);

impl Drop for Closing {
    fn drop(&mut self) {
        // SAFETY: a handle of ours, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// The sessions that a program of this name runs in.
pub fn running(program: &str) -> Vec<u32> {
    let mut out = Vec::new();
    // SAFETY: no pointers; the result is checked.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return out;
    }
    let snap = Closing(snap);
    // SAFETY: plain numbers, for which zero is fine.
    let mut p: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    p.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: a live snapshot and an entry with its size set.
    let mut more = unsafe { Process32FirstW(snap.0, &mut p) };
    while more != 0 {
        let len = p.szExeFile.iter().position(|c| *c == 0).unwrap_or(p.szExeFile.len());
        let mut session = 0;
        if String::from_utf16_lossy(&p.szExeFile[..len]).eq_ignore_ascii_case(program)
            // SAFETY: `session` outlives the call.
            && unsafe { ProcessIdToSessionId(p.th32ProcessID, &mut session) } != 0
            && !out.contains(&session)
        {
            out.push(session);
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snap.0, &mut p) };
    }
    out
}

/// Starts a program as the user of a session, with that user's rights. Only
/// the system account may.
pub fn start(session: u32, program: &Path, args: &str) -> io::Result<()> {
    let mut token = null_mut();
    // SAFETY: `token` outlives the call.
    if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = Closing(token);
    let mut env = null_mut();
    // SAFETY: a live token.
    if unsafe { CreateEnvironmentBlock(&mut env, token.0, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut desktop = wide("winsta0\\default");
    // SAFETY: plain numbers and pointers, for which zero is fine.
    let (mut si, mut pi): (STARTUPINFOW, PROCESS_INFORMATION) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = desktop.as_mut_ptr();
    let mut line = wide(format!("\"{}\" {args}", program.display()));
    // SAFETY: every pointer is to something NUL-terminated or sized that outlives the call.
    let ok = unsafe {
        CreateProcessAsUserW(
            token.0,
            wide(program).as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_UNICODE_ENVIRONMENT,
            env,
            null(),
            &si,
            &mut pi,
        )
    };
    let r = if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
    // SAFETY: made above, freed once.
    unsafe { DestroyEnvironmentBlock(env) };
    if r.is_ok() {
        drop((Closing(pi.hProcess), Closing(pi.hThread)));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_programs() {
        let me = std::env::current_exe().unwrap();
        assert_eq!(running(me.file_name().unwrap().to_str().unwrap()).len(), 1);
        assert!(running("no-such-program.exe").is_empty());
    }
}
