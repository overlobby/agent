//! The status endpoint on Windows: a named pipe that only
//! this user, administrators and the system can open, and for the service
//! also the user who installed it.
//!
//! Pipe names are machine-wide and any account may create one by a free
//! name, so a fixed name would let another account take it first and stop
//! the agent from starting. Each start uses a new random name instead and
//! writes it to `pipe-name` in the private runtime directory, readable only by
//! those who may also open the pipe. Clients still check who answers
//! (`crate::status`): the name of a stopped agent is free again.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_WRITE_DATA};

use super::security::Private;

/// The file in the runtime directory that names the running agent's pipe.
const NAME_FILE: &str = "pipe-name";

fn name_file(runtime: &Path) -> PathBuf {
    runtime.join(NAME_FILE)
}

/// A name nobody can know before the agent has created the pipe.
fn fresh_name() -> io::Result<String> {
    use overlobby_proto::rand::{OsRandom, SecureRandom};
    let mut b = [0u8; 16];
    OsRandom
        .fill(&mut b)
        .map_err(|_| io::Error::other("the system random source failed"))?;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(r"\\.\pipe\{}-{hex}", crate::names::PIPE))
}

/// Exactly what [`fresh_name`] makes.
fn valid_name(n: &str) -> bool {
    n.strip_prefix(r"\\.\pipe\")
        .and_then(|r| r.strip_prefix(crate::names::PIPE))
        .and_then(|r| r.strip_prefix('-'))
        .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// The pipe of the agent using this runtime directory. `NotFound` when no
/// agent has started there, `PermissionDenied` for whoever may not ask it.
fn name(runtime: &Path) -> io::Result<String> {
    let text = std::fs::read_to_string(name_file(runtime))?;
    let n = text.trim();
    if !valid_name(n) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is damaged", name_file(runtime).display())));
    }
    Ok(n.to_owned())
}

/// Opens the pipe of the agent using this runtime directory. A missing agent
/// is `NotFound` whether its name file or its pipe is missing.
pub fn open(runtime: &Path, options: &std::fs::OpenOptions) -> io::Result<File> {
    options.open(name(runtime)?)
}

/// Accepts status connections one after another.
pub struct Listener {
    name: String,
    user: Option<String>,
    next: NamedPipeServer,
    runtime: PathBuf,
}

/// What asking a question over the pipe takes: read, and write data. Not
/// "generic write", which would include creating further instances of it.
pub const CLIENT_ACCESS: u32 = FILE_GENERIC_READ | FILE_WRITE_DATA;

fn create(name: &str, user: Option<&str>, first: bool) -> io::Result<NamedPipeServer> {
    let private = Private::for_pipe(user, CLIENT_ACCESS)?;
    let mut sa = private.attributes();
    let mut o = ServerOptions::new();
    o.first_pipe_instance(first).reject_remote_clients(true);
    // SAFETY: `sa` is a valid SECURITY_ATTRIBUTES whose descriptor lives
    // until the end of this function.
    unsafe { o.create_with_security_attributes_raw(name, std::ptr::from_mut(&mut sa).cast()) }
}

/// Writes `pipe-name`, readable by exactly those who may use the pipe (the
/// service's installer cannot read the rest of its runtime directory).
/// Replaces the file of an agent that ran before in one step.
fn publish(runtime: &Path, name: &str, user: Option<&str>) -> io::Result<()> {
    use std::io::Write;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL};
    let access = Private::for_pipe(user, FILE_GENERIC_READ)?;
    let sa = access.attributes();
    let tmp = runtime.join(format!("{NAME_FILE}.{}.tmp", std::process::id()));
    // A new file gets the access list given; an old one would keep its own.
    let _ = std::fs::remove_file(&tmp);
    let path = super::security::wide(&tmp);
    // SAFETY: the path is NUL-terminated and `sa` points at a descriptor
    // that outlives the call; the handle is owned by the `File` made from it.
    let mut file = unsafe {
        let h = CreateFileW(path.as_ptr(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, std::ptr::null_mut());
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        File::from_raw_handle(h)
    };
    let written = file.write_all(name.as_bytes()).and_then(|()| file.sync_all());
    drop(file);
    let r = written.and_then(|()| std::fs::rename(&tmp, name_file(runtime)));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

impl Listener {
    /// Must be called inside a tokio runtime, with the runtime directory
    /// made. `user`: the SID of one more user who may connect.
    pub fn bind(runtime: &Path, user: Option<String>) -> io::Result<Self> {
        let mut tries = 0;
        let (name, next) = loop {
            let name = fresh_name()?;
            match create(&name, user.as_deref(), true) {
                Ok(next) => break (name, next),
                // Nobody can know the name, so this is not someone in the way.
                Err(_) if tries < 2 => tries += 1,
                Err(e) => return Err(e),
            }
        };
        publish(runtime, &name, user.as_deref())?;
        Ok(Self {
            name,
            user,
            next,
            runtime: runtime.to_path_buf(),
        })
    }

    pub async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.next.connect().await?;
        let fresh = create(&self.name, self.user.as_deref(), false)?;
        Ok(std::mem::replace(&mut self.next, fresh))
    }
}

impl Drop for Listener {
    /// Leaves no name behind that a stopped agent no longer serves. One the
    /// agent could not remove (it was killed) is harmless: its pipe is gone.
    fn drop(&mut self) {
        if name(&self.runtime).is_ok_and(|n| n == self.name) {
            let _ = std::fs::remove_file(name_file(&self.runtime));
        }
    }
}

/// The process serving the pipe `client` is connected to.
pub fn server_pid(client: &std::fs::File) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut pid = 0;
    // SAFETY: a live pipe handle and a valid place for the answer.
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// Whether the process serving the pipe `client` is connected to runs as
/// the same user as this one. Anyone may create a pipe by a free name, so an
/// agent run as the user is trusted only when it is this user's.
pub fn served_by_this_user(client: &std::fs::File) -> io::Result<bool> {
    let pid = server_pid(client)?;
    Ok(process_user_sid(pid)? == super::security::user_sid()?)
}

/// The SID of the user process `pid` runs as, as text.
fn process_user_sid(pid: u32) -> io::Result<String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: every pointer is valid for the call it is passed to; each handle
    // and the returned string are released once.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut token: HANDLE = null_mut();
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        let err = io::Error::last_os_error();
        CloseHandle(process);
        if opened == 0 {
            return Err(err);
        }
        // TOKEN_USER plus the largest SID is well under this; u64 keeps it aligned.
        let mut buf = [0u64; 32];
        let mut len = 0;
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), std::mem::size_of_val(&buf) as u32, &mut len);
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        let mut text: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let n = (0..).take_while(|i| *text.add(*i) != 0).count();
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn client_access_is_enough_to_ask_but_not_to_serve() {
        let dir = std::env::temp_dir().join(format!("overlobby-pipe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let _in = rt.enter();
        assert_eq!(name(&dir).unwrap_err().kind(), io::ErrorKind::NotFound);
        let mut l = Listener::bind(&dir, Some("S-1-5-32-545".into())).unwrap();
        let first = name(&dir).unwrap();
        assert!(valid_name(&first), "{first}");
        // Another agent's name could not stop this one; the newest is named.
        let other = Listener::bind(&dir, None).unwrap();
        assert_ne!(name(&dir).unwrap(), first);
        drop(other);
        assert_eq!(name(&dir).unwrap_err().kind(), io::ErrorKind::NotFound);
        publish(&dir, &first, None).unwrap();
        rt.spawn(async move {
            let mut s = l.accept().await.unwrap();
            let mut b = [0; 8];
            let n = s.read(&mut b).await.unwrap();
            s.write_all(&b[..n]).await.unwrap();
        });
        let mut o = std::fs::OpenOptions::new();
        o.access_mode(CLIENT_ACCESS);
        let mut c = open(&dir, &o).unwrap();
        assert_eq!(server_pid(&c).unwrap(), std::process::id());
        assert!(served_by_this_user(&c).unwrap());
        c.write_all(b"open").unwrap();
        let mut b = [0; 4];
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"open");
        drop(_in);
        drop(rt);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_made_names_are_used() {
        assert!(valid_name(&fresh_name().unwrap()));
        for bad in ["", r"\\.\pipe\overlobby-", r"\\.\pipe\overlobby-0123456789abcdef0123456789ABCDEF", r"C:\x", r"\\host\pipe\overlobby-0123456789abcdef0123456789abcdef"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
