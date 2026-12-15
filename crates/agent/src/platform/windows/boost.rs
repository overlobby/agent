//! Boost routing's adapter on Windows: a Wintun adapter
//! with one route per address. Needs the system account. `wintun.dll` lies
//! next to the program, as downloaded from wintun.net; it holds the signed
//! driver and takes care of installing it.

use std::ffi::c_void;
use std::io;
use std::net::Ipv4Addr;
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;

use tokio::sync::mpsc;
use windows_sys::core::{GUID, PCWSTR};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_NO_MORE_ITEMS, HANDLE, NO_ERROR, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, GetBestRoute2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, IpDadStatePreferred, AF_INET, IPPROTO_IP, IP_UNICAST_IF, SOCKADDR_INET,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE};

use super::security::wide;

/// Always the same adapter to Windows, which keeps settings per adapter.
const GUID: GUID = GUID::from_u128(0x5ab1f0d2_6c1e_4d0e_9a57_2f7e3c7784a4);
/// Packets waiting in each direction, in bytes (a power of two).
const RING: u32 = 0x40_0000;

type Handle = *mut c_void;

/// The functions of `wintun.dll` (wintun.h 0.14). Never unloaded.
#[derive(Clone, Copy)]
struct Wintun {
    create: unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> Handle,
    close: unsafe extern "system" fn(Handle),
    luid: unsafe extern "system" fn(Handle, *mut NET_LUID_LH),
    start: unsafe extern "system" fn(Handle, u32) -> Handle,
    end: unsafe extern "system" fn(Handle),
    wait: unsafe extern "system" fn(Handle) -> HANDLE,
    receive: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Handle, *const u8),
    allocate: unsafe extern "system" fn(Handle, u32) -> *mut u8,
    send: unsafe extern "system" fn(Handle, *const u8),
    delete_driver: unsafe extern "system" fn() -> i32,
}

impl Wintun {
    fn load() -> io::Result<Self> {
        let path = std::env::current_exe()?.with_file_name("wintun.dll");
        let path = wide(&path);
        // SAFETY: a NUL-terminated absolute path that outlives the call.
        let lib = unsafe {
            LoadLibraryExW(path.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
        };
        if lib.is_null() {
            return Err(io::Error::last_os_error());
        }
        macro_rules! get {
            ($name:literal) => {{
                // SAFETY: a live module and a NUL-terminated name.
                let f = unsafe { GetProcAddress(lib, $name.as_ptr().cast()) }.ok_or_else(io::Error::last_os_error)?;
                // SAFETY: the types in `Wintun` are those of wintun.h.
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(f) }
            }};
        }
        Ok(Self {
            create: get!(c"WintunCreateAdapter"),
            close: get!(c"WintunCloseAdapter"),
            luid: get!(c"WintunGetAdapterLUID"),
            start: get!(c"WintunStartSession"),
            end: get!(c"WintunEndSession"),
            wait: get!(c"WintunGetReadWaitEvent"),
            receive: get!(c"WintunReceivePacket"),
            release: get!(c"WintunReleaseReceivePacket"),
            allocate: get!(c"WintunAllocateSendPacket"),
            send: get!(c"WintunSendPacket"),
            delete_driver: get!(c"WintunDeleteDriver"),
        })
    }
}

/// Removes the driver from Windows, unless another program has an adapter.
pub fn remove_driver() -> io::Result<()> {
    let api = Wintun::load()?;
    // SAFETY: no pointers; our own adapter is closed.
    if unsafe { (api.delete_driver)() } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The adapter with its running session. Removed when the last user is gone.
struct Session {
    api: Wintun,
    adapter: Handle,
    session: Handle,
    stop: HANDLE,
}

// SAFETY: wintun.h says that receiving, releasing, allocating and sending are
// thread-safe; the rest is called from `open` and `drop` only.
unsafe impl Send for Session {}
// SAFETY: as above.
unsafe impl Sync for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: each handle is null or live, and nobody uses them any more.
        unsafe {
            if !self.session.is_null() {
                (self.api.end)(self.session);
            }
            (self.api.close)(self.adapter);
            if !self.stop.is_null() {
                CloseHandle(self.stop);
            }
        }
    }
}

impl Session {
    /// Hands packets on until told to stop.
    fn read(&self, to: &mpsc::Sender<Vec<u8>>) {
        // SAFETY: a live session.
        let events = [self.stop, unsafe { (self.api.wait)(self.session) }];
        loop {
            let mut len = 0;
            // SAFETY: a live session; `len` is writable.
            let p = unsafe { (self.api.receive)(self.session, &mut len) };
            if !p.is_null() {
                // SAFETY: wintun returned `len` readable bytes, ours until released.
                let pkt = unsafe { std::slice::from_raw_parts(p, len as usize) }.to_vec();
                // SAFETY: the packet just received.
                unsafe { (self.api.release)(self.session, p) };
                // Full: the packet is lost, as on a busy network.
                if matches!(to.try_send(pkt), Err(mpsc::error::TrySendError::Closed(_))) {
                    return;
                }
                continue;
            }
            // SAFETY: reads this thread's last error.
            if unsafe { GetLastError() } != ERROR_NO_MORE_ITEMS {
                return;
            }
            // SAFETY: two live events.
            if unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, INFINITE) } != WAIT_OBJECT_0 + 1 {
                return;
            }
        }
    }
}

pub struct Adapter {
    session: Arc<Session>,
    luid: NET_LUID_LH,
    reader: Option<std::thread::JoinHandle<()>>,
}

fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn inet(a: Ipv4Addr) -> SOCKADDR_INET {
    let mut s = SOCKADDR_INET::default();
    s.Ipv4.sin_family = AF_INET;
    s.Ipv4.sin_addr.S_un.S_addr = u32::from(a).to_be();
    s
}

impl Adapter {
    /// Creates the adapter; packets sent into it arrive on `to`.
    pub fn open(name: &str, addr: Ipv4Addr, mtu: u16, to: mpsc::Sender<Vec<u8>>) -> io::Result<Self> {
        let api = Wintun::load()?;
        let name = wide(name);
        // SAFETY: NUL-terminated strings and a GUID that outlive the call.
        let adapter = unsafe { (api.create)(name.as_ptr(), name.as_ptr(), &GUID) };
        if adapter.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut s = Session { api, adapter, session: std::ptr::null_mut(), stop: std::ptr::null_mut() };
        let mut luid = NET_LUID_LH::default();
        // SAFETY: a live adapter; `luid` is writable.
        unsafe { (api.luid)(adapter, &mut luid) };
        set_mtu(luid, mtu)?;
        set_address(luid, addr)?;
        // SAFETY: plain call without pointers; the result is checked.
        s.stop = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if s.stop.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a live adapter and a capacity wintun.h allows.
        s.session = unsafe { (api.start)(adapter, RING) };
        if s.session.is_null() {
            return Err(io::Error::last_os_error());
        }
        let session = Arc::new(s);
        let s = session.clone();
        let reader = std::thread::Builder::new().name("boost-adapter".into()).spawn(move || s.read(&to))?;
        Ok(Self { session, luid, reader: Some(reader) })
    }

    pub fn send(&self, pkt: &[u8]) {
        let s = &*self.session;
        // SAFETY: a live session; the size is at most an IP packet's.
        let p = unsafe { (s.api.allocate)(s.session, pkt.len() as u32) };
        // Null when the ring is full: the packet is lost, as on a busy network.
        if !p.is_null() {
            // SAFETY: wintun returned that many writable bytes, ours until sent.
            unsafe {
                std::ptr::copy_nonoverlapping(pkt.as_ptr(), p, pkt.len());
                (s.api.send)(s.session, p);
            }
        }
    }

    fn route(&self, to: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
        let mut r = MIB_IPFORWARD_ROW2::default();
        // SAFETY: fills a writable row.
        unsafe { InitializeIpForwardEntry(&mut r) };
        r.InterfaceLuid = self.luid;
        r.DestinationPrefix.Prefix = inet(to);
        r.DestinationPrefix.PrefixLength = 32;
        // On-link: no gateway.
        r.NextHop = inet(Ipv4Addr::UNSPECIFIED);
        r.Metric = 0;
        r
    }

    pub fn add_route(&mut self, to: Ipv4Addr) -> io::Result<()> {
        // SAFETY: an initialised row.
        check(unsafe { CreateIpForwardEntry2(&self.route(to)) })
    }

    pub fn remove_route(&mut self, to: Ipv4Addr) -> io::Result<()> {
        // SAFETY: an initialised row.
        check(unsafe { DeleteIpForwardEntry2(&self.route(to)) })
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: a live event.
        unsafe { SetEvent(self.session.stop) };
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }
}

fn set_mtu(luid: NET_LUID_LH, mtu: u16) -> io::Result<()> {
    let mut r = MIB_IPINTERFACE_ROW { Family: AF_INET, InterfaceLuid: luid, ..Default::default() };
    // SAFETY: a writable row naming the interface.
    check(unsafe { GetIpInterfaceEntry(&mut r) })?;
    r.NlMtu = mtu.into();
    r.DadTransmits = 0;
    // Windows refuses its own value here for IPv4.
    r.SitePrefixLength = 0;
    // SAFETY: the row Windows just filled.
    check(unsafe { SetIpInterfaceEntry(&mut r) })
}

fn set_address(luid: NET_LUID_LH, addr: Ipv4Addr) -> io::Result<()> {
    let mut r = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: fills a writable row.
    unsafe { InitializeUnicastIpAddressEntry(&mut r) };
    r.InterfaceLuid = luid;
    r.Address = inet(addr);
    r.OnLinkPrefixLength = 32;
    // Usable at once: nobody else is on this "network".
    r.DadState = IpDadStatePreferred;
    // SAFETY: an initialised row.
    check(unsafe { CreateUnicastIpAddressEntry(&r) })
}

/// The interface that traffic to `to` leaves by, and from which address.
pub fn route(to: Ipv4Addr) -> Option<(u32, Ipv4Addr)> {
    let (mut route, mut source) = (MIB_IPFORWARD_ROW2::default(), SOCKADDR_INET::default());
    // SAFETY: both results are writable; the optional arguments are null.
    let r = unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &inet(to), 0, &mut route, &mut source) };
    // SAFETY: an IPv4 destination has an IPv4 source.
    (r == NO_ERROR).then(|| (route.InterfaceIndex, Ipv4Addr::from(u32::from_be(unsafe { source.Ipv4.sin_addr.S_un.S_addr }))))
}

/// Makes a socket send by this interface whatever the routes say; 0 goes back
/// to the routes.
pub fn bind_interface<S: AsRawSocket>(s: &S, index: u32) -> io::Result<()> {
    // For IPv4 in network byte order.
    let v = index.to_be();
    // SAFETY: setsockopt with a valid 32-bit option on a live socket.
    let r = unsafe { setsockopt(s.as_raw_socket() as _, IPPROTO_IP, IP_UNICAST_IF, (&raw const v).cast(), 4) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bound_socket_still_reaches_its_interface() {
        // Loopback is interface 1 on every Windows.
        assert_eq!(route(Ipv4Addr::LOCALHOST), Some((1, Ipv4Addr::LOCALHOST)));
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        for index in [1, 0] {
            bind_interface(&s, index).unwrap();
            s.send_to(b"x", server.local_addr().unwrap()).unwrap();
            assert_eq!(server.recv(&mut [0; 4]).unwrap(), 1);
        }
    }
}
