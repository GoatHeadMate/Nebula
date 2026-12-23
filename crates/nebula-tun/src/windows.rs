//! Windows `Wintun` (`wintun.dll` dynamic loader) virtual interface backend and
//! cross-platform `netsh` / `route` command helpers.

use ipnet::{Ipv4Net, Ipv6Net};

/// Generates Windows `netsh` and `route` commands to configure a Wintun adapter.
pub fn windows_configure_commands(
    name: &str,
    ipv4_cidr: Ipv4Net,
    ipv6_cidr: Option<Ipv6Net>,
    mtu: u16,
    auto_route: bool,
    strict_route: bool,
) -> Vec<Vec<String>> {
    let addr = ipv4_cidr.addr().to_string();
    let mask = ipv4_cidr.netmask().to_string();
    let mut cmds = vec![
        vec![
            "netsh".into(),
            "interface".into(),
            "ip".into(),
            "set".into(),
            "address".into(),
            format!("name={name}"),
            "static".into(),
            addr,
            mask,
        ],
        vec![
            "netsh".into(),
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "subinterface".into(),
            name.into(),
            format!("mtu={mtu}"),
            "store=active".into(),
        ],
    ];
    if let Some(v6) = ipv6_cidr {
        cmds.push(vec![
            "netsh".into(),
            "interface".into(),
            "ipv6".into(),
            "add".into(),
            "address".into(),
            name.into(),
            v6.to_string(),
        ]);
    }
    if auto_route {
        let gw = ipv4_cidr.addr().to_string();
        if strict_route {
            for (net, mask) in [("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")] {
                cmds.push(vec![
                    "route".into(),
                    "add".into(),
                    net.into(),
                    "mask".into(),
                    mask.into(),
                    gw.clone(),
                    "metric".into(),
                    "1".into(),
                ]);
            }
        } else {
            cmds.push(vec![
                "route".into(),
                "add".into(),
                "0.0.0.0".into(),
                "mask".into(),
                "0.0.0.0".into(),
                gw,
                "metric".into(),
                "1".into(),
            ]);
        }
        if ipv6_cidr.is_some() {
            let prefixes: &[&str] = if strict_route {
                &["::/1", "8000::/1"]
            } else {
                &["::/0"]
            };
            for prefix in prefixes {
                cmds.push(vec![
                    "netsh".into(),
                    "interface".into(),
                    "ipv6".into(),
                    "add".into(),
                    "route".into(),
                    (*prefix).into(),
                    name.into(),
                    "metric=1".into(),
                    "store=active".into(),
                ]);
            }
        }
    }
    cmds
}

/// Generates Windows `route delete` / `netsh` commands tearing down routes installed by
/// [`windows_configure_commands`].
pub fn windows_teardown_commands(
    name: &str,
    ipv6_cidr: Option<Ipv6Net>,
    auto_route: bool,
    strict_route: bool,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if auto_route {
        if strict_route {
            for net in ["0.0.0.0", "128.0.0.0"] {
                cmds.push(vec![
                    "route".into(),
                    "delete".into(),
                    net.into(),
                    "mask".into(),
                    "128.0.0.0".into(),
                ]);
            }
        } else {
            cmds.push(vec![
                "route".into(),
                "delete".into(),
                "0.0.0.0".into(),
                "mask".into(),
                "0.0.0.0".into(),
            ]);
        }
        if ipv6_cidr.is_some() {
            let prefixes: &[&str] = if strict_route {
                &["::/1", "8000::/1"]
            } else {
                &["::/0"]
            };
            for prefix in prefixes {
                cmds.push(vec![
                    "netsh".into(),
                    "interface".into(),
                    "ipv6".into(),
                    "delete".into(),
                    "route".into(),
                    (*prefix).into(),
                    name.into(),
                ]);
            }
        }
    }
    cmds
}

#[cfg(any(windows, test))]
mod receive;

#[cfg(windows)]
use receive::{ReadRing, RingReader};

/// Native Windows `Wintun` adapter dynamically loading `wintun.dll` at runtime.
#[cfg(target_os = "windows")]
pub struct WindowsWintunDevice {
    name: String,
    reader: RingReader<WintunSession>,
}

// Keep all DLL pointers, the adapter and its session alive together, including
// while a cancelled receive still has a blocking event wait in flight.
#[cfg(windows)]
struct WintunSession {
    module: *mut core::ffi::c_void,
    adapter: *mut core::ffi::c_void,
    session: *mut core::ffi::c_void,
    read_event: *mut core::ffi::c_void,
    fn_close_adapter: unsafe extern "system" fn(*mut core::ffi::c_void),
    fn_end_session: unsafe extern "system" fn(*mut core::ffi::c_void),
    fn_recv_packet: unsafe extern "system" fn(*mut core::ffi::c_void, *mut u32) -> *mut u8,
    fn_release_packet: unsafe extern "system" fn(*mut core::ffi::c_void, *const u8),
    fn_alloc_send: unsafe extern "system" fn(*mut core::ffi::c_void, u32) -> *mut u8,
    fn_send_packet: unsafe extern "system" fn(*mut core::ffi::c_void, *const u8),
    fn_free_library: unsafe extern "system" fn(*mut core::ffi::c_void) -> i32,
    fn_wait_for_single_object: unsafe extern "system" fn(*mut core::ffi::c_void, u32) -> u32,
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
// SAFETY: Wintun supports concurrent sends and receives. The owned handles
// remain valid until the final Arc drops, after all calls have returned.
unsafe impl Send for WintunSession {}
#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
unsafe impl Sync for WintunSession {}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
impl WindowsWintunDevice {
    /// Dynamically loads `wintun.dll`, creates/opens the adapter named `name`, and starts a session.
    pub fn open(name: &str) -> nebula_core::Result<Self> {
        use std::ffi::CString;

        use nebula_core::NebulaError;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut core::ffi::c_void;
            fn GetProcAddress(
                h_module: *mut core::ffi::c_void,
                lp_proc_name: *const i8,
            ) -> *mut core::ffi::c_void;
            fn FreeLibrary(h_lib_module: *mut core::ffi::c_void) -> i32;
            fn WaitForSingleObject(h_handle: *mut core::ffi::c_void, dw_ms: u32) -> u32;
        }

        type FnCreateAdapter =
            unsafe extern "system" fn(*const u16, *const u16, *const u8) -> *mut core::ffi::c_void;
        type FnStartSession =
            unsafe extern "system" fn(*mut core::ffi::c_void, u32) -> *mut core::ffi::c_void;
        type FnGetReadWaitEvent =
            unsafe extern "system" fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void;

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        let dll_name = wide("wintun.dll");
        let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
        if module.is_null() {
            return Err(NebulaError::Unsupported(
                "wintun.dll not found in PATH or system directory".into(),
            ));
        }

        macro_rules! load_sym {
            ($sym:literal, $ty:ty) => {{
                let cname = CString::new($sym).unwrap();
                let ptr = unsafe { GetProcAddress(module, cname.as_ptr()) };
                if ptr.is_null() {
                    unsafe { FreeLibrary(module) };
                    return Err(NebulaError::Unsupported(format!(
                        "missing Wintun symbol: {}",
                        $sym
                    )));
                }
                unsafe { std::mem::transmute::<*mut core::ffi::c_void, $ty>(ptr) }
            }};
        }

        let fn_create = load_sym!("WintunCreateAdapter", FnCreateAdapter);
        let fn_close_adapter = load_sym!(
            "WintunCloseAdapter",
            unsafe extern "system" fn(*mut core::ffi::c_void)
        );
        let fn_start_session = load_sym!("WintunStartSession", FnStartSession);
        let fn_end_session = load_sym!(
            "WintunEndSession",
            unsafe extern "system" fn(*mut core::ffi::c_void)
        );
        let fn_get_event = load_sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent);
        let fn_recv_packet = load_sym!(
            "WintunReceivePacket",
            unsafe extern "system" fn(*mut core::ffi::c_void, *mut u32) -> *mut u8
        );
        let fn_release_packet = load_sym!(
            "WintunReleaseReceivePacket",
            unsafe extern "system" fn(*mut core::ffi::c_void, *const u8)
        );
        let fn_alloc_send = load_sym!(
            "WintunAllocateSendPacket",
            unsafe extern "system" fn(*mut core::ffi::c_void, u32) -> *mut u8
        );
        let fn_send_packet = load_sym!(
            "WintunSendPacket",
            unsafe extern "system" fn(*mut core::ffi::c_void, *const u8)
        );

        let wname = wide(name);
        let wtype = wide("Nebula");
        let adapter = unsafe { fn_create(wname.as_ptr(), wtype.as_ptr(), std::ptr::null()) };
        if adapter.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { FreeLibrary(module) };
            return Err(NebulaError::Io(err));
        }

        // 4 MiB ring buffer capacity per Wintun guidelines.
        let session = unsafe { fn_start_session(adapter, 0x40_0000) };
        if session.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                fn_close_adapter(adapter);
                FreeLibrary(module);
            }
            return Err(NebulaError::Io(err));
        }
        let read_event = unsafe { fn_get_event(session) };

        let handles = WintunSession {
            module,
            adapter,
            session,
            read_event,
            fn_close_adapter,
            fn_end_session,
            fn_recv_packet,
            fn_release_packet,
            fn_alloc_send,
            fn_send_packet,
            fn_free_library: FreeLibrary,
            fn_wait_for_single_object: WaitForSingleObject,
        };
        if read_event.is_null() {
            return Err(NebulaError::Io(std::io::Error::last_os_error()));
        }
        Ok(Self {
            name: name.to_string(),
            reader: RingReader::new(handles),
        })
    }

    /// Returns the Wintun adapter name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

#[cfg(target_os = "windows")]
#[allow(unsafe_code)]
impl Drop for WintunSession {
    fn drop(&mut self) {
        unsafe {
            (self.fn_end_session)(self.session);
            (self.fn_close_adapter)(self.adapter);
            let _ = (self.fn_free_library)(self.module);
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
impl ReadRing for WintunSession {
    fn try_read(&self, spares: &mut Vec<Vec<u8>>) -> std::io::Result<Option<Vec<u8>>> {
        const ERROR_NO_MORE_ITEMS: i32 = 259;
        let mut size = 0;
        let ptr = unsafe { (self.fn_recv_packet)(self.session, &mut size) };
        if ptr.is_null() {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(ERROR_NO_MORE_ITEMS) => Ok(None),
                _ => Err(err),
            };
        }
        // SAFETY: ReceivePacket lends us this range until ReleaseReceivePacket.
        // No await or reference into the driver ring escapes this call.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, size as usize) };
        let packet = receive::copy_packet(bytes, spares);
        unsafe { (self.fn_release_packet)(self.session, ptr) };
        Ok(Some(packet))
    }

    fn wait_readable(&self) -> std::io::Result<()> {
        // A bounded wait lets the last session reference go on cancellation.
        // Both a signal and timeout require re-checking the ring.
        match unsafe { (self.fn_wait_for_single_object)(self.read_event, 100) } {
            0 | 258 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[async_trait::async_trait]
impl crate::device::PacketTransport for WindowsWintunDevice {
    async fn recv_packet(&self) -> nebula_core::Result<Vec<u8>> {
        Ok(self.reader.recv_one().await?)
    }

    async fn recv_packets(
        &self,
        batch: &mut Vec<Vec<u8>>,
        max: usize,
    ) -> nebula_core::Result<usize> {
        Ok(self.reader.recv(batch, max, &mut Vec::new()).await?)
    }

    fn reuses_rx_buffers(&self) -> bool {
        true
    }

    async fn recv_packets_reusing(
        &self,
        batch: &mut Vec<Vec<u8>>,
        max: usize,
        spares: &mut Vec<Vec<u8>>,
    ) -> nebula_core::Result<usize> {
        Ok(self.reader.recv(batch, max, spares).await?)
    }

    async fn send_packet(&self, pkt: &[u8]) -> nebula_core::Result<()> {
        let ring = &self.reader.ring;
        let len = u16::try_from(pkt.len())
            .map_err(|_| nebula_core::NebulaError::Protocol("Wintun packet too large".into()))?;
        let ptr = unsafe { (ring.fn_alloc_send)(ring.session, u32::from(len)) };
        if ptr.is_null() {
            return Err(nebula_core::NebulaError::Io(std::io::Error::last_os_error()));
        }
        unsafe {
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), ptr, pkt.len());
            (ring.fn_send_packet)(ring.session, ptr);
        }
        Ok(())
    }
}
