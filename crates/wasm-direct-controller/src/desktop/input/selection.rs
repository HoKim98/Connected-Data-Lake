//! XFIXES selection notifications. Only clipboard ownership events are read;
//! clipboard contents stay in the platform adapter.
use super::Library;
use core::{
    ffi::{c_char, c_int, c_void},
    mem, ptr,
};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

type Connection = *mut c_void;
#[derive(Copy, Clone)]
#[repr(C)]
struct Cookie {
    sequence: u32,
}
#[repr(C)]
struct Iterator {
    data: *const u32,
    remaining: c_int,
    index: c_int,
}
#[repr(C)]
struct Reply {
    response: u8,
    pad: u8,
    sequence: u16,
    length: u32,
    value: u32,
}
#[repr(C)]
struct Extension {
    response: u8,
    pad: u8,
    sequence: u16,
    length: u32,
    present: u8,
    opcode: u8,
    event: u8,
    error: u8,
}

pub struct Selection {
    connection: Connection,
    disconnect: unsafe extern "C" fn(Connection),
    poll: unsafe extern "C" fn(Connection) -> *mut u8,
    error: unsafe extern "C" fn(Connection) -> c_int,
    event: u8,
    revision: u64,
    _xcb: Library,
    _fixes: Library,
}
// A private XCB connection has no thread affinity. The clipboard mutex holds
// exclusive access, including disconnect, across every call.
unsafe impl Send for Selection {}
impl Selection {
    pub fn new() -> Result<Self> {
        let xcb = Library::open(c"libxcb.so.1")?;
        let fixes = Library::open(c"libxcb-xfixes.so.0")?;
        // SAFETY: Signatures and layouts follow xcb.h, xproto.h and xfixes.h.
        // Both libraries outlive the connection and its stored function
        // pointers.
        unsafe {
            let connect: unsafe extern "C" fn(
                *const c_char,
                *mut c_int,
            ) -> Connection = mem::transmute(xcb.symbol(c"xcb_connect")?);
            let mut value = Self {
                connection: ptr::null_mut(),
                disconnect: mem::transmute(xcb.symbol(c"xcb_disconnect")?),
                poll: mem::transmute(xcb.symbol(c"xcb_poll_for_event")?),
                error: mem::transmute(xcb.symbol(c"xcb_connection_has_error")?),
                event: 0,
                revision: 0,
                _xcb: xcb,
                _fixes: fixes,
            };
            let mut screen = 0;
            value.connection = connect(ptr::null(), &mut screen);
            if value.connection.is_null()
                || (value.error)(value.connection) != 0
            {
                bail!(
                    NotFound,
                    "the desktop selection connection is unavailable"
                );
            }
            let extension: unsafe extern "C" fn(
                Connection,
                *mut c_void,
            )
                -> *const Extension =
                mem::transmute(value._xcb.symbol(c"xcb_get_extension_data")?);
            let extension = extension(
                value.connection,
                value._fixes.symbol(c"xcb_xfixes_id")?,
            );
            if extension.is_null() || (*extension).present == 0 {
                bail!(
                    NotFound,
                    "XFIXES selection notifications are unavailable"
                );
            }
            value.event = (*extension).event;
            let query: unsafe extern "C" fn(Connection, u32, u32) -> Cookie =
                mem::transmute(
                    value._fixes.symbol(c"xcb_xfixes_query_version")?,
                );
            let reply: unsafe extern "C" fn(
                Connection,
                Cookie,
                *mut *mut c_void,
            ) -> *mut Reply = mem::transmute(
                value._fixes.symbol(c"xcb_xfixes_query_version_reply")?,
            );
            let result = reply(
                value.connection,
                query(value.connection, 5, 0),
                ptr::null_mut(),
            );
            if result.is_null() {
                bail!(NotFound, "XFIXES version negotiation failed");
            }
            let major = (*result).value;
            libc::free(result.cast());
            if major < 1 {
                bail!(
                    NotFound,
                    "XFIXES selection notifications require version one"
                );
            }
            let setup: unsafe extern "C" fn(Connection) -> *const c_void =
                mem::transmute(value._xcb.symbol(c"xcb_get_setup")?);
            let roots: unsafe extern "C" fn(*const c_void) -> Iterator =
                mem::transmute(value._xcb.symbol(c"xcb_setup_roots_iterator")?);
            let next: unsafe extern "C" fn(*mut Iterator) =
                mem::transmute(value._xcb.symbol(c"xcb_screen_next")?);
            let mut roots = roots(setup(value.connection));
            for _ in 0..screen {
                if roots.remaining > 0 {
                    next(&mut roots);
                }
            }
            if roots.remaining <= 0 || roots.data.is_null() {
                bail!(NotFound, "the desktop screen is unavailable");
            }
            let atom: unsafe extern "C" fn(
                Connection,
                u8,
                u16,
                *const c_char,
            ) -> Cookie =
                mem::transmute(value._xcb.symbol(c"xcb_intern_atom")?);
            let reply: unsafe extern "C" fn(
                Connection,
                Cookie,
                *mut *mut c_void,
            ) -> *mut Reply =
                mem::transmute(value._xcb.symbol(c"xcb_intern_atom_reply")?);
            let result = reply(
                value.connection,
                atom(value.connection, 0, 9, c"CLIPBOARD".as_ptr()),
                ptr::null_mut(),
            );
            if result.is_null() {
                bail!(NotFound, "the desktop clipboard is unavailable");
            }
            let atom = (*result).value;
            libc::free(result.cast());
            let select: unsafe extern "C" fn(
                Connection,
                u32,
                u32,
                u32,
            ) -> Cookie = mem::transmute(
                value
                    ._fixes
                    .symbol(c"xcb_xfixes_select_selection_input_checked")?,
            );
            let check: unsafe extern "C" fn(Connection, Cookie) -> *mut c_void =
                mem::transmute(value._xcb.symbol(c"xcb_request_check")?);
            let error = check(
                value.connection,
                select(value.connection, *roots.data, atom, 7),
            );
            if !error.is_null() {
                libc::free(error);
                bail!(
                    PermissionDenied,
                    "the desktop did not accept selection notifications"
                );
            }
            Ok(value)
        }
    }

    pub fn revision(&mut self) -> Result<u64> {
        unsafe {
            if (self.error)(self.connection) != 0 {
                return Err(ErrorKind::BrokenPipe.into());
            }
            loop {
                let event = (self.poll)(self.connection);
                if event.is_null() {
                    break;
                }
                let kind = *event & 0x7f;
                libc::free(event.cast());
                if kind == self.event {
                    self.revision = self.revision.wrapping_add(1);
                } else if kind == 0 {
                    bail!(
                        Other,
                        "the selection connection reported a protocol error"
                    );
                }
            }
        }
        Ok(self.revision)
    }
}
impl Drop for Selection {
    fn drop(&mut self) {
        if !self.connection.is_null() {
            unsafe {
                (self.disconnect)(self.connection);
            }
        }
    }
}
