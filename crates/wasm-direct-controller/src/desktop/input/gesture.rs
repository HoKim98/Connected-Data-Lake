//! XInput2 tracks only a left-button gesture and its Escape cancellation.
//! No key text or pointer motion is retained. Like the clipboard selection
//! watcher, this owns a private, nonblocking XCB event connection.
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
#[derive(Clone, Copy)]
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
#[repr(C)]
struct Version {
    response: u8,
    pad: u8,
    sequence: u16,
    length: u32,
    major: u16,
    minor: u16,
}
#[repr(C)]
struct Mask {
    device: u16,
    length: u16,
    events: u32,
}
#[repr(C)]
struct Event {
    response: u8,
    extension: u8,
    sequence: u16,
    length: u32,
    kind: u16,
    device: u16,
    time: u32,
    detail: u32,
}
#[repr(C)]
struct Mapping {
    response: u8,
    symbols: u8,
    sequence: u16,
    length: u32,
}

pub struct Gesture {
    connection: Connection,
    disconnect: unsafe extern "C" fn(Connection),
    poll: unsafe extern "C" fn(Connection) -> *mut u8,
    error: unsafe extern "C" fn(Connection) -> c_int,
    opcode: u8,
    escape: [bool; 256],
    revision: u64,
    held: bool,
    cancelled: bool,
    consumed: bool,
    _xcb: Library,
    _input: Library,
}
// As in Selection, the private connection is accessed only under its mutex.
unsafe impl Send for Gesture {}
impl Gesture {
    pub fn new() -> Result<Self> {
        let xcb = Library::open(c"libxcb.so.1")?;
        let input = Library::open(c"libxcb-xinput.so.0")?;
        // SAFETY: These layouts and signatures follow xcb.h, xproto.h and
        // xinput.h. Both libraries outlive the connection and its functions.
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
                opcode: 0,
                escape: [false; 256],
                revision: 0,
                held: false,
                cancelled: true,
                consumed: true,
                _xcb: xcb,
                _input: input,
            };
            let mut screen = 0;
            value.connection = connect(ptr::null(), &mut screen);
            if value.connection.is_null()
                || (value.error)(value.connection) != 0
            {
                bail!(
                    NotFound,
                    "the desktop gesture connection is unavailable"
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
                value._input.symbol(c"xcb_input_id")?,
            );
            if extension.is_null() || (*extension).present == 0 {
                bail!(NotFound, "XInput2 gesture events are unavailable");
            }
            value.opcode = (*extension).opcode;
            let query: unsafe extern "C" fn(Connection, u16, u16) -> Cookie =
                mem::transmute(
                    value._input.symbol(c"xcb_input_xi_query_version")?,
                );
            let reply: unsafe extern "C" fn(
                Connection,
                Cookie,
                *mut *mut c_void,
            ) -> *mut Version = mem::transmute(
                value._input.symbol(c"xcb_input_xi_query_version_reply")?,
            );
            let result = reply(
                value.connection,
                query(value.connection, 2, 1),
                ptr::null_mut(),
            );
            if result.is_null() {
                bail!(NotFound, "XInput2 version negotiation failed");
            }
            let version = ((*result).major, (*result).minor);
            libc::free(result.cast());
            // XI 2.1 delivers raw events even during the browser's grab.
            if version < (2, 1) {
                bail!(NotFound, "desktop gestures require XInput 2.1");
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
            let select: unsafe extern "C" fn(
                Connection,
                u32,
                u16,
                *const Mask,
            ) -> Cookie = mem::transmute(
                value._input.symbol(c"xcb_input_xi_select_events_checked")?,
            );
            let check: unsafe extern "C" fn(Connection, Cookie) -> *mut c_void =
                mem::transmute(value._xcb.symbol(c"xcb_request_check")?);
            let mask = Mask {
                device: 1, // XIAllMasterDevices
                length: 1,
                events: (1 << 13) | (1 << 15) | (1 << 16),
            };
            let error = check(
                value.connection,
                select(value.connection, *roots.data, 1, &mask),
            );
            if !error.is_null() {
                libc::free(error);
                bail!(PermissionDenied, "the desktop rejected gesture events");
            }
            value.mapping()?;
            Ok(value)
        }
    }

    fn mapping(&mut self) -> Result<()> {
        // Only Escape keycodes are kept; mappings are freed after inspection.
        unsafe {
            let setup: unsafe extern "C" fn(Connection) -> *const u8 =
                mem::transmute(self._xcb.symbol(c"xcb_get_setup")?);
            let setup = setup(self.connection);
            // xcb_setup_t's min_keycode and max_keycode occupy bytes 34, 35.
            let first = *setup.add(34);
            let count = (*setup.add(35))
                .checked_sub(first)
                .and_then(|count| count.checked_add(1))
                .ok_or(ErrorKind::InvalidData)?;
            let query: unsafe extern "C" fn(Connection, u8, u8) -> Cookie =
                mem::transmute(self._xcb.symbol(c"xcb_get_keyboard_mapping")?);
            let reply: unsafe extern "C" fn(
                Connection,
                Cookie,
                *mut *mut c_void,
            ) -> *mut Mapping = mem::transmute(
                self._xcb.symbol(c"xcb_get_keyboard_mapping_reply")?,
            );
            let symbols: unsafe extern "C" fn(*const Mapping) -> *const u32 =
                mem::transmute(
                    self._xcb.symbol(c"xcb_get_keyboard_mapping_keysyms")?,
                );
            let result = reply(
                self.connection,
                query(self.connection, first, count),
                ptr::null_mut(),
            );
            if result.is_null() {
                bail!(NotFound, "the desktop key mapping is unavailable");
            }
            self.escape.fill(false);
            let width = usize::from((*result).symbols);
            if width > 0
                && (*result).length as usize >= usize::from(count) * width
            {
                let symbols = symbols(result);
                for key in 0..usize::from(count) {
                    self.escape[usize::from(first) + key] =
                        (0..width).any(|column| {
                            *symbols.add(key * width + column) == 0xff1b
                        });
                }
            }
            libc::free(result.cast());
            if !self.escape.iter().any(|escape| *escape) {
                bail!(NotFound, "the desktop Escape key is unavailable");
            }
        }
        Ok(())
    }

    pub fn update(&mut self) -> Result<()> {
        unsafe {
            if (self.error)(self.connection) != 0 {
                return Err(ErrorKind::BrokenPipe.into());
            }
            for _ in 0..1024 {
                let event = (self.poll)(self.connection);
                if event.is_null() {
                    return Ok(());
                }
                let kind = *event & 0x7f;
                if kind == 35 {
                    let event = &*event.cast::<Event>();
                    if event.extension == self.opcode {
                        match event.kind {
                            13 if self.escape.get(event.detail as usize)
                                == Some(&true) =>
                            {
                                self.cancelled = true;
                            }
                            15 => {
                                self.revision = self.revision.wrapping_add(1);
                                self.held = event.detail == 1;
                                self.cancelled = !self.held;
                                self.consumed = !self.held;
                            }
                            16 if event.detail == 1 => self.held = false,
                            _ => (),
                        }
                    }
                }
                libc::free(event.cast());
                if kind == 34 {
                    self.cancelled = true;
                    self.mapping()?;
                } else if kind == 0 {
                    bail!(
                        Other,
                        "the gesture connection reported a protocol error"
                    );
                }
            }
        }
        // Do not authorize a drop from an incomplete input event sequence.
        self.cancelled = true;
        Err(ErrorKind::WouldBlock.into())
    }

    pub fn take(&mut self) -> Result<Option<u64>> {
        self.update()?;
        if self.held || self.cancelled || self.consumed {
            return Ok(None);
        }
        self.consumed = true;
        Ok(Some(self.revision))
    }

    pub fn current(&mut self, revision: u64) -> Result<bool> {
        self.update()?;
        Ok(revision == self.revision && !self.held && !self.cancelled)
    }
}
impl Drop for Gesture {
    fn drop(&mut self) {
        if !self.connection.is_null() {
            unsafe { (self.disconnect)(self.connection) };
        }
    }
}
