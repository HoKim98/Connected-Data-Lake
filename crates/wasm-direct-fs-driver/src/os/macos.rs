//! The macFUSE FSKit channel. Its requests arrive through the library's
//! virtual channel, which has no descriptor that eDMA can read directly.

use alloc::boxed::Box;
use core::{
    ffi::{CStr, c_char, c_int, c_void},
    mem::transmute,
    ptr::{self, NonNull},
    sync::atomic::{AtomicPtr, Ordering},
};

use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    path::PathBuf,
    result::Result,
};

const LIBRARY_PATH: &CStr = c"MACFUSE_LIBRARY_PATH";
const OPTIONS: &CStr = c"backend=fskit";
const SESSION_OPTIONS: &CStr = c"big_writes,max_write=131072";
const RTLD_NOW: c_int = 2;
const RTLD_NODELETE: c_int = 0x80;
const MNT_FORCE: c_int = 0x0008_0000;
const ENODEV: c_int = 19;
const ENOENT: c_int = 2;

#[link(name = "System")]
unsafe extern "C" {
    fn getenv(name: *const c_char) -> *const c_char;
    // libfuse expects argv[0]. The kernel C library exposes the current
    // process name; the guest process operations have no equivalent query.
    fn getprogname() -> *const c_char;
    fn dlopen(path: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn unmount(path: *const c_char, flags: c_int) -> c_int;
}

#[repr(C)]
struct Args {
    count: c_int,
    items: *mut *mut c_char,
    allocated: c_int,
}

#[repr(C)]
struct IoVec {
    base: *const u8,
    size: usize,
}

#[repr(C)]
struct LowLevelOps {
    // Unused callbacks preceding read in libfuse 2's fuse_lowlevel_ops.
    unused: [*const c_void; 15],
    read: unsafe extern "C" fn(*mut c_void, u64, usize, i64, *mut c_void),
}

#[repr(C)]
struct FuseBuffer {
    size: usize,
    flags: c_int,
    memory: *const u8,
    fd: c_int,
    position: i64,
}

#[repr(C)]
struct FuseBuffers {
    count: usize,
    index: usize,
    offset: usize,
    buffer: FuseBuffer,
}

type Mount = unsafe extern "C" fn(*const c_char, *mut Args) -> *mut c_void;
type Unmount = unsafe extern "C" fn(*const c_char, *mut c_void);
type FreeArgs = unsafe extern "C" fn(*mut Args);
type NewSession = unsafe extern "C" fn(
    *mut Args,
    *const c_void,
    usize,
    *mut c_void,
) -> *mut c_void;
type AddChannel = unsafe extern "C" fn(*mut c_void, *mut c_void);
type Close = unsafe extern "C" fn(*mut c_void);
type Receive = unsafe extern "C" fn(*mut *mut c_void, *mut u8, usize) -> c_int;
type Send = unsafe extern "C" fn(*mut c_void, *const IoVec, usize) -> c_int;
type Process = unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut c_void);
type UserData = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type ReplyData =
    unsafe extern "C" fn(*mut c_void, *mut FuseBuffers, c_int) -> c_int;
type ReplyError = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;

static REQUEST_USER_DATA: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

unsafe extern "C" fn record_read(
    request: *mut c_void,
    _: u64,
    _: usize,
    _: i64,
    _: *mut c_void,
) {
    // SAFETY: Channel::open installs this symbol before registering read.
    let get = unsafe {
        transmute::<*mut c_void, UserData>(
            REQUEST_USER_DATA.load(Ordering::Acquire),
        )
    };
    // SAFETY: libfuse passes the active request and returns the stable pointer
    // to this session's read slot. Its worker processes one request at a time.
    unsafe { get(request).cast::<*mut c_void>().write(request) };
}

struct Library(NonNull<c_void>);

impl Library {
    fn open() -> Result<Self> {
        // Disk Arbitration can call into macFUSE after a volume detaches.
        // Keep its code mapped until the process exits.
        // SAFETY: the variable name is a static C string. The process reads
        // the startup environment without changing it.
        let configured = unsafe { getenv(LIBRARY_PATH.as_ptr()) };
        if configured.is_null() {
            bail!(
                NotFound,
                "set MACFUSE_LIBRARY_PATH to the installed macFUSE library"
            );
        }
        // SAFETY: getenv returned a non-null, NUL-terminated value.
        let path = unsafe { CStr::from_ptr(configured) };
        if !path.to_bytes().starts_with(b"/") {
            bail!(InvalidInput, "MACFUSE_LIBRARY_PATH must be absolute");
        }
        // SAFETY: path is an absolute, NUL-terminated library path.
        let handle = unsafe { dlopen(path.as_ptr(), RTLD_NOW | RTLD_NODELETE) };
        NonNull::new(handle)
            .map(Self)
            .ok_or_else(|| ErrorKind::NotFound.into())
    }

    fn symbol(&self, name: &CStr) -> Result<*mut c_void> {
        // SAFETY: the handle stays open during the lookup.
        let symbol = unsafe { dlsym(self.0.as_ptr(), name.as_ptr()) };
        if symbol.is_null() {
            bail!(Unsupported, "macFUSE does not export {name:?}");
        }
        Ok(symbol)
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the handle is owned here and is closed once.
        unsafe { dlclose(self.0.as_ptr()) };
    }
}

/// A mounted FSKit channel and its session, used on the drive's worker.
pub(crate) struct Channel {
    _library: Library,
    point: PathBuf,
    channel: NonNull<c_void>,
    session: NonNull<c_void>,
    unmount: Unmount,
    end_session: Close,
    receive: Receive,
    send: Send,
    process: Process,
    pending_read: Box<*mut c_void>,
    reply_data: ReplyData,
    reply_error: ReplyError,
}

impl Channel {
    pub(crate) fn open(point: &str) -> Result<Self> {
        let point = PathBuf::try_from(point)?;
        // SAFETY: the process name is a C string owned by libSystem. The
        // process does not change its name and libfuse copies its arguments.
        let program = unsafe { getprogname() };
        if program.is_null() {
            bail!(NotFound, "macOS did not report the mount worker name");
        }
        let library = Library::open()?;
        macro_rules! resolve {
            ($name:literal, $signature:ty) => {{
                let address = library.symbol($name)?;
                // SAFETY: the type is the libfuse 2 signature of the named
                // symbol.
                unsafe { transmute::<*mut c_void, $signature>(address) }
            }};
        }
        let mount = resolve!(c"fuse_mount", Mount);
        let unmount = resolve!(c"fuse_unmount", Unmount);
        let free_args = resolve!(c"fuse_opt_free_args", FreeArgs);
        let new_session = resolve!(c"fuse_lowlevel_new", NewSession);
        let add_channel = resolve!(c"fuse_session_add_chan", AddChannel);
        let end_session = resolve!(c"fuse_session_destroy", Close);
        let receive = resolve!(c"fuse_chan_recv", Receive);
        let send = resolve!(c"fuse_chan_send", Send);
        let process = resolve!(c"fuse_session_process", Process);
        let reply_data = resolve!(c"fuse_reply_data", ReplyData);
        let reply_error = resolve!(c"fuse_reply_err", ReplyError);
        REQUEST_USER_DATA
            .store(library.symbol(c"fuse_req_userdata")?, Ordering::Release);

        let mut items = [
            program.cast_mut(),
            c"-o".as_ptr().cast_mut(),
            SESSION_OPTIONS.as_ptr().cast_mut(),
            ptr::null_mut(),
        ];
        let mut args = Args {
            count: 3,
            items: items.as_mut_ptr(),
            allocated: 0,
        };
        let operations = LowLevelOps {
            unused: [ptr::null(); 15],
            read: record_read,
        };
        let mut pending_read = Box::new(ptr::null_mut::<c_void>());
        // SAFETY: libfuse copies the operations table. The context remains
        // allocated for the session's lifetime.
        let session = unsafe {
            let session = new_session(
                &mut args,
                ptr::from_ref(&operations).cast(),
                size_of::<LowLevelOps>(),
                ptr::from_mut(pending_read.as_mut()).cast(),
            );
            free_args(&mut args);
            session
        };
        let session = NonNull::new(session).ok_or(ErrorKind::Other)?;

        let mut items = [
            program.cast_mut(),
            c"-o".as_ptr().cast_mut(),
            OPTIONS.as_ptr().cast_mut(),
            ptr::null_mut(),
        ];
        let mut args = Args {
            count: 3,
            items: items.as_mut_ptr(),
            allocated: 0,
        };
        // SAFETY: the mount point and argument strings live until the call
        // returns.
        let channel = unsafe {
            let channel = mount(point.as_ptr(), &mut args);
            free_args(&mut args);
            channel
        };
        let Some(channel) = NonNull::new(channel) else {
            unsafe { end_session(session.as_ptr()) };
            bail!(Other, "macFUSE could not mount at {point:?}");
        };
        // SAFETY: both newly allocated handles belong to this worker.
        unsafe { add_channel(session.as_ptr(), channel.as_ptr()) };
        Ok(Self {
            _library: library,
            point,
            channel,
            session,
            unmount,
            end_session,
            receive,
            send,
            process,
            pending_read,
            reply_data,
            reply_error,
        })
    }

    pub(crate) fn read(&mut self, request: &mut [u8]) -> Result<Option<usize>> {
        let mut channel = self.channel.as_ptr();
        // SAFETY: the channel is live and the buffer is writable for its size.
        let count = unsafe {
            (self.receive)(&mut channel, request.as_mut_ptr(), request.len())
        };
        if count == 0 || count == -ENODEV {
            return Ok(None);
        }
        match usize::try_from(count) {
            Ok(count) if count <= request.len() => Ok(Some(count)),
            _ => bail!(Other, "macFUSE channel read returned {count}"),
        }
    }

    pub(crate) fn write(&self, header: &[u8], payload: &[u8]) -> Result<()> {
        let data = [header, payload].map(|bytes| IoVec {
            base: bytes.as_ptr(),
            size: bytes.len(),
        });
        let count = if payload.is_empty() { 1 } else { 2 };
        // SAFETY: the channel and the borrowed bytes live through this call.
        let result =
            unsafe { (self.send)(self.channel.as_ptr(), data.as_ptr(), count) };
        Self::sent(result)
    }

    pub(crate) fn process(&mut self, request: &[u8]) {
        // SAFETY: the message came from the channel, and the session owns
        // its callback context for the duration of this call.
        unsafe {
            (self.process)(
                self.session.as_ptr(),
                request.as_ptr(),
                request.len(),
                self.channel.as_ptr(),
            );
        }
    }

    /// macFUSE 5.5 can lose large FSKit reads sent through fuse_chan_send.
    /// Use its data-buffer reply for each read.
    pub(crate) fn write_read(&mut self, data: &[u8], error: i32) -> Result<()> {
        let read =
            core::mem::replace(self.pending_read.as_mut(), ptr::null_mut());
        let read = NonNull::new(read).ok_or(ErrorKind::InvalidData)?;
        let mut buffers = FuseBuffers {
            count: 1,
            index: 0,
            offset: 0,
            buffer: FuseBuffer {
                size: data.len(),
                flags: 0,
                memory: data.as_ptr(),
                fd: -1,
                position: 0,
            },
        };
        // SAFETY: the pending request belongs to this session and is
        // consumed once. The memory-backed buffer lives through the call.
        let result = unsafe {
            if error == 0 {
                (self.reply_data)(read.as_ptr(), &mut buffers, 0)
            } else {
                (self.reply_error)(read.as_ptr(), -error)
            }
        };
        Self::sent(result)
    }

    fn sent(result: c_int) -> Result<()> {
        if result == 0 || result == -ENOENT {
            return Ok(());
        }
        bail!(Other, "macFUSE channel write returned {result}");
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        // SAFETY: the handles belong to this channel and libfuse is still
        // loaded.
        unsafe {
            (self.unmount)(self.point.as_ptr(), self.channel.as_ptr());
            (self.end_session)(self.session.as_ptr());
        }
    }
}

pub(crate) fn detach(point: &str) -> Result<()> {
    let point = PathBuf::try_from(point)?;
    // SAFETY: the path is a live C string naming the drive.
    if unsafe { unmount(point.as_ptr(), MNT_FORCE) } != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}
