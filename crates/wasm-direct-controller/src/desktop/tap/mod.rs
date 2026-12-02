//! The sound a macOS session plays, through a private tap of Core Audio in
//! the process of the controller.

mod consts;

use alloc::{boxed::Box, vec::Vec};
use core::{
    ffi::{CStr, c_void},
    mem::transmute_copy,
    pin::pin,
    ptr, slice,
};

use wasm_direct_core::{
    builtins::{socket, time},
    error::{Error, ErrorKind, bail},
    fd::{AsRawFd, OwnedFd, RawFd},
    futures::future::{Either, select},
    result::Result,
};

use crate::os::macos::{
    Address, AudioDeviceCreateIOProcID, AudioDeviceDestroyIOProcID,
    AudioDeviceStart, AudioDeviceStop, AudioObjectGetPropertyData, BufferList,
    dlsym, objc_autoreleasePoolPop, objc_autoreleasePoolPush, objc_getClass,
    objc_msgSend, sel_registerName, sendto, setsockopt,
};

use super::consts::START;

use self::consts::{
    ALLOC, ARRAY, ARRAY_OF, AUDIO_CAPTURE, CREATE_DEVICE, CREATE_TAP, DEFAULT,
    DESCRIPTION, DESTROY_DEVICE, DESTROY_TAP, DICTIONARY, DONTWAIT, DRIFT,
    FORMAT, FRAMES, GLOBAL, GRANTED, KEY_NAME, KEY_PRIVATE, KEY_TAPS, KEY_UID,
    MUTE, NAME, NO_SIGPIPE, NUMBER, PREFLIGHT, PRIVATE, RELEASE, SET_NAME,
    STRING, TAP_FORMAT, TAP_UID, UNMUTED, UUID,
};

/// An object of the Objective-C runtime.
type Id = *mut c_void;

/// The function of Core Audio that makes a tap or an aggregate device.
type Create = unsafe extern "C" fn(Id, *mut u32) -> i32;

/// The function of Core Audio that ends a tap or an aggregate device.
type Destroy = unsafe extern "C" fn(u32) -> i32;

/// The bytes of one stereo frame of 32-bit floats.
const FRAME: usize = 8;

/// The IOProc's socket and the queued PCM bytes it has yet to send.
struct Client {
    fd: RawFd,
    pending: Vec<u8>,
}

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다."
/// The private global tap of the sound of the session and its private
/// aggregate device in the process of the controller (the form of the tap of
/// the original controller), with the IOProc that hands each buffer of its
/// PCM to the sound pipeline once it stands; its drop stops the IOProc and
/// ends the device and the tap.
pub(super) struct Tap {
    client: *mut Client,
    destroy: (Destroy, Destroy),
    device: u32,
    io: Id,
    tap: u32,
}

impl Tap {
    /// Whether this macOS holds the taps of Core Audio (14.2 and later) and
    /// TCC grants the controller the sound of the session
    /// (`kTCCServiceAudioCapture`), read without a prompt through
    /// `TCCAccessPreflight`, whose zero names a grant: an IOProc of a tap
    /// without that grant waits on Core Audio without end
    /// (Datas-iMac.local: AudioDeviceCreateIOProcID held a thread of the
    /// runtime, so the pictures and the network of the controller stopped),
    /// so the screen offers its sound only with it.
    pub(super) fn available() -> bool {
        let preflight = symbol(PREFLIGHT);
        if symbol(CREATE_TAP).is_null() || preflight.is_null() {
            return false;
        }
        // SAFETY: the symbol names TCCAccessPreflight of TCC, which takes a
        // service and options.
        let preflight: unsafe extern "C" fn(Id, Id) -> i32 =
            unsafe { transmute_copy(&preflight) };
        // SAFETY: the pool stands until its pop right after.
        let pool = unsafe { objc_autoreleasePoolPush() };
        let service = string(AUDIO_CAPTURE);
        // SAFETY: `service` is a string of Foundation, a CFString alike.
        let answer = unsafe { preflight(service, ptr::null_mut()) };
        // SAFETY: `pool` is the pool of the push above.
        unsafe { objc_autoreleasePoolPop(pool) };
        answer == GRANTED
    }

    /// Opens the tap and its device and answers it beside the sample rate of
    /// its PCM of stereo 32-bit floats; a macOS without taps or a tap of
    /// another form answers `Unsupported`, and a status of Core Audio other
    /// than zero answers `Other`.
    pub(super) fn open() -> Result<(Self, u32)> {
        let names = [CREATE_TAP, CREATE_DEVICE, DESTROY_TAP, DESTROY_DEVICE];
        let found = names.map(symbol);
        if found.iter().any(|symbol| symbol.is_null()) || !Self::available() {
            bail!(Unsupported, "a macOS without the taps of Core Audio");
        }
        let [create_tap, create_device, destroy_tap, destroy_device] = found;
        // SAFETY: each symbol names the function of Core Audio of its name,
        // whose signature its type spells.
        let (create_tap, create_device, destroy): (Create, Create, _) = unsafe {
            let destroy: (Destroy, Destroy) = (
                transmute_copy(&destroy_tap),
                transmute_copy(&destroy_device),
            );
            (
                transmute_copy(&create_tap),
                transmute_copy(&create_device),
                destroy,
            )
        };
        let mut opened = Self {
            client: ptr::null_mut(),
            destroy,
            device: 0,
            io: ptr::null_mut(),
            tap: 0,
        };
        // SAFETY: the pool stands until its pop right after.
        let pool = unsafe { objc_autoreleasePoolPush() };
        let made = opened.make(create_tap, create_device);
        // SAFETY: `pool` is the pool of the push above.
        unsafe { objc_autoreleasePoolPop(pool) };
        made?;
        let rate = opened.rate()?;
        Ok((opened, rate))
    }

    /// Makes the tap of the whole sound of the session, private and leaving
    /// the sound on its output, through `create_tap`, and its private
    /// aggregate device with its clock in step through `create_device`.
    fn make(
        &mut self,
        create_tap: Create,
        create_device: Create,
    ) -> Result<()> {
        let (name, method) = ARRAY;
        let processes = object(class(name), method);
        let (name, method) = DESCRIPTION;
        let description = with(object(class(name), ALLOC), method, processes);
        if description.is_null() {
            bail!(Other, "the description of the tap");
        }
        with(description, SET_NAME, string(NAME));
        let flag: unsafe extern "C" fn(Id, Id, bool) = message();
        let mute: unsafe extern "C" fn(Id, Id, isize) = message();
        // SAFETY: `description` is a `CATapDescription`, whose methods take
        // these arguments.
        let status = unsafe {
            flag(description, selector(PRIVATE), true);
            mute(description, selector(MUTE), UNMUTED);
            create_tap(description, &raw mut self.tap)
        };
        object(description, RELEASE);
        if status != 0 || self.tap == 0 {
            bail!(Other, "the tap of the session: {status}");
        }
        let mut uid: Id = ptr::null_mut();
        let size = u32::try_from(size_of::<Id>()).unwrap_or(u32::MAX);
        property(self.tap, TAP_UID, (&raw mut uid).cast(), size)?;
        if uid.is_null() {
            bail!(Other, "the UID of the tap");
        }
        let (name, method) = NUMBER;
        let number: unsafe extern "C" fn(Id, Id, bool) -> Id = message();
        // SAFETY: `numberWithBool:` takes one boolean.
        let yes = unsafe { number(class(name), selector(method), true) };
        let tap = dictionary(&[string(KEY_UID), string(DRIFT)], &[uid, yes]);
        object(uid, RELEASE);
        let (name, method) = ARRAY_OF;
        let taps = with(class(name), method, tap);
        let (name, made, text) = UUID;
        let identifier = object(object(class(name), made), text);
        let keys = [KEY_NAME, KEY_UID, KEY_PRIVATE, KEY_TAPS].map(string);
        let config = dictionary(&keys, &[string(NAME), identifier, yes, taps]);
        // SAFETY: `config` is the dictionary of an aggregate device.
        let status = unsafe { create_device(config, &raw mut self.device) };
        if status != 0 || self.device == 0 {
            bail!(Other, "the device of the tap: {status}");
        }
        Ok(())
    }

    /// The sample rate of the PCM of the tap, stereo 32-bit floats, else
    /// `Unsupported`.
    fn rate(&self) -> Result<u32> {
        let mut format = [0_u8; FORMAT];
        let size = u32::try_from(FORMAT).unwrap_or(u32::MAX);
        property(self.tap, TAP_FORMAT, format.as_mut_ptr().cast(), size)?;
        let word = |at: usize| {
            let bytes = format.get(at..at + 4).unwrap_or_default();
            u32::from_ne_bytes(bytes.try_into().unwrap_or_default())
        };
        let rate =
            f64::from_ne_bytes(format[..8].try_into().unwrap_or_default());
        let (flags, channels, bits) = (word(12), word(28), word(32));
        if flags & 1 == 0
            || channels != 2
            || bits != 32
            || !(1.0..=384_000.0).contains(&rate)
        {
            bail!(
                Unsupported,
                "a tap of {rate} Hz, {channels} channels of {bits} bits, flags {flags:#x}"
            );
        }
        Ok(rate as u32)
    }

    /// Starts the IOProc that sends each buffer of the PCM, interleaved, to
    /// the socket `fd` without waiting, the socket marked `SO_NOSIGPIPE`.
    fn start(&mut self, fd: RawFd) -> Result<()> {
        let on = 1_i32;
        let (level, option) = NO_SIGPIPE;
        let length = u32::try_from(size_of::<i32>()).unwrap_or(u32::MAX);
        // SAFETY: `on` holds the `int` the option takes and lives through
        // the call.
        if unsafe {
            setsockopt(fd, level, option, (&raw const on).cast(), length)
        } < 0
        {
            return Err(Error::last_os_error());
        }
        let client = Client {
            fd,
            pending: Vec::with_capacity(FRAMES),
        };
        self.client = Box::into_raw(Box::new(client));
        // SAFETY: `client` outlives the IOProc, which the drop stops first.
        let status = unsafe {
            let client = self.client.cast();
            AudioDeviceCreateIOProcID(
                self.device,
                deliver,
                client,
                &raw mut self.io,
            )
        };
        if status != 0 {
            bail!(Other, "the IOProc of the tap: {status}");
        }
        // SAFETY: `io` is the IOProc of the device made above.
        let status = unsafe { AudioDeviceStart(self.device, self.io) };
        if status != 0 {
            bail!(Other, "the start of the IOProc of the tap: {status}");
        }
        Ok(())
    }

    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와
    // HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    /// Accepts the connection of the source of the sound pipeline on
    /// `listener` within `START`, sends it the PCM until the pipeline ends
    /// that connection, then ends the tap; a failure leaves one warning of
    /// tracing.
    pub(super) async fn feed(mut self, listener: OwnedFd) {
        let accepted = socket::accept(listener.as_raw_fd());
        let slept = time::sleep(START);
        let accepted = match select(pin!(accepted), pin!(slept)).await {
            Either::Left((accepted, _)) => accepted,
            Either::Right(_) => Err(ErrorKind::TimedOut.into()),
        };
        let _ = listener.close().await;
        let stream = match accepted {
            Ok(stream) => stream,
            Err(error) => {
                ::wasm_direct_core::tracing::warn!(
                    "failed to connect the sound of the session: {error}"
                );
                return;
            }
        };
        match self.start(stream.as_raw_fd()) {
            Ok(()) => {
                let mut ended = Vec::<u8>::new();
                let fd = stream.as_raw_fd();
                let _ = socket::recv(fd, &mut ended, 1, true).await;
            }
            Err(error) => ::wasm_direct_core::tracing::warn!(
                "failed to start the sound of the session: {error}"
            ),
        }
        drop(self);
        let _ = stream.close().await;
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        let (destroy_tap, destroy_device) = self.destroy;
        // SAFETY: each value names what this tap made, and the IOProc stops
        // before its client leaves.
        unsafe {
            if !self.io.is_null() {
                AudioDeviceStop(self.device, self.io);
                AudioDeviceDestroyIOProcID(self.device, self.io);
            }
            if self.device != 0 {
                destroy_device(self.device);
            }
            if self.tap != 0 {
                destroy_tap(self.tap);
            }
            if !self.client.is_null() {
                drop(Box::from_raw(self.client));
            }
        }
    }
}

/// The IOProc of the device of the tap: the PCM of `input`, its channels
/// interleaved when they stand in buffers apart, joins the bytes the socket
/// of `client` took none of yet in whole frames while room stands, and as
/// many of them as the socket takes at once leave through one send without
/// waiting, so the stream keeps its frames whole.
unsafe extern "C" fn deliver(
    _: u32,
    _: *const c_void,
    input: *const BufferList,
    _: *const c_void,
    _: *mut BufferList,
    _: *const c_void,
    client: *mut c_void,
) -> i32 {
    // SAFETY: `client` is the client of `start`, which outlives the IOProc,
    // and `input` the buffers of Core Audio for this call.
    let (client, list) = unsafe { (&mut *client.cast::<Client>(), &*input) };
    let count = usize::try_from(list.count).unwrap_or_default();
    // SAFETY: `count` buffers stand from `buffers` on.
    let buffers =
        unsafe { slice::from_raw_parts(list.buffers.as_ptr(), count) };
    let Client { fd, pending } = client;
    let room = (FRAMES - pending.len()) / FRAME;
    match buffers {
        [one] => {
            let size = usize::try_from(one.size).unwrap_or_default() / FRAME;
            let size = size.min(room) * FRAME;
            if size != 0 {
                // SAFETY: the buffer holds `size` bytes through the call.
                let bytes = unsafe {
                    slice::from_raw_parts(one.data.cast::<u8>(), size)
                };
                if pending.is_empty() {
                    // Keep the unsent tail ahead of the next callback's PCM.
                    let sent = send_pcm(*fd, bytes);
                    pending.extend_from_slice(&bytes[sent..]);
                    return 0;
                }
                pending.extend_from_slice(bytes);
            }
        }
        [left, right] => {
            let size = left.size.min(right.size);
            let count = usize::try_from(size).unwrap_or_default() / 4;
            let count = count.min(room);
            if count != 0 {
                // SAFETY: each buffer holds `count` samples of 4 bytes
                // through the call.
                let (left, right) = unsafe {
                    (
                        slice::from_raw_parts(
                            left.data.cast::<[u8; 4]>(),
                            count,
                        ),
                        slice::from_raw_parts(
                            right.data.cast::<[u8; 4]>(),
                            count,
                        ),
                    )
                };
                for (left, right) in left.iter().zip(right) {
                    pending.extend_from_slice(left);
                    pending.extend_from_slice(right);
                }
            }
        }
        _ => return 0,
    }
    if !pending.is_empty() {
        let sent = send_pcm(*fd, pending);
        if sent != 0 {
            pending.drain(..sent);
        }
    }
    0
}

/// Sends PCM without waiting and returns the number of bytes accepted.
fn send_pcm(fd: RawFd, bytes: &[u8]) -> usize {
    // SAFETY: `bytes` holds its data through the call, and `fd` is connected.
    let sent = unsafe {
        sendto(fd, bytes.as_ptr(), bytes.len(), DONTWAIT, ptr::null(), 0)
    };
    usize::try_from(sent).unwrap_or_default().min(bytes.len())
}

/// The address of the symbol `name` among the images of the process, or
/// null.
fn symbol(name: &CStr) -> Id {
    // SAFETY: dlsym(3) takes the default handle and a name with its NUL.
    unsafe {
        dlsym(
            ptr::without_provenance_mut(DEFAULT.cast_unsigned()),
            name.as_ptr(),
        )
    }
}

/// Writes the global property `selector` of the object `object` of Core
/// Audio into the `size` bytes at `data`; a status other than zero answers
/// `Other`.
fn property(
    object: u32,
    selector: u32,
    data: *mut c_void,
    size: u32,
) -> Result<()> {
    let address = Address {
        selector,
        scope: GLOBAL,
        element: 0,
    };
    let mut size = size;
    // SAFETY: `data` holds `size` bytes, and both live through the call.
    let status = unsafe {
        AudioObjectGetPropertyData(
            object,
            &address,
            0,
            ptr::null(),
            &raw mut size,
            data,
        )
    };
    if status != 0 {
        bail!(Other, "the property {selector:#x} of {object}: {status}");
    }
    Ok(())
}

/// `objc_msgSend` at the signature `F` of the method it sends, the form in
/// which the Objective-C runtime takes each call.
fn message<F: Copy>() -> F {
    let send: unsafe extern "C" fn() = objc_msgSend;
    unsafe { transmute_copy(&send) }
}

/// The class named `name`.
fn class(name: &CStr) -> Id {
    unsafe { objc_getClass(name.as_ptr()) }
}

/// The selector named `name`.
fn selector(name: &CStr) -> Id {
    unsafe { sel_registerName(name.as_ptr()) }
}

/// Sends the method `method` of no arguments to `receiver`.
fn object(receiver: Id, method: &CStr) -> Id {
    let send: unsafe extern "C" fn(Id, Id) -> Id = message();
    unsafe { send(receiver, selector(method)) }
}

/// Sends the method `method` of the one object `argument` to `receiver`.
fn with(receiver: Id, method: &CStr, argument: Id) -> Id {
    let send: unsafe extern "C" fn(Id, Id, Id) -> Id = message();
    unsafe { send(receiver, selector(method), argument) }
}

/// The string of Foundation of the UTF-8 bytes of `text`, handed to the
/// autorelease pool of the thread.
fn string(text: &CStr) -> Id {
    let (name, method) = STRING;
    let made: unsafe extern "C" fn(Id, Id, *const u8) -> Id = message();
    unsafe { made(class(name), selector(method), text.as_ptr().cast()) }
}

/// The dictionary of Foundation of the objects `values` under the keys
/// `keys`, handed to the autorelease pool of the thread.
fn dictionary(keys: &[Id], values: &[Id]) -> Id {
    let (name, method) = DICTIONARY;
    let made: unsafe extern "C" fn(Id, Id, *const Id, *const Id, usize) -> Id =
        message();
    let count = keys.len().min(values.len());
    let (values, keys) = (values.as_ptr(), keys.as_ptr());
    unsafe { made(class(name), selector(method), values, keys, count) }
}
