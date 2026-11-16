//! Private CoreAudio system mix and its GStreamer reader in the same process.
use super::gst_native::Pipeline;
use alloc::{format, string::String};
use core::{
    ffi::{CStr, c_char, c_void},
    mem, ptr,
};
use libloading::os::unix::Library;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

type Object = *mut c_void;
type Selector = *const c_void;
#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Object;
    fn sel_registerName(name: *const c_char) -> Selector;
    fn objc_msgSend();
}
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

// The target/action ABI is shared with the controller's Cocoa menu adapter.
macro_rules! send {
    ($object:expr, $selector:expr => $result:ty $(, $value:expr => $ty:ty)*) => {{
        let method: unsafe extern "C" fn(Object, Selector, $($ty),*) -> $result =
            unsafe { mem::transmute(objc_msgSend as unsafe extern "C" fn()) };
        unsafe { method($object, sel_registerName($selector.as_ptr()), $($value),*) }
    }};
}
fn class(name: &CStr) -> Object {
    unsafe { objc_getClass(name.as_ptr()) }
}
fn text(value: &CStr) -> Object {
    send!(class(c"NSString"), c"stringWithUTF8String:" => Object, value.as_ptr() => *const c_char)
}
fn dictionary(keys: &[Object], values: &[Object]) -> Object {
    debug_assert_eq!(keys.len(), values.len());
    send!(class(c"NSDictionary"), c"dictionaryWithObjects:forKeys:count:" => Object,
        values.as_ptr() => *const Object, keys.as_ptr() => *const Object, keys.len() => usize)
}
struct Owned(Object);
impl Owned {
    fn new(value: Object) -> Result<Self> {
        if value.is_null() {
            bail!(OutOfMemory, "CoreAudio capture object could not be created");
        }
        Ok(Self(value))
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        send!(self.0, c"release" => ());
    }
}

#[repr(C)]
struct Address {
    selector: u32,
    scope: u32,
    element: u32,
}

pub(super) struct Tap {
    _library: Library,
    tap: u32,
    device: u32,
    destroy_tap: unsafe extern "C" fn(u32) -> i32,
    destroy_device: unsafe extern "C" fn(u32) -> i32,
}

fn library() -> Result<Library> {
    unsafe {
        Library::new("/System/Library/Frameworks/CoreAudio.framework/CoreAudio")
    }
    .map_err(|_| ErrorKind::NotFound.into())
}

pub(super) fn available() -> bool {
    // Loading symbols does not request recording permission or create a tap.
    library().is_ok_and(|library| unsafe {
        library
            .get::<unsafe extern "C" fn(Object, *mut u32) -> i32>(
                b"AudioHardwareCreateProcessTap\0",
            )
            .is_ok()
    })
}

impl Tap {
    pub(super) fn new() -> Result<Self> {
        let library = library()?;
        // macOS 14.2 introduced process taps. Resolve those symbols at runtime
        // so the menu bar and resource discovery still load on earlier macOS.
        unsafe {
            let create_tap = *library
                .get::<unsafe extern "C" fn(Object, *mut u32) -> i32>(
                    b"AudioHardwareCreateProcessTap\0",
                )
                .map_err(|_| ErrorKind::NotFound)?;
            let create_device = *library
                .get::<unsafe extern "C" fn(Object, *mut u32) -> i32>(
                    b"AudioHardwareCreateAggregateDevice\0",
                )
                .map_err(|_| ErrorKind::InvalidData)?;
            let property = *library
                .get::<unsafe extern "C" fn(
                    u32,
                    *const Address,
                    u32,
                    *const c_void,
                    *mut u32,
                    *mut c_void,
                ) -> i32>(b"AudioObjectGetPropertyData\0")
                .map_err(|_| ErrorKind::InvalidData)?;
            let mut result = Self {
                tap: 0,
                device: 0,
                destroy_tap: *library
                    .get(b"AudioHardwareDestroyProcessTap\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                destroy_device: *library
                    .get(b"AudioHardwareDestroyAggregateDevice\0")
                    .map_err(|_| ErrorKind::InvalidData)?,
                _library: library,
            };
            let _pool = Owned::new(
                send!(class(c"NSAutoreleasePool"), c"new" => Object),
            )?;
            let processes = send!(class(c"NSArray"), c"array" => Object);
            let description =
                send!(class(c"CATapDescription"), c"alloc" => Object);
            let description = Owned::new(
                send!(description, c"initStereoGlobalTapButExcludeProcesses:" => Object, processes => Object),
            )?;
            send!(description.0, c"setName:" => (), text(c"wasm-direct system audio") => Object);
            send!(description.0, c"setPrivate:" => (), true => bool);
            // CATapUnmuted preserves the user's speaker routing and volume.
            send!(description.0, c"setMuteBehavior:" => (), 0isize => isize);
            let status = create_tap(description.0, &mut result.tap);
            if status != 0 || result.tap == 0 {
                bail!(
                    PermissionDenied,
                    "macOS system audio permission or tap creation failed ({status})"
                );
            }
            let address = Address {
                selector: u32::from_be_bytes(*b"tuid"),
                scope: u32::from_be_bytes(*b"glob"),
                element: 0,
            };
            let mut uid = ptr::null_mut();
            let mut size = mem::size_of::<Object>() as u32;
            let status = property(
                result.tap,
                &address,
                0,
                ptr::null(),
                &mut size,
                (&mut uid as *mut Object).cast(),
            );
            if status != 0 || size != mem::size_of::<Object>() as u32 {
                bail!(
                    InvalidData,
                    "CoreAudio tap identity could not be read ({status})"
                );
            }
            let uid = Owned::new(uid)?;
            let yes = send!(class(c"NSNumber"), c"numberWithBool:" => Object, true => bool);
            let tap =
                dictionary(&[text(c"uid"), text(c"drift")], &[uid.0, yes]);
            let taps = send!(class(c"NSArray"), c"arrayWithObject:" => Object, tap => Object);
            let uuid = send!(class(c"NSUUID"), c"UUID" => Object);
            let identifier = send!(uuid, c"UUIDString" => Object);
            // Tap auto-start waits for an application to produce sound.
            // Keep the default so a silent desktop can start immediately.
            let config = dictionary(
                &[text(c"name"), text(c"uid"), text(c"private"), text(c"taps")],
                &[text(c"wasm-direct system audio"), identifier, yes, taps],
            );
            let status = create_device(config, &mut result.device);
            if status != 0 || result.device == 0 {
                bail!(
                    Other,
                    "CoreAudio capture device could not be created ({status})"
                );
            }
            Ok(result)
        }
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        unsafe {
            if self.device != 0 {
                (self.destroy_device)(self.device);
            }
            if self.tap != 0 {
                (self.destroy_tap)(self.tap);
            }
        }
    }
}

impl Tap {
    pub(super) fn source(&self) -> String {
        format!("coreaudio:{}", self.device)
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The desktop session owner holds the one tap and its aggregate device
// beyond every reader, so concurrent sessions read the same system mix.
pub(super) struct Capture {
    pipeline: Pipeline,
}

impl Capture {
    pub(super) async fn new(
        launch: &str,
        source: &str,
        port: u16,
        stopping: impl FnOnce() -> bool,
    ) -> Result<Option<Self>> {
        let directory = launch
            .rsplit_once('/')
            .map_or("", |(directory, _)| directory);
        let mut path = None;
        for candidate in [
            format!("{directory}/../lib/libgstreamer-1.0.0.dylib"),
            String::from(
                "/Library/Frameworks/GStreamer.framework/Versions/1.0/lib/libgstreamer-1.0.0.dylib",
            ),
        ] {
            if polylogy_probe::sysfs::exists(&candidate).await {
                path = Some(candidate);
                break;
            }
        }
        if stopping() {
            return Ok(None);
        }
        let path = path.ok_or(ErrorKind::NotFound)?;
        let plugins = super::gstreamer::arguments(launch, &[]).await?;
        let args = super::gstreamer::audio_args(source, port);
        let pipeline = Pipeline::new(&path, &args[1..].join(" "), &plugins)?;
        Ok(Some(Self { pipeline }))
    }

    pub(super) fn check(&self) -> Result<()> {
        self.pipeline.check()
    }

    pub(super) fn stop(&self) {
        self.pipeline.stop();
    }
}
