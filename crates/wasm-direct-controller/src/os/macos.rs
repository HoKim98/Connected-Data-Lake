//! The external items of macOS that the controller must use.

// Quartz supplies desktop coordinates for the display IDs selected by
// the same AppKit screen list as avfvideosrc.
#[cfg(feature = "desktop")]
#[repr(C)]
pub(crate) struct DisplayBounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[cfg(feature = "desktop")]
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub(crate) fn CGDisplayBounds(display: u32) -> DisplayBounds;
    pub(crate) fn CGMainDisplayID() -> u32;
}

#[cfg(any(
    feature = "desktop",
    feature = "tray",
    feature = "update",
    feature = "mount",
    feature = "filesystem"
))]
use core::ffi::c_char;

/// Directory identifiers from Darwin's sysdir.h, in the local domain.
#[repr(u32)]
pub(crate) enum LocalDirectory {
    #[cfg(feature = "update")]
    Applications = 1,
    Library = 5,
    #[cfg(feature = "mount")]
    Caches = 13,
    ApplicationSupport = 14,
}

// Darwin resolves the machine-wide search paths through sysdir(3). The
// filesystem builtins need a path supplied by the caller.
unsafe extern "C" {
    fn sysdir_start_search_path_enumeration(directory: u32, domain: u32)
    -> u32;
    fn sysdir_get_next_search_path_enumeration(
        state: u32,
        path: *mut core::ffi::c_char,
    ) -> u32;
}

pub(crate) fn local_directory(
    directory: LocalDirectory,
) -> wasm_direct_core::result::Result<wasm_direct_core::path::PathBuf> {
    use wasm_direct_core::{error::ErrorKind, path::PathBuf};

    const LOCAL_DOMAIN: u32 = 1 << 1;
    const MAXPATHLEN: usize = 1024;
    let mut path = [0; MAXPATHLEN];
    // SAFETY: Both numbers come from sysdir.h, and sysdir requires a
    // writable MAXPATHLEN-byte buffer for the result.
    let found = unsafe {
        let state = sysdir_start_search_path_enumeration(
            directory as u32,
            LOCAL_DOMAIN,
        );
        sysdir_get_next_search_path_enumeration(state, path.as_mut_ptr().cast())
    };
    if found == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let path = core::ffi::CStr::from_bytes_until_nul(&path)
        .map_err(|_| ErrorKind::InvalidFilename)?;
    PathBuf::try_from(path.to_str()?)
}

/// Asks Core Foundation whether the running executable belongs to a bundle
/// with a declared identifier. Filesystem builtins cannot query that identity.
#[cfg(feature = "update")]
pub(crate) fn has_bundle_identity() -> bool {
    use core::ffi::c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFBundleGetMainBundle() -> *const c_void;
        fn CFBundleGetIdentifier(bundle: *const c_void) -> *const c_void;
    }

    // SAFETY: Both calls return borrowed objects. The second takes the
    // non-null bundle returned by the first, and neither pointer escapes.
    unsafe {
        let bundle = CFBundleGetMainBundle();
        !bundle.is_null() && !CFBundleGetIdentifier(bundle).is_null()
    }
}

#[cfg(any(feature = "desktop", feature = "tray", feature = "mount"))]
use core::ffi::c_void;
#[cfg(feature = "tray")]
use core::{
    ffi::CStr,
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

// Darwin determines the private temporary directory for the effective user.
// The filesystem builtins take a path and cannot query this directory.
#[cfg(any(feature = "filesystem", feature = "mount", feature = "update"))]
pub(crate) fn temporary_directory() -> Option<alloc::string::String> {
    const DARWIN_USER_TEMP_DIR: i32 = 65_537;
    super::configuration_string(DARWIN_USER_TEMP_DIR)
        .filter(|path| path.starts_with('/'))
}

// Darwin resolves directory aliases through realpath(3). Filesystem requests
// use this on the parent of an FSKit mount to avoid entering the mounted
// filesystem while translating one of its own paths.
#[cfg(feature = "mount")]
pub(crate) fn canonical_directory(path: &str) -> Option<alloc::string::String> {
    use alloc::{ffi::CString, string::String};
    use core::ffi::CStr;

    unsafe extern "C" {
        fn realpath(path: *const c_char, resolved: *mut c_char) -> *mut c_char;
    }

    const MAXPATHLEN: usize = 1024;
    let path = CString::new(path).ok()?;
    let mut resolved = [0; MAXPATHLEN];
    // SAFETY: The input is NUL-terminated and the buffer has Darwin's
    // MAXPATHLEN bytes, as required by realpath(3).
    let result = unsafe { realpath(path.as_ptr(), resolved.as_mut_ptr().cast()) };
    if result.is_null() {
        return None;
    }
    let resolved = CStr::from_bytes_until_nul(&resolved).ok()?.to_str().ok()?;
    Some(String::from(resolved))
}

// 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위 주기로
// 버전을 확인해 무중단 롤아웃을 한다. 이때 버전값은 당연하겠지만 콘솔에
// 하드코딩해선 안 된다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들,
// extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the update owner names its own release by the SHA-256 of the
// executable it runs, the value each row of the manifest at get.mobilex.kr
// carries, so it needs the path of that executable. macOS keeps that path in
// dyld alone; no file names it (`/proc` stands absent in Datas-iMac.local).
// wasm-direct-core offers no work that names the executable or the id of
// the calling process: its builtins are clock, epipe, fs, fs_stream, pipe,
// process, process_pipe, socket, socket_stream, stdio and time, and the
// names current_exe, self/exe, NSGetExecutablePath, proc_pidpath and getpid
// answer zero lines in its source, so even a start of `ps` through the
// process builtins has no process id to ask for. The Clap parse of the
// controller keeps zero trace of the name the process started under. The
// menu bar reads its icon beside that executable in its package on the same
// ground.
#[cfg(any(feature = "tray", feature = "update", feature = "mount"))]
unsafe extern "C" {
    /// Writes the path of the executable of the calling process with its NUL
    /// into `name` of `*size` bytes, or answers -1 with the length it needs
    /// in `size` (_NSGetExecutablePath of mach-o/dyld.h).
    pub(crate) unsafe fn _NSGetExecutablePath(
        name: *mut c_char,
        size: *mut u32,
    ) -> i32;
}

// FSKit identifies the console user's extension by process credentials.
// The mount owner gives that user access to a root-owned mount point and
// passes its readiness socket to the worker. eDMA creates both paths but
// offers no work to set their owner and mode.
#[cfg(feature = "mount")]
unsafe extern "C" {
    pub(crate) fn geteuid() -> u32;
    pub(crate) fn chown(path: *const c_char, uid: u32, gid: u32) -> i32;
    pub(crate) fn chmod(path: *const c_char, mode: u16) -> i32;
    pub(crate) fn getpeereid(socket: i32, uid: *mut u32, gid: *mut u32) -> i32;
}

#[cfg(all(
    any(feature = "mount", all(feature = "update", feature = "tray")),
    not(feature = "desktop")
))]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub(crate) fn CFRelease(object: *const c_void);
}

#[cfg(any(feature = "mount", all(feature = "update", feature = "tray")))]
pub(crate) fn console_user() -> Option<(u32, u32)> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: both outputs take one word, and the returned string belongs
    // to this call if a console user exists.
    let name = unsafe {
        SCDynamicStoreCopyConsoleUser(core::ptr::null(), &mut uid, &mut gid)
    };
    if name.is_null() {
        return None;
    }
    unsafe { CFRelease(name) };
    (uid != 0).then_some((uid, gid))
}

/// Reads the listener path from the launchd job installed by the package.
#[cfg(all(feature = "update", feature = "tray"))]
pub(crate) async fn takeover_socket()
-> wasm_direct_core::result::Result<wasm_direct_core::path::PathBuf> {
    use wasm_direct_core::{error::ErrorKind, fs, path::PathBuf};

    let library = local_directory(LocalDirectory::Library)?;
    let job = library.join("LaunchDaemons").join("DataPondTakeover.plist");
    let bytes = fs::read(&job).await?;
    let mut path = [0; 104]; // Darwin's sockaddr_un.sun_path.
    if !takeover_socket_path(&bytes, &mut path) {
        return Err(ErrorKind::InvalidData.into());
    }
    let path = CStr::from_bytes_until_nul(&path)
        .map_err(|_| ErrorKind::InvalidFilename)?
        .to_str()?;
    if !path.starts_with('/') {
        return Err(ErrorKind::InvalidFilename.into());
    }
    PathBuf::try_from(path)
}

// launchd accepts XML and binary property lists. CoreFoundation decodes both
// and exposes the typed fields without running an external plist reader.
#[cfg(all(feature = "update", feature = "tray"))]
fn takeover_socket_path(bytes: &[u8], path: &mut [u8; 104]) -> bool {
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDataCreate(
            allocator: *const c_void,
            bytes: *const u8,
            length: isize,
        ) -> *const c_void;
        fn CFPropertyListCreateWithData(
            allocator: *const c_void,
            data: *const c_void,
            options: usize,
            format: *mut isize,
            error: *mut *const c_void,
        ) -> *const c_void;
        fn CFGetTypeID(object: *const c_void) -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFStringCreateWithCString(
            allocator: *const c_void,
            text: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFDictionaryGetValue(
            dictionary: *const c_void,
            key: *const c_void,
        ) -> *const c_void;
        fn CFStringGetCString(
            string: *const c_void,
            buffer: *mut c_char,
            size: isize,
            encoding: u32,
        ) -> u8;
    }

    const UTF8: u32 = 0x0800_0100;
    let Ok(length) = isize::try_from(bytes.len()) else {
        return false;
    };
    // SAFETY: the data copies the input slice, the dictionary children stay
    // borrowed from the retained plist, and the string writes at most the
    // supplied buffer length. All created objects are released here.
    unsafe {
        let data = CFDataCreate(ptr::null(), bytes.as_ptr(), length);
        if data.is_null() {
            return false;
        }
        let plist = CFPropertyListCreateWithData(
            ptr::null(),
            data,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        CFRelease(data);
        if plist.is_null() {
            return false;
        }
        let mut read = || {
            let mut value = plist;
            for key in [c"Sockets", c"Listener", c"SockPathName"] {
                if CFGetTypeID(value) != CFDictionaryGetTypeID() {
                    return false;
                }
                let key =
                    CFStringCreateWithCString(ptr::null(), key.as_ptr(), UTF8);
                if key.is_null() {
                    return false;
                }
                value = CFDictionaryGetValue(value, key);
                CFRelease(key);
                if value.is_null() {
                    return false;
                }
            }
            CFGetTypeID(value) == CFStringGetTypeID()
                && CFStringGetCString(
                    value,
                    path.as_mut_ptr().cast(),
                    104,
                    UTF8,
                ) != 0
        };
        let read = read();
        CFRelease(plist);
        read
    }
}

// 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위 주기로
// 버전을 확인해 무중단 롤아웃을 한다." and "반드시 사용해야만 하는 OS-의존성
// 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를 명확히
// 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the update owner writes the release that follows into a file of the
// temporary directory, and the controller starts that file, so the file needs
// the right to run. wasm-direct-core creates each file with its `FILE_MODE`
// of 0640 (consts.rs, the open of edma/blocking/fs.rs that the kqueue kind
// runs) and offers no work that sets rights: its `builtins::fs` holds
// device_control, flock, fsync, mkdir, open_file, open_file_with_statx,
// read_link, rmdir, rename, statx and unlink, and `FileOptions` names no
// mode; execve(2) of a file of mode 0640 answers EACCES. Its process route
// starts /bin/chmod for the file: 6,304 us a start in Datas-iMac.local
// against 6,253 us of an empty start (/usr/bin/true), 200 starts each with
// one ssh inside each figure (the ground of the os items of
// crates/wasm-direct-fs-websocket), while fchmod(2) sets the rights on the
// very file the owner holds in 16 us a call (dtruss -e on a copy of
// /usr/bin/install without its signature, 140 calls over 20 runs).
#[cfg(feature = "update")]
unsafe extern "C" {
    /// Sets the rights of the file of the descriptor `fd` to the rights of
    /// `mode`, or answers -1 on a failure (fchmod(2)).
    pub(crate) unsafe fn fchmod(fd: i32, mode: u16) -> i32;
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다. 트레이 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을
// 순서대로 두어야 한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들,
// extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the tray of macOS is the status item of the menu bar, which AppKit
// alone draws and serves (NSStatusBar, NSStatusItem, NSMenu), and AppKit is a
// framework of Objective-C objects reached through the Objective-C runtime:
// each method through objc_msgSend at its own signature, each class and
// selector by its name, and the menu items reach their target through a
// method of a class made with that runtime. wasm-direct-core offers no work
// of the window server or of the Objective-C runtime: its builtins are clock,
// epipe, fs, fs_stream, pipe, process, process_pipe, socket, socket_stream,
// stdio and time, and the names objc_msgSend, objc_getClass, NSApplication,
// NSStatusBar and AppKit answer zero lines in its source. AppKit serves its
// events on the main thread of the process alone: the menu bar run on a
// thread of the test harness in Datas-iMac.local ends the process at its
// status item with the uncaught NSInternalInconsistencyException "NSWindow
// should only be instantiated on the main thread!". Each turn of
// the loop of events drains the objects AppKit hands it through one pool of
// the runtime (objc_autoreleasePoolPush and objc_autoreleasePoolPop).
#[cfg(any(feature = "desktop", feature = "tray"))]
#[link(name = "AppKit", kind = "framework")]
#[link(name = "objc")]
unsafe extern "C" {
    /// Adds the method `name` of the implementation `imp` and the type
    /// encoding `types` to the class `class`, or answers false
    /// (class_addMethod of objc/runtime.h).
    pub(crate) unsafe fn class_addMethod(
        class: *mut c_void,
        name: *mut c_void,
        imp: extern "C" fn(*mut c_void, *mut c_void, *mut c_void),
        types: *const c_char,
    ) -> bool;

    /// Makes a class named `name` under `superclass` with `extra` bytes in
    /// each object, or answers null for a name that stands
    /// (objc_allocateClassPair of objc/runtime.h).
    pub(crate) unsafe fn objc_allocateClassPair(
        superclass: *mut c_void,
        name: *const c_char,
        extra: usize,
    ) -> *mut c_void;

    /// Releases the objects of the pool `pool` (objc_autoreleasePoolPop).
    pub(crate) unsafe fn objc_autoreleasePoolPop(pool: *mut c_void);

    /// Opens a pool of the objects handed over until its pop
    /// (objc_autoreleasePoolPush).
    pub(crate) unsafe fn objc_autoreleasePoolPush() -> *mut c_void;

    /// Answers the class named `name`, or null (objc_getClass of
    /// objc/runtime.h).
    pub(crate) unsafe fn objc_getClass(name: *const c_char) -> *mut c_void;

    /// Sends a message to an object; each call takes it at the signature of
    /// the method it sends (objc_msgSend of objc/message.h).
    pub(crate) unsafe fn objc_msgSend();

    /// Registers the class `class` made by `objc_allocateClassPair`
    /// (objc_registerClassPair of objc/runtime.h).
    pub(crate) unsafe fn objc_registerClassPair(class: *mut c_void);

    /// Answers the selector named `name` (sel_registerName of
    /// objc/runtime.h).
    #[cfg(not(feature = "tray"))]
    pub(crate) unsafe fn sel_registerName(name: *const c_char) -> *mut c_void;

    #[cfg(feature = "tray")]
    #[link_name = "sel_registerName"]
    unsafe fn register_selector(name: *const c_char) -> *mut c_void;
}

/// Reuses the process-wide selectors requested in the menu bar event loop.
#[cfg(feature = "tray")]
#[allow(non_snake_case, reason = "matches the Objective-C runtime name")]
pub(crate) unsafe extern "C" fn sel_registerName(
    name: *const c_char,
) -> *mut c_void {
    static NEXT_EVENT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static EVENT_TYPE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static EVENT_DATA: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static SEND_EVENT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

    if name.is_null() {
        return unsafe { register_selector(name) };
    }
    // The runtime requires a NUL-terminated name and interns each selector
    // for the lifetime of the process. Simultaneous misses return the same SEL.
    let cache = match unsafe { CStr::from_ptr(name) }.to_bytes() {
        b"nextEventMatchingMask:untilDate:inMode:dequeue:" => &NEXT_EVENT,
        b"type" => &EVENT_TYPE,
        b"data1" => &EVENT_DATA,
        b"sendEvent:" => &SEND_EVENT,
        _ => return unsafe { register_selector(name) },
    };

    let selector = cache.load(Ordering::Acquire);
    if !selector.is_null() {
        return selector;
    }
    let selector = unsafe { register_selector(name) };
    if !selector.is_null() {
        cache.store(selector, Ordering::Release);
    }
    selector
}

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다." and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the sound a macOS session plays reaches a process only through a
// tap of Core Audio (macOS 14.2 and later): AudioHardwareCreateProcessTap
// makes the tap a CATapDescription names, AudioHardwareCreateAggregateDevice
// an aggregate device that reads it, and an IOProc of that device
// (AudioDeviceCreateIOProcID, AudioDeviceStart) hands each buffer of its PCM.
// The official GStreamer runtime holds no source of the sound of a session
// (osxaudiosrc takes input devices alone), a process apart sees no private
// aggregate device, and a public one outlives its process in
// com.apple.audio.SystemSettings.plist (Datas-iMac.local: 272 lines left by
// killed taps kept coreaudiod at 346 %), so the tap and its device stand
// private in the controller. wasm-direct-core offers no audio work (the
// builtins named above). The tap functions resolve through dlsym(3), so the
// controller still loads on a macOS before 14.2, and the PCM leaves through
// sendto(2) without waiting on the thread of Core Audio, its socket marked
// SO_NOSIGPIPE so a pipeline that ended raises no SIGPIPE.
#[cfg(feature = "desktop")]
#[link(name = "CoreAudio", kind = "framework")]
unsafe extern "C" {
    /// Makes an IOProc of the device `device` that calls `proc` with
    /// `client` and writes its identifier into `id`, or answers a nonzero
    /// status (AudioDeviceCreateIOProcID).
    pub(crate) unsafe fn AudioDeviceCreateIOProcID(
        device: u32,
        proc: IoProc,
        client: *mut c_void,
        id: *mut *mut c_void,
    ) -> i32;

    /// Ends the IOProc `id` of the device `device`, or answers a nonzero
    /// status (AudioDeviceDestroyIOProcID).
    pub(crate) unsafe fn AudioDeviceDestroyIOProcID(
        device: u32,
        id: *mut c_void,
    ) -> i32;

    /// Starts the IOProc `id` of the device `device`, or answers a nonzero
    /// status (AudioDeviceStart).
    pub(crate) unsafe fn AudioDeviceStart(device: u32, id: *mut c_void) -> i32;

    /// Stops the IOProc `id` of the device `device`, or answers a nonzero
    /// status (AudioDeviceStop).
    pub(crate) unsafe fn AudioDeviceStop(device: u32, id: *mut c_void) -> i32;

    /// Writes the value of the property `address` of the object `object`
    /// into the `size` bytes at `data`, or answers a nonzero status
    /// (AudioObjectGetPropertyData).
    pub(crate) unsafe fn AudioObjectGetPropertyData(
        object: u32,
        address: *const Address,
        qualifier_size: u32,
        qualifier: *const c_void,
        size: *mut u32,
        data: *mut c_void,
    ) -> i32;
}

#[cfg(feature = "desktop")]
unsafe extern "C" {
    /// Answers the address of the symbol `name` among the images the
    /// process loaded, or null (dlsym(3) at `RTLD_DEFAULT`).
    pub(crate) unsafe fn dlsym(
        handle: *mut c_void,
        name: *const c_char,
    ) -> *mut c_void;

    /// Sets the option `name` of the level `level` of the socket `fd` to the
    /// `length` bytes at `value`, or answers -1 (setsockopt(2)).
    pub(crate) unsafe fn setsockopt(
        fd: i32,
        level: i32,
        name: i32,
        value: *const c_void,
        length: u32,
    ) -> i32;
}

/// The address of a property of an object of Core Audio, laid out as
/// `AudioObjectPropertyAddress`.
#[cfg(feature = "desktop")]
#[repr(C)]
pub(crate) struct Address {
    pub(crate) selector: u32,
    pub(crate) scope: u32,
    pub(crate) element: u32,
}

/// One buffer of the PCM of an IOProc, laid out as `AudioBuffer`.
#[cfg(feature = "desktop")]
#[repr(C)]
pub(crate) struct Buffer {
    pub(crate) channels: u32,
    pub(crate) size: u32,
    pub(crate) data: *mut c_void,
}

/// The buffers of the PCM of an IOProc, laid out as `AudioBufferList`, its
/// `count` buffers standing from `buffers` on.
#[cfg(feature = "desktop")]
#[repr(C)]
pub(crate) struct BufferList {
    pub(crate) count: u32,
    pub(crate) buffers: [Buffer; 1],
}

/// The IOProc of a device of Core Audio (`AudioDeviceIOProc`).
#[cfg(feature = "desktop")]
pub(crate) type IoProc = unsafe extern "C" fn(
    u32,
    *const c_void,
    *const BufferList,
    *const c_void,
    *mut BufferList,
    *const c_void,
    *mut c_void,
) -> i32;

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: a hole punch sends every datagram of the machine from the one UDP
// port its peers name, so the mappings of both translators form for that
// port (RFC 5128 clause 3.3), and the VPN owner sends each packet to the
// endpoint of its peer from its endpoint bound at that port. wasm-direct-core
// offers no send to an address: its `builtins::socket` holds accept,
// bind_tcp, bind_udp, bind_unix, connect_tcp, connect_udp, connect_unix,
// listen, recv, recv_buf_exact, recv_exact, recv_from, recv_typed, send,
// send_exact, send_typed and shutdown, where `send` writes to the peer of a
// connected socket alone, `recv_from` reads one datagram with its sender,
// `connect_udp` makes a new socket at a port the kernel picks,
// and its UDP bind sets no SO_REUSEPORT (edma/io_uring/socket.rs:86-110), so
// one port holds one socket. The vpn case `packets_through_the_account_network`
// shows `send_exact` on the endpoint of `bind_udp` answering the error of
// `EDESTADDRREQ` (`ErrorKind::Other`), and the packet of the interface
// reaching the endpoint of its peer through sendto(2) from the bound port,
// on this host. `MSG_DONTWAIT` keeps the runtime thread free: a socket
// without room answers `EAGAIN` at once and the packet drops, as a full ring
// of a network controller drops a frame. The sound of a macOS session leaves
// toward its pipeline through the same call on the thread of Core Audio.
#[cfg(any(feature = "desktop", feature = "vpn"))]
unsafe extern "C" {
    /// Sends `len` bytes at `buf` from the socket `fd` under `flags` to the
    /// socket address of `tolen` bytes at `to`, or answers -1 on a failure
    /// (sendto(2)).
    pub(crate) unsafe fn sendto(
        fd: i32,
        buf: *const u8,
        len: usize,
        flags: i32,
        to: *const u8,
        tolen: u32,
    ) -> isize;
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the machines of one account often stand behind one translator, so
// the gateway in front of the relay names one public address for all of
// them, and a pair reaches across only at an address of an interface of its
// peer; the record of a machine names each IPv4 address of its interfaces.
// wasm-direct-core offers no listing of the interfaces or of the addresses
// of a socket: its builtins are clock, epipe, fs, fs_stream, pipe, process,
// process_pipe, socket, socket_stream, stdio and time, and the names
// getifaddrs, ifaddrs, if_nameindex, SIOCGIFCONF, NET_RT_IFLIST, local_addr,
// sockname and fib_trie answer zero lines in its source; `/proc`, which the
// Linux owner reads through eDMA, stands absent in Datas-iMac.local (`ls
// /proc` exit 1). Its process route starts /sbin/ifconfig for the listing:
// 6,575 us a start in Datas-iMac.local against 4,125 us of an empty start
// (/usr/bin/true), 200 starts each inside one ssh, twice, while
// getifaddrs(3) answers the list inside the process in 53 us a call (37 to
// 222 us; the pid provider of dtrace on a copy of /sbin/ifconfig without its
// signature, which calls getifaddrs itself, 160 calls over 20 runs).
#[cfg(feature = "vpn")]
unsafe extern "C" {
    /// Writes into `list` the first entry of the interface addresses of the
    /// machine, or answers -1 on a failure (getifaddrs(3)).
    pub(crate) unsafe fn getifaddrs(list: *mut *mut IfAddrs) -> i32;

    /// Frees the entries of the list `list` made by `getifaddrs`
    /// (freeifaddrs(3)).
    pub(crate) unsafe fn freeifaddrs(list: *mut IfAddrs);
}

/// The head of one entry of the list of `getifaddrs`, `struct ifaddrs` of
/// the ifaddrs.h of the macOS SDK up to its address: the next entry, the
/// name and the flags of its interface, and its `sockaddr`, its length and
/// family bytes first.
#[cfg(feature = "vpn")]
#[repr(C)]
pub(crate) struct IfAddrs {
    pub(crate) next: *mut IfAddrs,
    _name: *const u8,
    _flags: u32,
    pub(crate) address: *const u8,
    pub(crate) netmask: *const u8,
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각
// 가능하게 한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the pointer and the keys of a viewer reach the session of the
// console user only through the event system of the window server, which
// takes the events Quartz Event Services make (CGEventCreateMouseEvent,
// CGEventCreateScrollWheelEvent, CGEventCreateKeyboardEvent) and post at its
// tap of the human interface devices (CGEventPost); no file, socket or pipe
// leads there, since the drivers of the keyboard and the pointer take their
// input from the devices alone. wasm-direct-core offers no work that
// reaches the window server: its builtins are clock, epipe, fs, fs_stream,
// pipe, process, process_pipe, socket, socket_stream, stdio, tests and time,
// and the names CGEventPost, CGEventCreateKeyboardEvent and
// CGEventCreateMouseEvent answer zero lines in its sources. Each call
// returns as soon as the window server takes its event, so it holds the
// runtime thread for no wait.
cfg_select! {
    feature = "desktop" => {
        /// The press of the left button (kCGEventLeftMouseDown).
        pub(crate) const LEFT_DOWN: u32 = 1;

        /// The move of the pointer with the left button pressed
        /// (kCGEventLeftMouseDragged).
        pub(crate) const LEFT_DRAGGED: u32 = 6;

        /// The release of the left button (kCGEventLeftMouseUp).
        pub(crate) const LEFT_UP: u32 = 2;

        /// The flag of a Command key (kCGEventFlagMaskCommand).
        pub(crate) const MASK_COMMAND: u64 = 0x0010_0000;

        /// The flag of a Control key (kCGEventFlagMaskControl).
        pub(crate) const MASK_CONTROL: u64 = 0x0004_0000;

        /// The flag of an Option key (kCGEventFlagMaskAlternate).
        pub(crate) const MASK_OPTION: u64 = 0x0008_0000;

        /// The flag of a Shift key (kCGEventFlagMaskShift).
        pub(crate) const MASK_SHIFT: u64 = 0x0002_0000;

        /// The move of the pointer (kCGEventMouseMoved).
        pub(crate) const MOVED: u32 = 5;

        /// The press of another button (kCGEventOtherMouseDown).
        pub(crate) const OTHER_DOWN: u32 = 25;

        /// The move of the pointer with another button pressed
        /// (kCGEventOtherMouseDragged).
        pub(crate) const OTHER_DRAGGED: u32 = 27;

        /// The release of another button (kCGEventOtherMouseUp).
        pub(crate) const OTHER_UP: u32 = 26;

        /// The press of the right button (kCGEventRightMouseDown).
        pub(crate) const RIGHT_DOWN: u32 = 3;

        /// The move of the pointer with the right button pressed
        /// (kCGEventRightMouseDragged).
        pub(crate) const RIGHT_DRAGGED: u32 = 7;

        /// The release of the right button (kCGEventRightMouseUp).
        pub(crate) const RIGHT_UP: u32 = 4;

        /// The tap of the human interface devices, where the window server
        /// takes an event as one of a device (kCGHIDEventTap).
        pub(crate) const TAP: u32 = 0;

        /// The turn of the wheel counted in lines (kCGScrollEventUnitLine).
        pub(crate) const UNIT_LINE: u32 = 1;

        /// A point of the global display space (CGPoint).
        #[derive(Clone, Copy)]
        #[repr(C)]
        pub(crate) struct Point {
            pub(crate) x: f64,
            pub(crate) y: f64,
        }

        #[link(name = "CoreFoundation", kind = "framework")]
        unsafe extern "C" {
            /// Releases the object `object` (CFRelease).
            pub(crate) unsafe fn CFRelease(object: *const c_void);
        }

        #[link(name = "CoreGraphics", kind = "framework")]
        unsafe extern "C" {
            /// Makes the event of the key `key` of the virtual key codes of
            /// macOS, its press for `down`, or answers null
            /// (CGEventCreateKeyboardEvent).
            pub(crate) unsafe fn CGEventCreateKeyboardEvent(
                source: *const c_void,
                key: u16,
                down: bool,
            ) -> *mut c_void;

            /// Makes the event `kind` of the pointer at `point` for the
            /// button `button`, or answers null (CGEventCreateMouseEvent).
            pub(crate) unsafe fn CGEventCreateMouseEvent(
                source: *const c_void,
                kind: u32,
                point: Point,
                button: u32,
            ) -> *mut c_void;

            /// Makes the event of a turn of `count` wheels in `units`, the
            /// first by `wheel`, or answers null
            /// (CGEventCreateScrollWheelEvent).
            pub(crate) unsafe fn CGEventCreateScrollWheelEvent(
                source: *const c_void,
                units: u32,
                count: u32,
                wheel: i32,
                ...
            ) -> *mut c_void;

            /// Posts the event `event` at the tap `tap` (CGEventPost).
            pub(crate) unsafe fn CGEventPost(tap: u32, event: *mut c_void);

            /// Sets the flags of the modifier keys of the event `event`
            /// (CGEventSetFlags).
            pub(crate) unsafe fn CGEventSetFlags(
                event: *mut c_void,
                flags: u64,
            );
        }
    }
    _ => {}
}

// 교시: "남은일같은소리하네복구다끝냈냐고" and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the IPv4 routes of the machine and the name of each interface
// stand in the kernel alone; no file holds them (`/proc` stands absent in
// Datas-iMac.local), and wasm-direct-core offers no routing work (its
// builtins are clock, epipe, fs, fs_stream, pipe, process, process_pipe,
// socket, socket_stream, stdio and time; `socket` opens sockets alone). The
// process builtins reach the table through a start of `netstat -rn` alone,
// 10 ms for each read of the Routing view in Datas-iMac.local, against the
// in-process read of one sysctl.
unsafe extern "C" {
    /// Reads the kernel state of the `count` integers at `name` into `old` of
    /// `*size` bytes, or answers the bytes it needs in `*size` for a null
    /// `old` (sysctl(3)).
    pub(crate) unsafe fn sysctl(
        name: *const i32,
        count: u32,
        old: *mut core::ffi::c_void,
        size: *mut usize,
        new: *const core::ffi::c_void,
        new_size: usize,
    ) -> i32;

    /// Writes the name of the interface of `index` into `name` of
    /// `IF_NAMESIZE` bytes and answers it, or null (if_indextoname(3)).
    pub(crate) unsafe fn if_indextoname(
        index: u32,
        name: *mut core::ffi::c_char,
    ) -> *mut core::ffi::c_char;
}

// 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로" and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: the clipboard of the session of the console user is the general
// pasteboard of the pasteboard server, which the Pasteboard Manager reaches
// over the Mach ports of that session (PasteboardCreate,
// PasteboardCopyItemFlavorData, PasteboardPutItemFlavor) with its text in an
// object of CoreFoundation (CFDataCreate, CFDataGetBytePtr); no file, socket
// or pipe holds its contents. wasm-direct-core offers no work that reaches a
// Mach port: its builtins are clock, epipe, fs, fs_stream, pipe, process,
// process_pipe, socket, socket_stream, stdio, tests and time, and the names
// Pasteboard and NSPasteboard answer zero lines in its sources; its process
// work hands a started process no standard input, so pbcopy takes no text
// through it, and a start of pbpaste at each read of a viewer, every 650 ms,
// would cost a process each time. Each call returns once the server answers,
// holding the runtime thread for one round trip of the session.
cfg_select! {
    feature = "desktop" => {
        /// The name of the general pasteboard (kPasteboardClipboard).
        pub(crate) const PASTEBOARD: &core::ffi::CStr =
            c"com.apple.pasteboard.clipboard";

        /// The flavor of plain text in UTF-8 (public.utf8-plain-text).
        pub(crate) const PLAIN_TEXT: &core::ffi::CStr =
            c"public.utf8-plain-text";

        /// The encoding of UTF-8 of CoreFoundation (kCFStringEncodingUTF8).
        pub(crate) const UTF8: u32 = 0x0800_0100;

        #[link(name = "CoreFoundation", kind = "framework")]
        unsafe extern "C" {
            /// Makes an object of the `length` bytes at `bytes`, or answers
            /// null (CFDataCreate).
            pub(crate) unsafe fn CFDataCreate(
                allocator: *const c_void,
                bytes: *const u8,
                length: isize,
            ) -> *const c_void;

            /// Answers the first byte of the object `data` (CFDataGetBytePtr).
            pub(crate) unsafe fn CFDataGetBytePtr(
                data: *const c_void,
            ) -> *const u8;

            /// Answers the bytes of the object `data` (CFDataGetLength).
            pub(crate) unsafe fn CFDataGetLength(data: *const c_void) -> isize;

            /// Makes a string of the C string `text` in `encoding`, or answers
            /// null (CFStringCreateWithCString).
            pub(crate) unsafe fn CFStringCreateWithCString(
                allocator: *const c_void,
                text: *const core::ffi::c_char,
                encoding: u32,
            ) -> *const c_void;
        }

        #[link(name = "ApplicationServices", kind = "framework")]
        unsafe extern "C" {
            /// Clears the pasteboard `board` and makes this task its owner
            /// (PasteboardClear).
            pub(crate) unsafe fn PasteboardClear(board: *const c_void) -> i32;

            /// Copies the data of the flavor `flavor` of the item `item` of
            /// the pasteboard `board` into `data`
            /// (PasteboardCopyItemFlavorData).
            pub(crate) unsafe fn PasteboardCopyItemFlavorData(
                board: *const c_void,
                item: *const c_void,
                flavor: *const c_void,
                data: *mut *const c_void,
            ) -> i32;

            /// Opens the pasteboard of the name `name` into `board`
            /// (PasteboardCreate).
            pub(crate) unsafe fn PasteboardCreate(
                name: *const c_void,
                board: *mut *const c_void,
            ) -> i32;

            /// Names the item `index`, from one, of the pasteboard `board` in
            /// `item` (PasteboardGetItemIdentifier).
            pub(crate) unsafe fn PasteboardGetItemIdentifier(
                board: *const c_void,
                index: isize,
                item: *mut *const c_void,
            ) -> i32;

            /// Puts the data `data` of the flavor `flavor` as the item `item`
            /// of the pasteboard `board` (PasteboardPutItemFlavor).
            pub(crate) unsafe fn PasteboardPutItemFlavor(
                board: *const c_void,
                item: *const c_void,
                flavor: *const c_void,
                data: *const c_void,
                flags: u32,
            ) -> i32;

            /// Brings the pasteboard `board` up to the server and answers its
            /// flags of the change (PasteboardSynchronize).
            pub(crate) unsafe fn PasteboardSynchronize(
                board: *const c_void,
            ) -> u32;
        }
    }
    _ => {}
}

// 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며" and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: the controller runs as root under launchd (ps of Datas-iMac.local:
// user root), so the desktop of the screen belongs to the console user,
// whom only the dynamic store of configd names (SCDynamicStoreCopyConsoleUser:
// the name and the number of the user of the console); the home of that
// user stands in the records of Directory Services (opendirectoryd), which
// the files of /etc leave out for every user an administrator makes, and a
// successor the update owner starts takes no environment, so HOME stands
// absent there (ps eww of the successor: zero variables); getpwuid asks
// Directory Services for the record of that number, getuid naming the user
// of the controller where no console user stands. wasm-direct-core offers no
// work that reads configd or those records: its builtins are clock, epipe,
// fs, fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio,
// tests and time, and the names SCDynamicStore, getpwuid and getuid answer
// zero lines in its sources. Each call answers from the cache of the
// session once per viewer that joins.
cfg_select! {
    feature = "desktop" => {
        /// The byte offset of `pw_dir` of a `passwd` of pwd.h: the name, the
        /// password, the user and the group numbers, the change time, the
        /// class and the comment come first.
        pub(crate) const PW_DIR: usize = 48;

        unsafe extern "C" {
            /// The record of the user `uid` in a buffer of the C library, or
            /// null (getpwuid).
            pub(crate) unsafe fn getpwuid(uid: u32) -> *const u8;

            /// The real user number of the calling process (getuid).
            pub(crate) unsafe fn getuid() -> u32;
        }

    }
    _ => {}
}

#[cfg(any(
    feature = "desktop",
    feature = "mount",
    all(feature = "update", feature = "tray")
))]
#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    /// The console user's name and credentials, or null at the login window.
    pub(crate) unsafe fn SCDynamicStoreCopyConsoleUser(
        store: *const c_void,
        uid: *mut u32,
        gid: *mut u32,
    ) -> *const c_void;
}

// 교시: "결함은 늘 우리 코드 탓"
//
// Ground: the watch of the controller ends a controller whose local HTTP
// owner or relay sessions stand answering nothing, and launchd starts it
// again on an exit that is no success alone (`KeepAlive` with
// `SuccessfulExit` false). Its `panic!` unwinds in the release build and
// ends the thread of the watch alone, and the end it handed the root owner
// marked the stop of the watch (data-pond-ubuntu arm64 643).
// wasm-direct-core offers zero works that end a process; abort(3) ends it
// with SIGABRT.
#[cfg(feature = "http")]
unsafe extern "C" {
    /// Ends the process at once with SIGABRT (abort(3)).
    pub(crate) unsafe fn abort() -> !;
}
