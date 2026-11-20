//! The external items of macOS that the controller must use.

#[cfg(any(feature = "tray", feature = "update"))]
use core::ffi::c_char;
#[cfg(any(feature = "desktop", feature = "tray"))]
use core::ffi::c_void;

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
#[cfg(any(feature = "tray", feature = "update"))]
unsafe extern "C" {
    /// Writes the path of the executable of the calling process with its NUL
    /// into `name` of `*size` bytes, or answers -1 with the length it needs
    /// in `size` (_NSGetExecutablePath of mach-o/dyld.h).
    pub(crate) unsafe fn _NSGetExecutablePath(
        name: *mut c_char,
        size: *mut u32,
    ) -> i32;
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
#[cfg(feature = "tray")]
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
    pub(crate) unsafe fn sel_registerName(name: *const c_char) -> *mut c_void;
}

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
// of a network controller drops a frame.
#[cfg(feature = "vpn")]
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
