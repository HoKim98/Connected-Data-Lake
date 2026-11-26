//! The remote desktop of the controller.

use core::{net::Ipv4Addr, ops::Range, time::Duration};

/// The messages the answer pipe of one count of the sessions holds: the owner
/// answers once.
pub(super) const ANSWER: i32 = 1;

/// The environment value of the Xauthority file of the input of the
/// viewers.
pub(super) const AUTHORITY_ENV: &str = "XAUTHORITY";

/// The identifier of the Xauthority file of the input of the viewers.
pub(super) const AUTHORITY_ID: &str = "desktop-authority";

/// The listening sockets a capture pipeline connects to at most at once.
pub(super) const BACKLOG: i32 = 1;

/// The opcode of a binary frame of a WebSocket (RFC 6455, section 5.2).
pub(super) const BINARY: u8 = 0x2;

/// The bytes one eDMA read of a capture pipeline takes at most.
pub(super) const CHUNK: u64 = 1 << 16;

/// The standard output and the standard error of a capture pipeline,
/// closed.
pub(super) const CLOSED: &str = "";

/// The closing frame of wasm-direct-http at the end of a WebSocket: a final
/// close frame with zero payload (RFC 6455 clause 5.5.1).
pub(super) const CLOSING: [u8; 2] = [0x88, 0x00];

/// The environment value of the X display of the input of the viewers.
pub(super) const DISPLAY_ENV: &str = "DISPLAY";

/// The identifier of the X display of the input of the viewers.
pub(super) const DISPLAY_ID: &str = "desktop-display";

/// The elements of a capture pipeline after its source: the frame rate of
/// the capture, one JPEG picture per frame, and one part of a multipart
/// stream per picture.
pub(super) const ENCODE: [&str; 10] = [
    "!",
    "video/x-raw,framerate=30/1",
    "!",
    "videoconvert",
    "!",
    "jpegenc",
    "!",
    "multipartmux",
    "boundary=frame",
    "!",
];

/// The environment value of the switch of the remote desktop.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_DESKTOP";

/// The frames a viewer holds in its pipe at most.
pub(super) const FRAMES: i32 = 4;

/// The opening handshake of the remote desktop of another machine: the
/// sample key of RFC 6455 clause 1.3, as `HANDSHAKE` of the link of
/// wasm-direct-fs-driver sends it for a mount.
pub(super) const HANDSHAKE: &[u8] = b"GET /v1/desktop HTTP/1.1\r\n\
    Host: 127.0.0.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
    Sec-WebSocket-Version: 13\r\n\r\n";

/// The end of the head of one part of a multipart stream.
pub(super) const HEAD: &[u8] = b"\r\n\r\n";

/// The bytes the head of one part of a multipart stream takes at most.
pub(super) const HEAD_LIMIT: usize = 1 << 12;

/// The identifier of the switch of the remote desktop.
pub(super) const ID: &str = "desktop";

/// The field of the head of one part that names the length of its body.
pub(super) const LENGTH: &str = "Content-Length:";

/// The address of the loopback interface a capture pipeline connects to.
pub(super) const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The bytes one picture of a capture pipeline takes at most: four bytes a
/// pixel of a screen of 7680 × 4320, past every JPEG of such a screen.
pub(super) const PICTURE_LIMIT: usize = 7_680 * 4_320 * 4;

/// The ports of the loopback listener of a capture pipeline, the first free
/// one taken.
pub(super) const PORTS: Range<u16> = 17_840..17_848;

/// The orders the remote desktop owner holds in its pipe at most.
pub(super) const QUEUE: i32 = 64;

/// The argument of `gst-launch-1.0` that keeps its standard output quiet.
pub(super) const QUIET: &str = "-q";

/// The path of the remote desktop on the local HTTP owner.
pub(super) const ROUTE: &str = "^/v1/desktop$";

/// The sink of a capture pipeline: the loopback listener of the owner, its
/// port appended.
pub(super) const SINK: [&str; 2] = ["tcpclientsink", "host=127.0.0.1"];

/// The prefix of the port argument of the sink of a capture pipeline.
pub(super) const SINK_PORT: &str = "port=";

/// The time a capture pipeline takes at most to connect to its listener: the
/// first pipeline after a rest loads its program and plugins cold, past 10 s
/// at host load 71 (DataPond-VM, fault desktop 547).
pub(super) const START: Duration = Duration::from_secs(30);

/// The bytes of the status line that tell the upgrade of wasm-direct-http
/// from any other answer, `HTTP/1.1 101`.
pub(super) const STATUS: usize = 12;

/// The answer of the handshake by wasm-direct-http: 101 with the accept value
/// RFC 6455 clause 1.3 gives for its key.
pub(super) const UPGRADED: &[u8] = b"HTTP/1.1 101\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

/// The path of the remote desktop of the machine of a key on the local HTTP
/// owner, the key at its end.
pub(super) const VIEW: &str = "^/v1/desktop/[0-9a-f-]+$";

/// The time the HTTP owner of another machine takes at most to upgrade a
/// connection of a viewer.
pub(super) const WAIT: Duration = Duration::from_secs(10);

/// The working directory of a capture pipeline.
pub(super) const WORKING: &str = "/";

cfg_select! {
    target_os = "linux" => {
        /// The assignment of the Xauthority file of the screen in the
        /// environment of a capture pipeline.
        pub(super) const AUTHORITY_SET: &str = "XAUTHORITY=";

        /// The argument of an X server ahead of its Xauthority file.
        pub(super) const AUTH: &str = "-auth";

        /// The file of procfs with the arguments of a process, each ended
        /// by a zero byte.
        pub(super) const COMMAND_LINE: &str = "cmdline";

        /// The assignment of the X display of the screen in the
        /// environment of a capture pipeline.
        pub(super) const DISPLAY_SET: &str = "DISPLAY=";

        /// The head of the name of an X display among the arguments of its
        /// server.
        pub(super) const DISPLAY_HEAD: char = ':';

        /// The program that starts a capture pipeline in the environment of
        /// the X display of the screen.
        pub(super) const LAUNCH: &str = "/usr/bin/env";

        /// The bytes one eDMA read of a file of procfs takes, which answers
        /// a statx size of zero.
        pub(super) const PAGE: u64 = 1 << 12;

        /// The processes of the machine in procfs.
        pub(super) const PROCESSES: &str = "/proc";

        /// The program of a capture pipeline.
        pub(super) const PROGRAM: &str = "/usr/bin/gst-launch-1.0";

        /// The source of a capture pipeline: the screen of the X display
        /// of the environment, every frame read whole.
        pub(super) const SOURCE: [&str; 2] = ["ximagesrc", "use-damage=false"];
    }
    target_os = "macos" => {
        /// The program of a capture pipeline, of the official GStreamer
        /// runtime.
        pub(super) const LAUNCH: &str = "/Library/Frameworks/GStreamer.framework/Versions/1.0/bin/gst-launch-1.0";

        /// The source of a capture pipeline: the main screen.
        pub(super) const SOURCE: [&str; 2] =
            ["avfvideosrc", "capture-screen=true"];
    }
    _ => {
        // 교시: "운영체제의 경우, x86_64, aarch64(Mac M1+ 포함) 의 두 주요
        // 아키텍처를 반드시 지원한다."
        cfg_select! {
            target_arch = "aarch64" => {
                /// The program of a capture pipeline, of the official
                /// GStreamer runtime for Arm64, which the package of the
                /// controller holds under `msvc_arm64`.
                pub(super) const LAUNCH: &str = "C:\\Program Files\\gstreamer\\1.0\\msvc_arm64\\bin\\gst-launch-1.0.exe";
            }
            _ => {
                /// The program of a capture pipeline, of the official
                /// GStreamer runtime for x64, which the package of the
                /// controller holds under `msvc_x86_64`.
                pub(super) const LAUNCH: &str = "C:\\Program Files\\gstreamer\\1.0\\msvc_x86_64\\bin\\gst-launch-1.0.exe";
            }
        }

        /// The source of a capture pipeline: the main screen through
        /// Direct3D 11.
        pub(super) const SOURCE: [&str; 2] =
            ["d3d11screencapturesrc", "show-cursor=true"];
    }
}

cfg_select! {
    any(target_os = "macos", windows) => {
        /// The message of a button of a viewer: its button of the X
        /// protocol and its press, zero for a release.
        pub(super) const BUTTON: u8 = 1;

        /// The message of a key of a viewer: its key code of the Linux input
        /// subsystem and its press, zero for a release.
        pub(super) const KEY: u8 = 2;

        /// The message of the pointer of a viewer: its point on the picture,
        /// two bytes for each axis, the most significant first.
        pub(super) const POINTER: u8 = 0;

        /// The button of the X protocol for one notch of the wheel toward
        /// the user.
        pub(super) const WHEEL_DOWN: u8 = 5;

        /// The button of the X protocol for one notch of the wheel away from
        /// the user.
        pub(super) const WHEEL_UP: u8 = 4;
    }
    _ => {}
}

cfg_select! {
    target_os = "macos" => {
        use crate::os::macos::{
            LEFT_DOWN, LEFT_DRAGGED, LEFT_UP, MASK_COMMAND, MASK_CONTROL,
            MASK_OPTION, MASK_SHIFT, MOVED, OTHER_DOWN, OTHER_DRAGGED,
            OTHER_UP, RIGHT_DOWN, RIGHT_DRAGGED, RIGHT_UP,
        };

        /// The press, the release and the button of Quartz (left 0, center
        /// 2, right 1) of the left, the middle and the right button, for
        /// the buttons 1, 2 and 3 of the X protocol.
        pub(super) const BUTTONS: [(u32, u32, u32); 3] = [
            (LEFT_DOWN, LEFT_UP, 0),
            (OTHER_DOWN, OTHER_UP, 2),
            (RIGHT_DOWN, RIGHT_UP, 1),
        ];

        /// The virtual key code of macOS and the flag of a modifier for each
        /// key code of the Linux input subsystem that the console sends.
        pub(super) const KEYS: [(u8, u16, u64); 85] = [
            (1, 0x35, 0),
            (2, 0x12, 0),
            (3, 0x13, 0),
            (4, 0x14, 0),
            (5, 0x15, 0),
            (6, 0x17, 0),
            (7, 0x16, 0),
            (8, 0x1A, 0),
            (9, 0x1C, 0),
            (10, 0x19, 0),
            (11, 0x1D, 0),
            (12, 0x1B, 0),
            (13, 0x18, 0),
            (14, 0x33, 0),
            (15, 0x30, 0),
            (16, 0x0C, 0),
            (17, 0x0D, 0),
            (18, 0x0E, 0),
            (19, 0x0F, 0),
            (20, 0x11, 0),
            (21, 0x10, 0),
            (22, 0x20, 0),
            (23, 0x22, 0),
            (24, 0x1F, 0),
            (25, 0x23, 0),
            (26, 0x21, 0),
            (27, 0x1E, 0),
            (28, 0x24, 0),
            (29, 0x3B, MASK_CONTROL),
            (30, 0x00, 0),
            (31, 0x01, 0),
            (32, 0x02, 0),
            (33, 0x03, 0),
            (34, 0x05, 0),
            (35, 0x04, 0),
            (36, 0x26, 0),
            (37, 0x28, 0),
            (38, 0x25, 0),
            (39, 0x29, 0),
            (40, 0x27, 0),
            (41, 0x32, 0),
            (42, 0x38, MASK_SHIFT),
            (43, 0x2A, 0),
            (44, 0x06, 0),
            (45, 0x07, 0),
            (46, 0x08, 0),
            (47, 0x09, 0),
            (48, 0x0B, 0),
            (49, 0x2D, 0),
            (50, 0x2E, 0),
            (51, 0x2B, 0),
            (52, 0x2F, 0),
            (53, 0x2C, 0),
            (54, 0x3C, MASK_SHIFT),
            (55, 0x43, 0),
            (56, 0x3A, MASK_OPTION),
            (57, 0x31, 0),
            (58, 0x39, 0),
            (59, 0x7A, 0),
            (60, 0x78, 0),
            (61, 0x63, 0),
            (62, 0x76, 0),
            (63, 0x60, 0),
            (64, 0x61, 0),
            (65, 0x62, 0),
            (66, 0x64, 0),
            (67, 0x65, 0),
            (68, 0x6D, 0),
            (87, 0x67, 0),
            (88, 0x6F, 0),
            (97, 0x3E, MASK_CONTROL),
            (100, 0x3D, MASK_OPTION),
            (102, 0x73, 0),
            (103, 0x7E, 0),
            (104, 0x74, 0),
            (105, 0x7B, 0),
            (106, 0x7C, 0),
            (107, 0x77, 0),
            (108, 0x7D, 0),
            (109, 0x79, 0),
            (110, 0x72, 0),
            (111, 0x75, 0),
            (125, 0x37, MASK_COMMAND),
            (126, 0x36, MASK_COMMAND),
            (127, 0x6E, 0),
        ];

        /// The move of the pointer and its button of Quartz with no button
        /// pressed and with the button 1, 2 or 3 of the X protocol pressed.
        pub(super) const MOVES: [(u32, u32); 4] = [
            (MOVED, 0),
            (LEFT_DRAGGED, 0),
            (OTHER_DRAGGED, 2),
            (RIGHT_DRAGGED, 1),
        ];
    }
    windows => {
        use crate::os::windows::{
            MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
            MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
        };

        /// The press and the release of the left, the middle and the right
        /// button, for the buttons 1, 2 and 3 of the X protocol.
        pub(super) const BUTTONS: [(u32, u32); 3] = [
            (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
            (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
        ];

        /// The scan codes of set 1 after the prefix 0xE0 for the key codes
        /// of the Linux input subsystem past `PLAIN` that the console sends:
        /// the right Control and Alt, Home, the arrows, Page Up, End, Page
        /// Down, Insert, Delete, the left and the right Meta and the menu.
        pub(super) const EXTENDED: [(u8, u16); 15] = [
            (97, 0x1D),
            (100, 0x38),
            (102, 0x47),
            (103, 0x48),
            (104, 0x49),
            (105, 0x4B),
            (106, 0x4D),
            (107, 0x4F),
            (108, 0x50),
            (109, 0x51),
            (110, 0x52),
            (111, 0x53),
            (125, 0x5B),
            (126, 0x5C),
            (127, 0x5D),
        ];

        /// The last key code of the Linux input subsystem from 1 on that
        /// equals its scan code of set 1 (KEY_F12).
        pub(super) const PLAIN: u8 = 88;
    }
    _ => {}
}
