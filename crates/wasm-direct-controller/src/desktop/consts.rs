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

// 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
/// The kind of the message of a viewer that asks for the text of the
/// clipboard of this machine, after the kinds of its input.
pub(super) const CLIPBOARD_GET: u8 = 3;

/// The kind of the message of a viewer that sets the clipboard of this
/// machine to the UTF-8 text after it.
pub(super) const CLIPBOARD_SET: u8 = 4;

/// The standard output and the standard error of a capture pipeline,
/// closed.
pub(super) const CLOSED: &str = "";

/// The closing frame of wasm-direct-http at the end of a WebSocket: a final
/// close frame with zero payload (RFC 6455 clause 5.5.1).
pub(super) const CLOSING: [u8; 2] = [0x88, 0x00];

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(super) const CONTENT_TYPE: &str = "content-type";

// 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
/// The folder of the desktop in the home of its user, where a viewer drops
/// its files.
pub(super) const DESKTOP: &str = "Desktop";

/// The environment value of the X display of the input of the viewers.
pub(super) const DISPLAY_ENV: &str = "DISPLAY";

/// The identifier of the X display of the input of the viewers.
pub(super) const DISPLAY_ID: &str = "desktop-display";

// 교시: "물론 로컬 컨트롤러가 있으면 이를 항상 우선한다."
/// The route of the files a viewer drags out of the page onto the screen
/// on the local HTTP owner.
pub(super) const DROP: &str = "^/v1/desktop/drop$";

/// Captures at 60 fps and replaces a frame waiting to be encoded with the
/// latest.
pub(super) const RAW_VIDEO: &[&str] = &[
    "!",
    "video/x-raw,framerate=60/1",
    "!",
    "queue",
    "max-size-buffers=1",
    "max-size-bytes=0",
    "max-size-time=0",
    "leaky=downstream",
    "!",
    "videoconvert",
    "!",
];

/// Keep captured frames on the GPU. Let the encoder take each frame directly
/// from the converter to avoid the extra thread handoff before encoding.
#[cfg(windows)]
pub(super) const D3D11_VIDEO: &[&str] = &[
    "!",
    "video/x-raw(memory:D3D11Memory),framerate=60/1",
    "!",
    "d3d11convert",
    "!",
    "video/x-raw(memory:D3D11Memory),format=NV12",
    "!",
];

#[cfg(windows)]
const fn nvenc(element: &str) -> [&str; 10] {
    [
        element,
        "preset=p1",
        "tune=ultra-low-latency",
        "rc-mode=cbr",
        "rc-lookahead=0",
        "vbv-buffer-size=200",
        "zerolatency=true",
        "bframes=0",
        // Give a new viewer or a decoder recovering from a gap a periodic IDR.
        "gop-size=60",
        "bitrate=12000",
    ]
}

#[cfg(windows)]
const QSV_ENCODE: &[&str] = &[
    "qsvh264enc",
    "rate-control=cbr",
    "b-frames=0",
    "gop-size=8",
    "bitrate=12000",
];

#[cfg(windows)]
const AMF_ENCODE: &[&str] = &[
    "amfh264enc",
    "usage=ultra-low-latency",
    "rate-control=cbr",
    "b-frames=0",
    "gop-size=8",
    "bitrate=12000",
];

#[cfg(windows)]
const MF_ENCODE: &[&str] = &[
    "mfh264enc",
    "low-latency=true",
    "bframes=0",
    "gop-size=8",
    "bitrate=12000",
];

#[cfg(windows)]
pub(super) const WINDOWS_ENCODERS: &[(&[&str], &[&str])] = &[
    (&nvenc("nvd3d11h264enc"), &nvenc("nvh264enc")),
    (QSV_ENCODE, QSV_ENCODE),
    (AMF_ENCODE, AMF_ENCODE),
    (MF_ENCODE, MF_ENCODE),
];

/// Bound the queue by access units and preserve their reference chain.
#[cfg(windows)]
pub(super) const AVC_OUTPUT: &[&str] = &[
    "!",
    "queue",
    "max-size-buffers=1",
    "max-size-bytes=0",
    "max-size-time=0",
];

/// Leave 12 ms for capture and encoding before the pipeline clock paces NVENC.
#[cfg(windows)]
pub(super) const NVENC_PACING: &[&str] =
    &["!", "identity", "sync=true", "ts-offset=12000000"];

pub(super) const VP8_ENCODE: &[&str] = &[
    "video/x-raw,format=I420",
    "!",
    "vp8enc",
    "deadline=1",
    "cpu-used=8",
    "threads=4",
    "lag-in-frames=0",
    "keyframe-max-dist=8",
    "target-bitrate=12000000",
];

/// Every AVC access unit is Annex B, with parameter sets on each IDR frame.
pub(super) const AVC_INPUT: &[&str] = &[
    "capsfilter",
    "caps=video/x-raw,format=(string){NV12,I420}",
    "!",
];
pub(super) const AVC_PARSE: &[&str] = &[
    "!",
    "h264parse",
    "config-interval=-1",
    "!",
    "video/x-h264,stream-format=byte-stream,alignment=au",
];

#[cfg(not(windows))]
pub(super) const AVC_ENCODERS: &[&[&str]] = cfg_select! {
    target_os = "macos" => &[&[
        "vtenc_h264_hw",
        "realtime=true",
        "allow-frame-reordering=false",
        "max-keyframe-interval=8",
        "bitrate=12000",
    ]],
    target_os = "linux" => &[
        &["vah264enc", "b-frames=0", "key-int-max=8", "bitrate=12000"],
        &[
            "vaapih264enc",
            "max-bframes=0",
            "keyframe-period=8",
            "bitrate=12000",
        ],
        &[
            "nvh264enc",
            "preset=p1",
            "tune=ultra-low-latency",
            "zerolatency=true",
            "bframes=0",
            "gop-size=8",
            "bitrate=12000",
        ],
    ],
    _ => &[],
};

/// Convert on the source thread while the software encoder consumes the
/// previous frame on the queue's thread.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(super) const X264_VIDEO: &[&str] = &[
    "!",
    "video/x-raw,framerate=60/1",
    "!",
    "videoconvert",
    cfg_select! {
        any(target_os = "linux", target_os = "macos") => "n-threads=3",
        _ => "n-threads=2",
    },
    "!",
];

/// Keep only the newest frame waiting for the software encoder.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(super) const X264_ENCODE: &[&str] = &[
    "capsfilter",
    "caps=video/x-raw,format=I420",
    "!",
    "queue",
    "max-size-buffers=1",
    "max-size-bytes=0",
    "max-size-time=0",
    "leaky=downstream",
    "!",
    "x264enc",
    "tune=zerolatency",
    "speed-preset=ultrafast",
    "sliced-threads=true",
    cfg_select! {
        any(target_os = "linux", target_os = "macos") => "threads=1",
        _ => "threads=2",
    },
    "vbv-buf-capacity=33",
    "bframes=0",
    "key-int-max=8",
    "bitrate=12000",
];

pub(super) const VIDEO_MUX: &[&str] =
    &["!", "multipartmux", "boundary=frame", "!"];

/// The environment value of the switch of the remote desktop.
pub(super) const ENV: &str = "WASM_DIRECT_CONTROLLER_DESKTOP";

/// The frames a viewer holds in its pipe at most.
pub(super) const FRAMES: i32 = 4;

#[cfg(windows)]
pub(super) const WINDOWS_FRAMES: i32 = 1;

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

// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다."
/// The kind of the message of a viewer that turns the sound of the screen on
/// for it, its next byte one, or off, zero.
pub(super) const HEAR: u8 = 5;

/// The identifier of the switch of the remote desktop.
pub(super) const ID: &str = "desktop";

/// The media type of an answer of a drop (RFC 8259 clause 11).
pub(super) const JSON: &str = "application/json";

/// The field of the head of one part that names the length of its body.
pub(super) const LENGTH: &str = "Content-Length:";

/// The class and the family of the TCP table of the listeners of the
/// machine: `TCP_TABLE_OWNER_PID_LISTENER` (3) of `AF_INET` (2).
#[cfg(windows)]
pub(super) const LISTENERS: (i32, u32) = (3, 2);

/// The `u32` of one row of the TCP table of the listeners
/// (`MIB_TCPROW_OWNER_PID`: state, local address, local port, remote
/// address, remote port, process), the word of its local port, and the
/// word its rows start at, behind the count.
#[cfg(windows)]
pub(super) const LISTENER_ROW: (usize, usize, usize) = (6, 2, 1);

/// The address of the loopback interface a capture pipeline connects to.
pub(super) const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// The answer of GetExtendedTcpTable for a table larger than its buffer
/// (`ERROR_INSUFFICIENT_BUFFER` of the winerror.h of the Windows SDK).
#[cfg(windows)]
pub(super) const MORE: u32 = 122;

/// The maximum encoded frame size accepted from the capture pipeline.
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

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The silence of the screen of another machine past which the view of a
/// viewer through this controller ends: a capture sends its pictures without
/// a pause once it runs, within about 40 s of its start, so a connection
/// whose controller ended behind the network of the account, whose end never
/// reaches this controller, ends here and the viewer connects again.
pub(super) const SILENT: Duration = Duration::from_secs(90);

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The level, the option and the value of each option of the connection to
/// the screen of another machine that probes that machine once the
/// connection carries nothing for 2 s, again every 1 s, and ends the
/// connection at the third probe unanswered or at the reset of a machine
/// whose controller started again (`SO_KEEPALIVE`, then the idle time, the
/// interval and the count of the probes): a machine whose controller ended
/// behind the network of the account ends the view here within seconds,
/// while a capture that starts answers the probes and keeps it (DataPond-VM
/// at release 517: the view waited out `SILENT` 90 s at its update).
pub(super) const KEEPALIVE: [(i32, i32, i32); 4] = cfg_select! {
    target_os = "linux" => [(1, 9, 1), (6, 4, 2), (6, 5, 1), (6, 6, 3)],
    target_os = "macos" => {
        [(0xFFFF, 0x8, 1), (6, 0x10, 2), (6, 0x101, 1), (6, 0x102, 3)]
    }
    windows => [(0xFFFF, 0x8, 1), (6, 3, 2), (6, 17, 1), (6, 16, 3)],
};

/// `TCP_NODELAY` lets small WebSocket messages leave immediately.
pub(super) const NO_DELAY: (i32, i32, i32) = (6, 1, 1);

/// The sink of a capture pipeline: the loopback listener of the owner, its
/// port appended.
pub(super) const SINK: [&str; 2] = ["tcpclientsink", "host=127.0.0.1"];

/// The prefix of the port argument of the sink of a capture pipeline.
pub(super) const SINK_PORT: &str = "port=";

// 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각
// 반응하고"
/// The nominal byte budget for one video frame at 12 Mbit/s and 60 fps.
const FRAME_BYTES: i32 = 12_000_000 / 8 / 60;

/// Send each WebSocket message immediately and limit the viewer's send
/// buffer so that the newest picture can replace one waiting to be sent.
pub(super) const SENDING: [(i32, i32, i32); 2] = cfg_select! {
    target_os = "linux" => [(1, 7, 262_144), NO_DELAY],
    windows => [(0xFFFF, 0x1001, FRAME_BYTES), NO_DELAY],
    _ => [(0xFFFF, 0x1001, 262_144), NO_DELAY],
};

/// Limit the WebSocket send buffer at the forwarding controller as well.
pub(super) const RELAY_SENDING: [(i32, i32, i32); 2] = cfg_select! {
    target_os = "linux" => [(1, 7, FRAME_BYTES), NO_DELAY],
    _ => [(0xFFFF, 0x1001, FRAME_BYTES), NO_DELAY],
};

/// The time a capture pipeline takes at most to connect to its listener: the
/// first pipeline after a rest loads its program and plugins cold, past 10 s
/// at host load 71 (DataPond-VM, fault desktop 547).
pub(super) const START: Duration = Duration::from_secs(30);

/// The time an accelerated AVC pipeline has to deliver its first frame.
pub(super) const AVC_START: Duration = Duration::from_secs(2);

/// The software encoder can take several seconds to deliver its first frame
/// when the capture, color conversion, and encoding share emulated CPUs.
pub(super) const X264_START: Duration = Duration::from_secs(12);

/// The bytes of the status line that tell the upgrade of wasm-direct-http
/// from any other answer, `HTTP/1.1 101`.
pub(super) const STATUS: usize = 12;

/// The first byte of a message of sound to a viewer, one Opus packet of 10 ms
/// after it (RFC 6716).
pub(super) const SOUND: u8 = 2;

/// The elements of a sound pipeline after its source: stereo samples of
/// 48 kHz, one Opus packet of 10 ms each, and one part of a multipart stream
/// per packet.
pub(super) const SOUND_ENCODE: [&str; 15] = [
    "!",
    "audioconvert",
    "!",
    "audioresample",
    "!",
    "audio/x-raw,rate=48000,channels=2",
    "!",
    "opusenc",
    "frame-size=10",
    "bitrate=128000",
    "audio-type=restricted-lowdelay",
    "!",
    "multipartmux",
    "boundary=sound",
    "!",
];

/// The packets of sound one viewer holds unsent at most; an older one leaves
/// for each newer one past them, so a slow viewer hears the newest sound.
pub(super) const SOUNDS: usize = 64;

/// The opcode of a text frame of a WebSocket (RFC 6455, section 5.2), each
/// answer of the clipboard to a viewer.
pub(super) const TEXT: u8 = 0x1;

/// The answer of the handshake by wasm-direct-http: 101 with the accept value
/// RFC 6455 clause 1.3 gives for its key.
pub(super) const UPGRADED: &[u8] = b"HTTP/1.1 101\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\n\
    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";

/// The path of the remote desktop of the machine of a key on the local HTTP
/// owner, the key at its end.
pub(super) const VIEW: &str = "^/v1/desktop/[0-9a-f-]+$";

/// A video access unit. The tag is followed by codec, keyframe flag and
/// sequence.
pub(super) const VIDEO: u8 = 1;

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

        // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
        /// The targets of the text of the clipboard of the X display a set
        /// of a viewer offers (ICCCM section 2.6.2, freedesktop.org text
        /// types), both in UTF-8.
        pub(super) const TARGETS: [&str; 2] =
            ["UTF8_STRING", "text/plain;charset=utf-8"];

        /// The targets a read of a viewer asks for in turn: those of
        /// `TARGETS`, then the Latin-1 text of the X protocol.
        pub(super) const TEXTS: [&str; 3] =
            ["UTF8_STRING", "text/plain;charset=utf-8", "STRING"];

        // 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며"
        /// The line of an active session in its file of systemd-logind.
        pub(super) const ACTIVE: &str = "ACTIVE=1";

        /// The head of the folder of the desktop in the file of the folders
        /// of a user (xdg-user-dirs), its home written as `HOME_MARK`.
        pub(super) const DESKTOP_DIR: &str = "XDG_DESKTOP_DIR=\"";

        /// The file of the folders of a user under its home (xdg-user-dirs).
        pub(super) const DIRS: &str = ".config/user-dirs.dirs";

        /// The mark of the home in the file of the folders of a user.
        pub(super) const HOME_MARK: &str = "$HOME";

        /// The accounts of the machine (passwd(5)): name, password, user,
        /// group, comment, home and shell, each line split by `:`.
        pub(super) const PASSWD: &str = "/etc/passwd";

        /// The separator of the fields of a line of `PASSWD`.
        pub(super) const PASSWD_FIELD: char = ':';

        /// The field of the home in a line of `PASSWD`.
        pub(super) const PASSWD_HOME: usize = 5;

        /// The separator of the segments of a path.
        pub(super) const SEPARATOR: char = '/';

        /// The sessions of systemd-logind, one file each, whose lines name
        /// its user (`USER=`, `UID=`), its state (`ACTIVE=1`) and its X
        /// display.
        pub(super) const SESSIONS: &str = "/run/systemd/sessions";

        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        /// The sound server of the user of a session in the environment of
        /// a sound pipeline: the native socket of PulseAudio, which
        /// PipeWire serves alike, in the runtime folder of that user, its
        /// number of `UID_SET` between this head and `PULSE_TAIL`.
        pub(super) const PULSE_SET: &str = "PULSE_SERVER=unix:/run/user/";

        /// The tail of the native socket of the sound server of a user.
        pub(super) const PULSE_TAIL: &str = "/pulse/native";

        /// The source of a sound pipeline: the monitor of the default sink
        /// of the sound server, the sound the session plays.
        pub(super) const SOUND_SOURCE: &[&str] =
            &["pulsesrc", "device=@DEFAULT_MONITOR@"];

        /// The head of the line of the number of the user of a session.
        pub(super) const UID_SET: &str = "UID=";

        /// The end of one URI of a `text/uri-list` (RFC 2483 clause 5).
        pub(super) const URI_END: &str = "\r\n";

        /// The head of the URI of a local file (RFC 8089 clause 2).
        pub(super) const URI_FILE: &str = "file://";

        /// The bytes of a path a URI keeps besides letters and digits: the
        /// unreserved marks and the separator (RFC 3986 clauses 2.3, 3.3).
        pub(super) const URI_KEEP: &[u8] = b"-._~/";

        /// The head of the line of the user of a session.
        pub(super) const USER_SET: &str = "USER=";
    }
    target_os = "macos" => {
        /// The environment value of the home of the user of the controller.
        pub(super) const HOME_ENV: &str = "HOME";

        /// The identifier of the home of the user of the desktop, where the
        /// controller runs as that user.
        pub(super) const HOME_ID: &str = "desktop-home";

        /// The program of a capture pipeline, of the official GStreamer
        /// runtime.
        pub(super) const LAUNCH: &str = "/Library/Frameworks/GStreamer.framework/Versions/1.0/bin/gst-launch-1.0";

        /// The separator of the segments of a path.
        pub(super) const SEPARATOR: char = '/';

        /// The source of a sound pipeline in its line: none, as the official
        /// GStreamer runtime of macOS holds no source of the sound a session
        /// plays (osxaudiosrc takes the input devices alone), and the head
        /// of the line carries the source of the PCM of the tap.
        pub(super) const SOUND_SOURCE: &[&str] = &[];

        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        /// The parse of the PCM of the tap in a sound pipeline ahead of its
        /// rate: stereo 32-bit floats of the bytes of its loopback
        /// connection.
        pub(super) const TAP_PARSE: [&str; 6] = [
            "!",
            "rawaudioparse",
            "use-sink-caps=false",
            "format=pcm",
            "pcm-format=f32le",
            "num-channels=2",
        ];

        /// The prefix of the rate argument of the parse of the PCM of the
        /// tap.
        pub(super) const TAP_RATE: &str = "sample-rate=";

        /// The source of the PCM of the tap in a sound pipeline ahead of its
        /// port: the loopback connection the controller feeds.
        pub(super) const TAP_SOURCE: [&str; 2] =
            ["tcpclientsrc", "host=127.0.0.1"];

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

        /// The environment value of the profile of the user of the
        /// controller.
        pub(super) const HOME_ENV: &str = "USERPROFILE";

        /// The identifier of the home of the user of the desktop, where the
        /// controller runs as that user.
        pub(super) const HOME_ID: &str = "desktop-home";

        /// The separator of the segments of a path.
        pub(super) const SEPARATOR: char = '\\';

        // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬
        // 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
        /// The source of a sound pipeline: the loopback of the default
        /// render endpoint through WASAPI, the sound the session plays.
        pub(super) const SOUND_SOURCE: &[&str] =
            &["wasapi2src", "loopback=true", "low-latency=true"];

        /// The source of a capture pipeline: the main screen through
        /// Direct3D 11.
        pub(super) const SOURCE: [&str; 2] =
            ["d3d11screencapturesrc", "show-cursor=true"];

        /// Windows Graphics Capture also works on displays without DXGI
        /// duplication.
        pub(super) const WGC_SOURCE: &[&str] = &[
            "d3d11screencapturesrc",
            "capture-api=wgc",
            "show-cursor=true",
        ];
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

        // 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
        // 제공하는 것에 동의한 것이다."
        /// The arguments of `PLUTIL` that set `BYPASS_KEY` true in
        /// `MANAGED_ACCESS`.
        pub(super) const BYPASS: [&str; 5] =
            ["-replace", BYPASS_KEY, "-bool", "YES", MANAGED_ACCESS];

        /// The key of the managed application access preference that has
        /// replayd skip the approval it asks the console user for at a
        /// capture.
        pub(super) const BYPASS_KEY: &str = "forceBypassScreenCaptureAlert";

        /// The end of the tag of a key in the XML form of a property list.
        pub(super) const KEY_END: &[u8] = b"</key>";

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

        /// The directory of the managed preferences of the machine.
        pub(super) const MANAGED: &str = "/Library/Managed Preferences";

        /// The managed application access preference of the machine, which
        /// replayd reads at its start.
        pub(super) const MANAGED_ACCESS: &str =
            "/Library/Managed Preferences/com.apple.applicationaccess.plist";

        /// The arguments of `PLUTIL` that create `MANAGED_ACCESS` in the XML
        /// form.
        pub(super) const MANAGED_CREATE: [&str; 3] =
            ["-create", "xml1", MANAGED_ACCESS];

        /// The mode of `MANAGED` when the controller makes it: replayd of
        /// the console user reads through it.
        pub(super) const MANAGED_MODE: u32 = 0o755;

        /// The move of the pointer and its button of Quartz with no button
        /// pressed and with the button 1, 2 or 3 of the X protocol pressed.
        pub(super) const MOVES: [(u32, u32); 4] = [
            (MOVED, 0),
            (LEFT_DRAGGED, 0),
            (OTHER_DRAGGED, 2),
            (RIGHT_DRAGGED, 1),
        ];

        /// The program that ends the processes that read `MANAGED_ACCESS`.
        pub(super) const PKILL: &str = "/usr/bin/pkill";

        /// The program that reads and writes property lists.
        pub(super) const PLUTIL: &str = "/usr/bin/plutil";

        /// The milliseconds of the eDMA process wait on `PLUTIL` and `PKILL`.
        pub(super) const PREFERENCE_WAIT: u32 = 10_000;

        /// The arguments of `PKILL` that end replayd and the notification
        /// center that shows its approvals, by their whole names, with the
        /// signal that no process catches (pkill(1), signal(7)), so launchd
        /// starts them again on demand with `MANAGED_ACCESS` read.
        pub(super) const REREAD: [&str; 3] =
            ["-KILL", "-x", "replayd|UserNotificationCenter"];

        /// The value true in the XML form of a property list.
        pub(super) const TRUE: &[u8] = b"<true/>";

        /// The status of `PKILL` that matched zero processes (pkill(1)).
        pub(super) const UNMATCHED: i32 = 1;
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
