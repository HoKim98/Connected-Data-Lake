//! Reads the target's input marker from the viewer's X11 screen.
//!
//! Focus the console's canvas and pass its physical screen rectangle in
//! pixels. Run Chrome with devtools.timeline tracing to obtain the keydown
//! EventDispatch timestamp between each injection and observation. On Linux,
//! Chrome's JSON trace timestamps and these markers use CLOCK_MONOTONIC.
//! Extract one timestamp per line with jq.
//! ```text
//! .traceEvents | map(select(.name == "EventDispatch" and .args.data.type == "keydown")) | sort_by(.ts) | .[].ts
//! rd-visible --browser-p50 screen-marks.tsv < chrome-keydown-us.txt
//! ```
//! An optional input display supports isolated capture calibration.
#![no_std]
#![no_main]

use core::{
    ffi::{CStr, c_char, c_int, c_long, c_uint, c_ulong, c_void},
    panic::PanicInfo,
    ptr,
};

type Display = *mut c_void;
type File = *mut c_void;

#[repr(C)]
struct Timespec {
    seconds: c_long,
    nanos: c_long,
}

#[link(name = "X11")]
unsafe extern "C" {
    fn XOpenDisplay(name: *const c_char) -> Display;
    fn XCloseDisplay(display: Display) -> c_int;
    fn XDefaultRootWindow(display: Display) -> c_ulong;
    fn XKeysymToKeycode(display: Display, keysym: c_ulong) -> u8;
    fn XFlush(display: Display) -> c_int;
    fn XGetImage(
        display: Display,
        root: c_ulong,
        x: c_int,
        y: c_int,
        width: c_uint,
        height: c_uint,
        mask: c_ulong,
        format: c_int,
    ) -> *mut c_void;
    fn XGetPixel(image: *mut c_void, x: c_int, y: c_int) -> c_ulong;
    fn XDestroyImage(image: *mut c_void) -> c_int;
}

#[link(name = "Xtst")]
unsafe extern "C" {
    fn XTestFakeKeyEvent(
        display: Display,
        keycode: c_uint,
        press: c_int,
        delay: c_ulong,
    ) -> c_int;
}

#[link(name = "c")]
unsafe extern "C" {
    fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int;
    fn nanosleep(time: *const Timespec, remain: *mut Timespec) -> c_int;
    fn dprintf(fd: c_int, format: *const c_char, ...) -> c_int;
    fn fopen(path: *const c_char, mode: *const c_char) -> File;
    fn fclose(file: File) -> c_int;
    fn fgets(line: *mut c_char, size: c_int, file: File) -> *mut c_char;
    static stdin: File;
    fn _exit(status: c_int) -> !;
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    fail(c"probe panic");
}

fn fail(message: &CStr) -> ! {
    unsafe {
        dprintf(2, c"desktop display probe: %s\n".as_ptr(), message.as_ptr());
        _exit(1)
    }
}

fn micros() -> u64 {
    let mut time = Timespec {
        seconds: 0,
        nanos: 0,
    };
    if unsafe { clock_gettime(1, &mut time) } != 0 {
        fail(c"monotonic clock");
    }
    time.seconds as u64 * 1_000_000 + time.nanos as u64 / 1_000
}

fn wait_ms(millis: c_long) {
    let time = Timespec {
        seconds: 0,
        nanos: millis * 1_000_000,
    };
    unsafe { nanosleep(&time, ptr::null_mut()) };
}

fn line<'a>(file: File, buffer: &'a mut [c_char; 128]) -> Option<&'a str> {
    unsafe {
        if fgets(buffer.as_mut_ptr(), buffer.len() as c_int, file).is_null() {
            return None;
        }
        let line = CStr::from_ptr(buffer.as_ptr())
            .to_str()
            .unwrap_or_else(|_| fail(c"invalid trace line"));
        Some(
            line.strip_suffix('\n')
                .unwrap_or_else(|| fail(c"incomplete trace line")),
        )
    }
}

fn timestamp(value: &str) -> u64 {
    value
        .parse()
        .unwrap_or_else(|_| fail(c"invalid monotonic timestamp"))
}

fn median(label: &CStr, samples: &mut [u64; 20]) {
    samples.sort_unstable();
    unsafe {
        dprintf(
            1,
            c"%s\t%llu\n".as_ptr(),
            label.as_ptr(),
            samples[9].midpoint(samples[10]),
        );
    }
}

fn browser_p50(mark_path: &CStr) {
    let marks = unsafe { fopen(mark_path.as_ptr(), c"r".as_ptr()) };
    if marks.is_null() {
        fail(c"cannot open screen marks");
    }
    let events = unsafe { stdin };
    let mut event_buffer = [0; 128];
    let mut mark_buffer = [0; 128];
    let next_event =
        |buffer: &mut [c_char; 128]| line(events, buffer).map(timestamp);
    let mut event = next_event(&mut event_buffer);
    let mut previous = 0;
    let mut samples = [0; 20];
    for sample in &mut samples {
        let [kind, _, sent, shown] = line(marks, &mut mark_buffer)
            .and_then(|value| value.split_once('\t'))
            .and_then(|(kind, rest)| {
                let (count, bounds) = rest.split_once('\t')?;
                let (sent, shown) = bounds.split_once('\t')?;
                Some([kind, count, sent, shown])
            })
            .unwrap_or_else(|| fail(c"missing screen marker sample"));
        let (sent, shown) = (timestamp(sent), timestamp(shown));
        if kind != "input" || sent <= previous || shown <= sent {
            fail(c"invalid screen marker interval");
        }
        previous = shown;
        while event.is_some_and(|value| value < sent) {
            event = next_event(&mut event_buffer);
        }
        let dispatch =
            event.filter(|value| *value <= shown).unwrap_or_else(|| {
                fail(c"no browser keydown in the screen marker interval")
            });
        event = next_event(&mut event_buffer);
        if event.is_some_and(|value| value <= shown) {
            fail(c"multiple browser keydowns in one screen marker interval");
        }
        *sample = shown - dispatch;
    }
    if !line(marks, &mut mark_buffer)
        .is_some_and(|value| value.starts_with("x11_input_to_visible_p50_us\t"))
    {
        fail(c"incomplete display probe");
    }
    unsafe { fclose(marks) };
    median(c"browser_event_to_visible_p50_us", &mut samples);
}

struct Canvas {
    x: c_int,
    y: c_int,
    width: c_int,
    height: c_int,
}

impl Canvas {
    fn marker(&self, display: Display, root: c_ulong) -> Option<u8> {
        let column =
            |source| ((i64::from(self.width) * source) / 1920) as c_int;
        let row = (i64::from(self.height) * 56 / 1080) as c_int;
        unsafe {
            let scan = XGetImage(
                display,
                root,
                self.x,
                self.y + row,
                self.width as c_uint,
                1,
                !0,
                2,
            );
            if scan.is_null() {
                fail(c"cannot read the canvas on the X11 root window");
            }
            let pixel = |source| XGetPixel(scan, column(source), 0) & 0xffffff;
            // The two saturated guards distinguish this test pattern from
            // the console background, loading overlays and other screens.
            let left = pixel(48);
            let right = pixel(1872);
            let guards =
                left & 0xc0c0c0 == 0xc000c0 && right & 0xc0c0c0 == 0x00c000;
            let mut counter = guards.then_some(0);
            for bit in 0..8 {
                let sample = pixel(1216 + 76 * bit);
                counter = match (counter, sample & 0xc0c0c0) {
                    (Some(value), 0xc0c0c0) => Some(value | (1 << bit)),
                    (Some(value), 0) => Some(value),
                    _ => None,
                };
            }
            XDestroyImage(scan);
            counter
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    let arg = |index| unsafe { CStr::from_ptr(*argv.add(index)) };
    if argc == 3 && arg(1) == c"--browser-p50" {
        browser_p50(arg(2));
        return 0;
    }
    if !(5..=6).contains(&argc) {
        fail(c"usage: rd-visible canvas-x canvas-y canvas-width canvas-height [input-display]");
    }
    let number = |index| {
        arg(index)
            .to_str()
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or_else(|| fail(c"invalid canvas geometry"))
    };
    let canvas = Canvas {
        x: number(1),
        y: number(2),
        width: number(3),
        height: number(4),
    };
    if canvas.x < 0 || canvas.y < 0 || canvas.width < 640 || canvas.height < 360
    {
        fail(c"canvas must be visible and at least 640x360");
    }
    let display = unsafe { XOpenDisplay(ptr::null()) };
    let input = unsafe {
        if argc == 6 {
            XOpenDisplay(arg(5).as_ptr())
        } else {
            display
        }
    };
    if display.is_null() || input.is_null() {
        fail(c"cannot open the X11 display");
    }
    let root = unsafe { XDefaultRootWindow(display) };
    let key = unsafe { XKeysymToKeycode(input, b'a'.into()) };
    if key == 0 {
        fail(c"input key is unavailable");
    }
    let mut samples = [0; 20];
    for (index, sample) in samples.iter_mut().enumerate() {
        wait_ms(130 + (37 * index as c_long) % 179);
        let before = canvas
            .marker(display, root)
            .unwrap_or_else(|| fail(c"input marker is not visible"));
        let sent = micros();
        unsafe {
            if XTestFakeKeyEvent(input, key.into(), 1, 0) == 0
                || XTestFakeKeyEvent(input, key.into(), 0, 0) == 0
            {
                fail(c"XTEST input injection failed");
            }
            XFlush(input);
        }
        let shown = loop {
            let counter = canvas.marker(display, root);
            let observed = micros();
            if counter == Some(before.wrapping_add(1)) {
                break observed;
            }
            if counter.is_some_and(|value| value != before) {
                fail(c"unexpected input marker sequence");
            }
            if observed - sent > 2_000_000 {
                fail(c"no response to injected input");
            }
            wait_ms(1);
        };
        *sample = shown - sent;
        unsafe {
            dprintf(
                1,
                c"input\t%u\t%llu\t%llu\n".as_ptr(),
                u32::from(before.wrapping_add(1)),
                sent,
                shown,
            );
        }
    }
    median(c"x11_input_to_visible_p50_us", &mut samples);
    unsafe {
        if input != display {
            XCloseDisplay(input);
        }
        XCloseDisplay(display);
    }
    0
}
