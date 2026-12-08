// A 60 Hz X11 workload with counters for frames and user input.
#![no_std]
#![no_main]

use core::{
    ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void},
    panic::PanicInfo,
};

type Display = *mut c_void;
type Gc = *mut c_void;
type Window = c_ulong;

#[repr(C)]
struct Timespec {
    seconds: c_long,
    nanos: c_long,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    returned: i16,
}

#[repr(C)]
struct WindowAttributes {
    background_pixmap: c_ulong,
    background_pixel: c_ulong,
    border_pixmap: c_ulong,
    border_pixel: c_ulong,
    bit_gravity: c_int,
    win_gravity: c_int,
    backing_store: c_int,
    backing_planes: c_ulong,
    backing_pixel: c_ulong,
    save_under: c_int,
    event_mask: c_long,
    do_not_propagate_mask: c_long,
    override_redirect: c_int,
    colormap: c_ulong,
    cursor: c_ulong,
}

#[link(name = "X11")]
unsafe extern "C" {
    fn XOpenDisplay(name: *const c_char) -> Display;
    fn XDefaultScreen(display: Display) -> c_int;
    fn XDisplayWidth(display: Display, screen: c_int) -> c_int;
    fn XDisplayHeight(display: Display, screen: c_int) -> c_int;
    fn XRootWindow(display: Display, screen: c_int) -> Window;
    fn XConnectionNumber(display: Display) -> c_int;
    fn XCreateSimpleWindow(
        display: Display,
        parent: Window,
        x: c_int,
        y: c_int,
        width: c_uint,
        height: c_uint,
        border_width: c_uint,
        border: c_ulong,
        background: c_ulong,
    ) -> Window;
    fn XChangeWindowAttributes(
        display: Display,
        window: Window,
        mask: c_ulong,
        values: *mut WindowAttributes,
    ) -> c_int;
    fn XSelectInput(display: Display, window: Window, mask: c_long) -> c_int;
    fn XMapRaised(display: Display, window: Window) -> c_int;
    fn XSetInputFocus(
        display: Display,
        window: Window,
        revert: c_int,
        time: c_ulong,
    ) -> c_int;
    fn XGetInputFocus(
        display: Display,
        window: *mut Window,
        revert: *mut c_int,
    ) -> c_int;
    fn XCreateGC(
        display: Display,
        window: Window,
        mask: c_ulong,
        values: *mut c_void,
    ) -> Gc;
    fn XCreatePixmap(
        display: Display,
        window: Window,
        width: c_uint,
        height: c_uint,
        depth: c_uint,
    ) -> Window;
    fn XDefaultDepth(display: Display, screen: c_int) -> c_int;
    fn XSetForeground(display: Display, gc: Gc, pixel: c_ulong) -> c_int;
    fn XFillRectangle(
        display: Display,
        drawable: Window,
        gc: Gc,
        x: c_int,
        y: c_int,
        width: c_uint,
        height: c_uint,
    ) -> c_int;
    fn XCopyArea(
        display: Display,
        source: Window,
        destination: Window,
        gc: Gc,
        x: c_int,
        y: c_int,
        width: c_uint,
        height: c_uint,
        dx: c_int,
        dy: c_int,
    ) -> c_int;
    fn XFlush(display: Display) -> c_int;
    fn XCheckMaskEvent(
        display: Display,
        mask: c_long,
        event: *mut c_void,
    ) -> c_int;
    fn XLookupKeysym(event: *mut c_void, index: c_int) -> c_ulong;
    fn XkbSetDetectableAutoRepeat(
        display: Display,
        enabled: c_int,
        supported: *mut c_int,
    ) -> c_int;
    fn XDestroyWindow(display: Display, window: Window) -> c_int;
    fn XCloseDisplay(display: Display) -> c_int;
}

#[link(name = "c")]
unsafe extern "C" {
    fn clock_gettime(clock: c_int, time: *mut Timespec) -> c_int;
    fn ppoll(
        fds: *mut PollFd,
        count: usize,
        timeout: *const Timespec,
        mask: *const c_void,
    ) -> c_int;
    fn puts(message: *const c_char) -> c_int;
    fn printf(format: *const c_char, ...) -> c_int;
    fn fflush(stream: *mut c_void) -> c_int;
    fn abort() -> !;
}

const WIDTH: c_uint = 1920;
const HEIGHT: c_uint = 1080;
const SECOND: c_long = 1_000_000_000;
const MONOTONIC: c_int = 1;
const KEY_PRESS: c_int = 2;
const KEY_RELEASE: c_int = 3;
const KEY_MASK: c_long = 1 | (1 << 1);
const A: c_ulong = 0x61;
const ESCAPE: c_ulong = 0xff1b;
const INPUT_LEFT: c_int = 1192;
const INPUT_PITCH: c_int = 76;
const INPUT_WIDTH: c_uint = 7 * INPUT_PITCH as c_uint + 48;

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    unsafe { abort() }
}

fn nanos() -> c_long {
    let mut time = Timespec {
        seconds: 0,
        nanos: 0,
    };
    unsafe { clock_gettime(MONOTONIC, &mut time) };
    time.seconds * SECOND + time.nanos
}

fn fill(
    display: Display,
    pixmap: Window,
    gc: Gc,
    pixel: c_ulong,
    x: c_int,
    y: c_int,
    w: c_uint,
    h: c_uint,
) {
    unsafe {
        XSetForeground(display, gc, pixel);
        XFillRectangle(display, pixmap, gc, x, y, w, h);
    }
}

fn input_marker(display: Display, pixmap: Window, gc: Gc, inputs: c_long) {
    fill(display, pixmap, gc, 0, INPUT_LEFT, 16, INPUT_WIDTH, 80);
    for bit in 0..8 {
        if inputs & (1 << bit) != 0 {
            fill(
                display,
                pixmap,
                gc,
                0xffffff,
                INPUT_LEFT + INPUT_PITCH * bit,
                16,
                48,
                80,
            );
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn main() -> c_int {
    unsafe {
        let display = XOpenDisplay(core::ptr::null());
        if display.is_null() {
            puts(c"Cannot open the capture display".as_ptr());
            return 1;
        }
        let screen = XDefaultScreen(display);
        if XDisplayWidth(display, screen) != WIDTH as c_int
            || XDisplayHeight(display, screen) != HEIGHT as c_int
        {
            puts(c"The capture display must be 1920x1080".as_ptr());
            XCloseDisplay(display);
            return 1;
        }

        let mut detectable_repeat = 0;
        XkbSetDetectableAutoRepeat(display, 1, &mut detectable_repeat);
        if detectable_repeat == 0 {
            puts(c"X11 detectable autorepeat is required".as_ptr());
            XCloseDisplay(display);
            return 1;
        }
        let root = XRootWindow(display, screen);
        let window =
            XCreateSimpleWindow(display, root, 0, 0, WIDTH, HEIGHT, 0, 0, 0);
        let mut previous_focus = 0;
        let mut previous_revert = 0;
        XGetInputFocus(display, &mut previous_focus, &mut previous_revert);
        let mut attributes: WindowAttributes = core::mem::zeroed();
        attributes.override_redirect = 1;
        XChangeWindowAttributes(display, window, 1 << 9, &mut attributes);
        XSelectInput(display, window, KEY_MASK);
        XMapRaised(display, window);
        XSetInputFocus(display, window, 1, 0);
        let gc = XCreateGC(display, window, 0, core::ptr::null_mut());
        let pixmap = XCreatePixmap(
            display,
            window,
            WIDTH,
            HEIGHT,
            XDefaultDepth(display, screen) as c_uint,
        );

        let started = nanos();
        let mut next_refresh = 0;
        let mut event_fd = PollFd {
            fd: XConnectionNumber(display),
            events: 1,
            returned: 0,
        };
        let mut checked_focus = -30;
        let mut inputs: c_long = 0;
        let mut pressed = false;
        let mut event = [0 as c_long; 24];
        puts(c"READY 1920x1080".as_ptr());
        fflush(core::ptr::null_mut());

        'run: loop {
            let refresh = (nanos() - started) * 60 / SECOND;
            if refresh >= 300 * 60 {
                break;
            }
            if refresh - checked_focus >= 30 {
                let mut focus = 0;
                let mut revert = 0;
                XGetInputFocus(display, &mut focus, &mut revert);
                if focus != window {
                    XSetInputFocus(display, window, 1, 0);
                }
                checked_focus = refresh;
            }
            // XEvent is a C union with 24 longs of storage.
            while XCheckMaskEvent(display, KEY_MASK, event.as_mut_ptr().cast())
                != 0
            {
                let kind = event.as_ptr().cast::<c_int>().read();
                let key = XLookupKeysym(event.as_mut_ptr().cast(), 0);
                if kind == KEY_PRESS && key == ESCAPE {
                    break 'run;
                }
                if key == A && kind == KEY_RELEASE {
                    pressed = false;
                }
                if key == A && kind == KEY_PRESS && !pressed {
                    let received = nanos();
                    pressed = true;
                    inputs += 1;
                    input_marker(display, pixmap, gc, inputs);
                    XCopyArea(
                        display,
                        pixmap,
                        window,
                        gc,
                        INPUT_LEFT,
                        16,
                        INPUT_WIDTH,
                        80,
                        INPUT_LEFT,
                        16,
                    );
                    XFlush(display);
                    printf(c"INPUT %ld %ld\n".as_ptr(), inputs, received);
                    fflush(core::ptr::null_mut());
                }
            }

            let deadline = started + (next_refresh * SECOND + 59) / 60;
            let remaining = deadline - nanos();
            if remaining > 0 {
                let timeout = Timespec {
                    seconds: remaining / SECOND,
                    nanos: remaining % SECOND,
                };
                // XCheckMaskEvent drains Xlib before the socket wait. Either
                // fresh input or the next scheduled draw wakes the loop.
                ppoll(&mut event_fd, 1, &timeout, core::ptr::null());
                continue;
            }

            for y in 0..9 {
                for x in 0..16 {
                    let shade =
                        ((x * 13 + y * 27 + refresh * 2) & 127) as c_ulong;
                    let color = if (x + y) % 2 == 0 {
                        0x182840 + shade * 0x010100
                    } else {
                        0x381028 + shade * 0x000101
                    };
                    fill(
                        display,
                        pixmap,
                        gc,
                        color,
                        x as c_int * 120,
                        y as c_int * 120,
                        120,
                        120,
                    );
                }
            }

            // A single server-side copy publishes the patch and the counter
            // together.
            fill(display, pixmap, gc, 0, 0, 0, WIDTH, 112);
            fill(display, pixmap, gc, 0xff00ff, 16, 16, 64, 80);
            fill(display, pixmap, gc, 0x00ff00, 1840, 16, 64, 80);
            for bit in 0..16 {
                if refresh & (1 << bit) != 0 {
                    fill(
                        display,
                        pixmap,
                        gc,
                        0xffffff,
                        112 + 64 * bit,
                        16,
                        48,
                        80,
                    );
                }
            }
            input_marker(display, pixmap, gc, inputs);
            XCopyArea(display, pixmap, window, gc, 0, 0, WIDTH, HEIGHT, 0, 0);
            XFlush(display);

            next_refresh = (next_refresh + 1).max(refresh + 1);
        }
        XDestroyWindow(display, window);
        XSetInputFocus(display, previous_focus, previous_revert, 0);
        XCloseDisplay(display);
    }
    0
}
