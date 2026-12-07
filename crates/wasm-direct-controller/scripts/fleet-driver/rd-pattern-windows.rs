#![no_std]
#![no_main]

use core::{
    ffi::{c_char, c_void},
    panic::PanicInfo,
    ptr,
};

type Handle = *mut c_void;

#[repr(C)]
struct WindowClass {
    style: u32,
    procedure: extern "system" fn(Handle, u32, usize, isize) -> isize,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu: *const c_char,
    name: *const c_char,
}

#[repr(C)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
struct Message {
    window: Handle,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    x: i32,
    y: i32,
    private: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleA(name: *const c_char) -> Handle;
    fn ExitProcess(code: u32) -> !;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn GetStockObject(kind: i32) -> Handle;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SetProcessDPIAware() -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn RegisterClassA(class: *const WindowClass) -> u16;
    fn CreateWindowExA(
        extended: u32,
        class: *const c_char,
        name: *const c_char,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        parameter: Handle,
    ) -> Handle;
    fn SetForegroundWindow(window: Handle) -> i32;
    fn SetTimer(
        window: Handle,
        id: usize,
        time: u32,
        callback: Handle,
    ) -> usize;
    fn GetMessageA(
        message: *mut Message,
        window: Handle,
        min: u32,
        max: u32,
    ) -> i32;
    fn DispatchMessageA(message: *const Message) -> isize;
    fn DefWindowProcA(
        window: Handle,
        message: u32,
        key: usize,
        flags: isize,
    ) -> isize;
    fn PostQuitMessage(code: i32);
    fn GetDC(window: Handle) -> Handle;
    fn GetCursorPos(point: *mut Point) -> i32;
    fn ReleaseDC(window: Handle, dc: Handle) -> i32;
    fn FillRect(dc: Handle, rect: *const Rect, brush: Handle) -> i32;
}

const WM_CLOSE: u32 = 0x0010;
const WM_TIMER: u32 = 0x0113;
const BLACK_BRUSH: i32 = 4;
const WHITE_BRUSH: i32 = 0;
const COUNTER_ORIGIN: i32 = 1192;
const COUNTER_PITCH: i32 = 76;

// Window messages are dispatched on the single thread that owns the pattern.
static mut COUNTER: u8 = 0;
static mut PHASE: bool = false;

extern "system" fn window_message(
    window: Handle,
    message: u32,
    key: usize,
    flags: isize,
) -> isize {
    unsafe {
        match message {
            WM_CLOSE => PostQuitMessage(0),
            WM_TIMER => {
                let mut point = Point { x: 0, y: 0 };
                let next_x = if COUNTER % 2 == 0 { 111 } else { 222 };
                if GetCursorPos(&raw mut point) != 0
                    && point.x == next_x
                    && point.y == 300
                {
                    COUNTER = COUNTER.wrapping_add(1);
                }
                let dc = GetDC(window);
                let black = GetStockObject(BLACK_BRUSH);
                let white = GetStockObject(WHITE_BRUSH);
                PHASE = !PHASE;
                let blink = Rect {
                    left: 16,
                    top: 16,
                    right: 80,
                    bottom: 96,
                };
                FillRect(dc, &blink, if PHASE { white } else { black });
                for bit in 0..8 {
                    let left = COUNTER_ORIGIN + COUNTER_PITCH * bit;
                    let cell = Rect {
                        left,
                        top: 16,
                        right: left + 48,
                        bottom: 96,
                    };
                    FillRect(
                        dc,
                        &cell,
                        if COUNTER & (1 << bit) != 0 {
                            white
                        } else {
                            black
                        },
                    );
                }
                ReleaseDC(window, dc);
            }
            _ => return DefWindowProcA(window, message, key, flags),
        }
    }
    0
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe { ExitProcess(1) }
}

#[unsafe(no_mangle)]
extern "system" fn mainCRTStartup() -> ! {
    unsafe {
        let null = ptr::null_mut();
        SetProcessDPIAware();
        let name = c"Conductor desktop input pattern".as_ptr();
        let instance = GetModuleHandleA(ptr::null());
        let class = WindowClass {
            style: 0,
            procedure: window_message,
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: null,
            cursor: null,
            background: GetStockObject(BLACK_BRUSH),
            menu: ptr::null(),
            name,
        };
        let width = GetSystemMetrics(0);
        let height = GetSystemMetrics(1);
        if width < 1800 || height < 96 || RegisterClassA(&class) == 0 {
            ExitProcess(1);
        }
        let window = CreateWindowExA(
            8,
            name,
            name,
            0x9000_0000,
            0,
            0,
            width,
            height,
            null,
            null,
            instance,
            null,
        );
        if window.is_null() || SetTimer(window, 1, 16, null) == 0 {
            ExitProcess(1);
        }
        SetForegroundWindow(window);
        let mut message = core::mem::MaybeUninit::<Message>::uninit();
        loop {
            let result = GetMessageA(message.as_mut_ptr(), null, 0, 0);
            if result <= 0 {
                ExitProcess(u32::from(result < 0));
            }
            DispatchMessageA(message.as_ptr());
        }
    }
}
