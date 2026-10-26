//! A private message window observes raw button and Escape events without
//! intercepting input. Only the drop point and cancellation state are kept.
use super::consts::{
    GESTURE_BUTTON_DOWN, GESTURE_CLASS, GESTURE_KEYBOARD, GESTURE_MESSAGES,
    GESTURE_MOUSE, GESTURE_RELEASE_MS, GESTURE_USAGE_PAGE,
};
use alloc::{boxed::Box, vec::Vec};
use core::{mem, ptr};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::{
        LibraryLoader::GetModuleHandleW, SystemInformation::GetTickCount,
        Threading::GetCurrentThreadId,
    },
    UI::{
        Input::{KeyboardAndMouse::VK_ESCAPE, *},
        WindowsAndMessaging::*,
    },
};

struct State {
    revision: u64,
    held: bool,
    cancelled: bool,
    consumed: bool,
    released: u32,
    point: POINT,
    message: POINT,
    failed: bool,
}

unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut State;
        if message == WM_INPUT && !state.is_null() {
            let state = &mut *state;
            let mut raw: RAWINPUT = mem::zeroed();
            let mut size = mem::size_of::<RAWINPUT>() as u32;
            let length = GetRawInputData(
                lparam as HRAWINPUT,
                RID_INPUT,
                (&mut raw as *mut RAWINPUT).cast(),
                &mut size,
                mem::size_of::<RAWINPUTHEADER>() as u32,
            );
            if length == u32::MAX || length > mem::size_of::<RAWINPUT>() as u32
            {
                state.failed = true;
                state.cancelled = true;
            } else if raw.header.dwType == RIM_TYPEKEYBOARD {
                let key = raw.data.keyboard;
                if key.VKey == VK_ESCAPE && key.Flags & 1 == 0 {
                    state.cancelled = true;
                }
            } else if raw.header.dwType == RIM_TYPEMOUSE {
                let flags = raw.data.mouse.Anonymous.Anonymous.usButtonFlags;
                if flags & GESTURE_BUTTON_DOWN != 0 {
                    state.revision = state.revision.wrapping_add(1);
                    state.held = flags & GESTURE_BUTTON_DOWN == 1;
                    state.cancelled = !state.held;
                    state.consumed = !state.held;
                }
                if flags & 2 != 0 {
                    state.held = false;
                    state.released = GetMessageTime() as u32;
                    state.point = state.message;
                }
            }
        }
        // DefWindowProc also releases the system's foreground raw-input data.
        DefWindowProcW(window, message, wparam, lparam)
    }
}

pub struct Gesture {
    window: HWND,
    thread: u32,
    class: Vec<u16>,
    state: Box<State>,
}

impl Gesture {
    pub fn new() -> Result<Self> {
        let mut point = POINT { x: 0, y: 0 };
        if unsafe { GetCursorPos(&mut point) } == 0 {
            bail!(PermissionDenied, "the desktop pointer is unavailable");
        }
        let class = GESTURE_CLASS.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut value = Self {
            window: ptr::null_mut(),
            thread: unsafe { GetCurrentThreadId() },
            class,
            state: Box::new(State {
                revision: 0,
                held: false,
                cancelled: true,
                consumed: true,
                released: 0,
                point,
                message: point,
                failed: false,
            }),
        };
        // The local runtime owns this window and all its message dispatch.
        // State remains pinned until after the window has been destroyed.
        unsafe {
            let instance = GetModuleHandleW(ptr::null());
            let definition = WNDCLASSW {
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                lpszClassName: value.class.as_ptr(),
                ..mem::zeroed()
            };
            if RegisterClassW(&definition) == 0 {
                bail!(
                    ResourceBusy,
                    "the desktop gesture window already exists"
                );
            }
            value.window = CreateWindowExW(
                0,
                value.class.as_ptr(),
                value.class.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                instance,
                ptr::null(),
            );
            if value.window.is_null() {
                bail!(Other, "the desktop gesture window could not be created");
            }
            SetWindowLongPtrW(
                value.window,
                GWLP_USERDATA,
                (&mut *value.state as *mut State) as isize,
            );
            let devices =
                [GESTURE_MOUSE, GESTURE_KEYBOARD].map(|usage| RAWINPUTDEVICE {
                    usUsagePage: GESTURE_USAGE_PAGE,
                    usUsage: usage,
                    dwFlags: RIDEV_INPUTSINK,
                    hwndTarget: value.window,
                });
            if RegisterRawInputDevices(
                devices.as_ptr(),
                devices.len() as u32,
                mem::size_of::<RAWINPUTDEVICE>() as u32,
            ) == 0
            {
                bail!(
                    PermissionDenied,
                    "Windows did not grant desktop gesture events"
                );
            }
        }
        Ok(value)
    }

    pub fn update(&mut self) -> Result<()> {
        if unsafe { GetCurrentThreadId() } != self.thread {
            bail!(
                PermissionDenied,
                "desktop gestures belong to their local runtime"
            );
        }
        unsafe {
            let mut message: MSG = mem::zeroed();
            for _ in 0..GESTURE_MESSAGES {
                if PeekMessageW(&mut message, self.window, 0, 0, PM_REMOVE) == 0
                {
                    if self.state.failed {
                        bail!(
                            Other,
                            "the desktop gesture event could not be read"
                        );
                    }
                    return Ok(());
                }
                self.state.message = message.pt;
                DispatchMessageW(&message);
            }
        }
        self.state.cancelled = true;
        Err(ErrorKind::WouldBlock.into())
    }

    pub fn take(&mut self) -> Result<Option<u64>> {
        self.update()?;
        if self.state.held
            || self.state.cancelled
            || self.state.consumed
            || unsafe { GetTickCount() }.wrapping_sub(self.state.released)
                > GESTURE_RELEASE_MS
        {
            return Ok(None);
        }
        self.state.consumed = true;
        Ok(Some(self.state.revision))
    }

    pub fn current(&mut self, revision: u64) -> Result<bool> {
        self.update()?;
        Ok(revision == self.state.revision
            && !self.state.held
            && !self.state.cancelled)
    }

    pub fn position(&self) -> (i32, i32) {
        (self.state.point.x, self.state.point.y)
    }

    #[cfg(feature = "desktop-trace")]
    pub fn diagnostic(&self) -> alloc::string::String {
        let mut cursor = POINT { x: 0, y: 0 };
        let mut physical = POINT { x: 0, y: 0 };
        unsafe {
            GetCursorPos(&mut cursor);
            GetPhysicalCursorPos(&mut physical);
        }
        alloc::format!(
            "desktop drop: revision={} held={} cancelled={} consumed={} age={} point=({}, {}) cursor=({}, {}) physical=({}, {}) failed={}\n",
            self.state.revision,
            self.state.held,
            self.state.cancelled,
            self.state.consumed,
            unsafe { GetTickCount() }.wrapping_sub(self.state.released),
            self.state.point.x,
            self.state.point.y,
            cursor.x,
            cursor.y,
            physical.x,
            physical.y,
            self.state.failed,
        )
    }
}

impl Drop for Gesture {
    fn drop(&mut self) {
        unsafe {
            if !self.window.is_null() {
                let devices = [2, 6].map(|usage| RAWINPUTDEVICE {
                    usUsagePage: 1,
                    usUsage: usage,
                    dwFlags: RIDEV_REMOVE,
                    hwndTarget: ptr::null_mut(),
                });
                RegisterRawInputDevices(
                    devices.as_ptr(),
                    2,
                    mem::size_of::<RAWINPUTDEVICE>() as u32,
                );
                DestroyWindow(self.window);
            }
            UnregisterClassW(
                self.class.as_ptr(),
                GetModuleHandleW(ptr::null()),
            );
        }
    }
}
