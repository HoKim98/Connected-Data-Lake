//! Input and Unicode clipboard operations in the logged-in Windows desktop.

#[path = "windows/consts.rs"]
mod consts;
#[path = "windows/drag.rs"]
pub(super) mod drag;
#[path = "windows/gesture.rs"]
pub(super) mod gesture;

use crate::Settings;
use alloc::{string::String, vec::Vec};
use consts::{
    CLIPBOARD_CLASS, CLIPBOARD_FILES_FORMAT, CLIPBOARD_FILES_MAX,
    CLIPBOARD_PATH_UNITS, CLIPBOARD_PATHS_BYTES, CLIPBOARD_TEXT_BYTES,
    CLIPBOARD_TEXT_FORMAT, CLIPBOARD_UTF8_BYTES, FUNCTION_KEYS,
    POINTER_POSITION_MAX, WHEEL_DELTA,
};
use core::{mem, ptr};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{GlobalFree, HWND, POINT},
    System::{
        DataExchange::{
            CloseClipboard, EmptyClipboard, GetClipboardData,
            GetClipboardSequenceNumber, OpenClipboard, SetClipboardData,
        },
        Memory::{
            GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
        },
    },
    UI::{
        Input::KeyboardAndMouse::*,
        Shell::{DROPFILES, DragQueryFileW},
        WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, GetSystemMetrics, HWND_MESSAGE,
            SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
            SM_YVIRTUALSCREEN,
        },
    },
};

pub struct Input;

pub struct ClipboardWatch;
impl ClipboardWatch {
    pub async fn new(_settings: &Settings) -> Result<Self> {
        Ok(Self)
    }

    pub async fn revision(&mut self) -> Result<u64> {
        // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
        // Opening the clipboard determines access; its sequence alone does
        // not describe the result of reading an empty selection.
        Ok(u64::from(unsafe { GetClipboardSequenceNumber() }))
    }

    pub async fn close(self) -> Result<()> {
        Ok(())
    }
}

fn send(input: INPUT) -> Result<()> {
    // SAFETY: A complete INPUT record with its matching union tag.
    if unsafe { SendInput(1, &input, mem::size_of::<INPUT>() as i32) } != 1 {
        bail!(
            PermissionDenied,
            "Windows did not grant input access to this desktop"
        );
    }
    Ok(())
}

fn keyboard(code: u16, scan: u16, flags: u32) -> Result<()> {
    send(INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: code,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    })
}

fn mouse(flags: u32, data: u32) -> Result<()> {
    send(INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    })
}

impl Input {
    pub fn new() -> Result<Self> {
        Ok(Self)
    }

    pub fn move_mouse(&mut self, x: i32, y: i32) -> Result<()> {
        // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
        // Pointer positions use the same input queue as keys and buttons.
        // Virtual desktop coordinates retain monitors with negative origins.
        let (left, top, width, height) = unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        };
        let position = |value: i32, origin: i32, size: i32| {
            ((i64::from(value) - i64::from(origin))
                * i64::from(POINTER_POSITION_MAX)
                / i64::from((size - 1).max(1)))
            .clamp(0, i64::from(POINTER_POSITION_MAX)) as i32
        };
        send(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: position(x, left, width),
                    dy: position(y, top, height),
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE
                        | MOUSEEVENTF_ABSOLUTE
                        | MOUSEEVENTF_VIRTUALDESK
                        | MOUSEEVENTF_MOVE_NOCOALESCE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        })
    }

    pub fn move_relative(&mut self, x: i32, y: i32) -> Result<()> {
        send(INPUT {
            r#type: INPUT_MOUSE,
            Anonymous: INPUT_0 {
                mi: MOUSEINPUT {
                    dx: x,
                    dy: y,
                    mouseData: 0,
                    dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_MOVE_NOCOALESCE,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        })
    }

    pub fn button(&mut self, button: u8, down: bool) -> Result<()> {
        let (pressed, released, data) = match button {
            0 => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 0),
            1 => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, 0),
            2 => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, 0),
            3 => (MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, 1),
            4 => (MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, 2),
            _ => bail!(InvalidInput, "invalid pointer button"),
        };
        mouse(if down { pressed } else { released }, data)
    }

    pub fn key(&mut self, code: &str, down: bool) -> Result<()> {
        // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
        // UI Events code preserves physical keys. These international and
        // keypad positions use distinct Windows scan codes even when their
        // layout-dependent virtual keys coincide. Windows positions follow
        // Chromium's ui/events/keycodes/dom/dom_code_data.inc table.
        // https://www.w3.org/TR/uievents-code/
        let scan = match code {
            "IntlBackslash" => Some(0x56),
            "IntlRo" => Some(0x73),
            "IntlYen" => Some(0x7d),
            "NumpadEqual" => Some(0x59),
            "NumpadComma" => Some(0x7e),
            "Lang3" | "Katakana" => Some(0x78),
            "Lang4" | "Hiragana" => Some(0x77),
            _ => None,
        };
        if let Some(scan) = scan {
            return keyboard(
                0,
                scan,
                KEYEVENTF_SCANCODE | if down { 0 } else { KEYEVENTF_KEYUP },
            );
        }
        let key = match code {
            "ControlLeft" => VK_LCONTROL,
            "ControlRight" => VK_RCONTROL,
            "ShiftLeft" => VK_LSHIFT,
            "ShiftRight" => VK_RSHIFT,
            "AltLeft" => VK_LMENU,
            "AltRight" => VK_RMENU,
            "MetaLeft" => VK_LWIN,
            "MetaRight" => VK_RWIN,
            "Enter" | "NumpadEnter" => VK_RETURN,
            "Backspace" | "NumpadBackspace" => VK_BACK,
            "Delete" => VK_DELETE,
            "Insert" => VK_INSERT,
            "Tab" => VK_TAB,
            "Escape" => VK_ESCAPE,
            "Space" => VK_SPACE,
            "ArrowUp" => VK_UP,
            "ArrowDown" => VK_DOWN,
            "ArrowLeft" => VK_LEFT,
            "ArrowRight" => VK_RIGHT,
            "Home" => VK_HOME,
            "End" => VK_END,
            "PageUp" => VK_PRIOR,
            "PageDown" => VK_NEXT,
            "CapsLock" => VK_CAPITAL,
            "NumLock" => VK_NUMLOCK,
            "ScrollLock" => VK_SCROLL,
            "PrintScreen" => VK_SNAPSHOT,
            "Pause" => VK_PAUSE,
            "ContextMenu" => VK_APPS,
            "Help" => VK_HELP,
            "NumpadAdd" => VK_ADD,
            "NumpadSubtract" => VK_SUBTRACT,
            "NumpadMultiply" | "NumpadStar" => VK_MULTIPLY,
            "NumpadDivide" => VK_DIVIDE,
            "NumpadDecimal" => VK_DECIMAL,
            "NumpadClear" => VK_CLEAR,
            "Convert" => VK_CONVERT,
            "NonConvert" => VK_NONCONVERT,
            "KanaMode" => VK_KANA,
            "Lang1" => VK_HANGUL,
            "Lang2" => VK_HANJA,
            "AudioVolumeDown" => VK_VOLUME_DOWN,
            "AudioVolumeMute" => VK_VOLUME_MUTE,
            "AudioVolumeUp" => VK_VOLUME_UP,
            "MediaPlayPause" => VK_MEDIA_PLAY_PAUSE,
            "MediaSelect" => VK_LAUNCH_MEDIA_SELECT,
            "MediaStop" => VK_MEDIA_STOP,
            "MediaTrackNext" => VK_MEDIA_NEXT_TRACK,
            "MediaTrackPrevious" => VK_MEDIA_PREV_TRACK,
            "BrowserBack" => VK_BROWSER_BACK,
            "BrowserFavorites" => VK_BROWSER_FAVORITES,
            "BrowserForward" => VK_BROWSER_FORWARD,
            "BrowserHome" => VK_BROWSER_HOME,
            "BrowserRefresh" => VK_BROWSER_REFRESH,
            "BrowserSearch" => VK_BROWSER_SEARCH,
            "BrowserStop" => VK_BROWSER_STOP,
            "LaunchApp1" => VK_LAUNCH_APP1,
            "LaunchApp2" => VK_LAUNCH_APP2,
            "LaunchMail" => VK_LAUNCH_MAIL,
            "Sleep" => VK_SLEEP,
            "Abort" => VK_CANCEL,
            "Select" => VK_SELECT,
            "Minus" => VK_OEM_MINUS,
            "Equal" => VK_OEM_PLUS,
            "BracketLeft" => VK_OEM_4,
            "BracketRight" => VK_OEM_6,
            "Backslash" => VK_OEM_5,
            "Semicolon" => VK_OEM_1,
            "Quote" => VK_OEM_7,
            "Backquote" => VK_OEM_3,
            "Comma" => VK_OEM_COMMA,
            "Period" => VK_OEM_PERIOD,
            "Slash" => VK_OEM_2,
            code if code.starts_with("Key")
                && code.len() == 4
                && code.as_bytes()[3].is_ascii_uppercase() =>
            {
                u16::from(code.as_bytes()[3])
            }
            code if code.starts_with("Digit")
                && code.len() == 6
                && code.as_bytes()[5].is_ascii_digit() =>
            {
                u16::from(code.as_bytes()[5])
            }
            code if code.starts_with("Numpad")
                && code.len() == 7
                && code.as_bytes()[6].is_ascii_digit() =>
            {
                VK_NUMPAD0 + u16::from(code.as_bytes()[6] - b'0')
            }
            code if code
                .strip_prefix('F')
                .and_then(|n| n.parse::<u16>().ok())
                .is_some_and(|n| (1..=FUNCTION_KEYS).contains(&n)) =>
            {
                VK_F1 + code[1..].parse::<u16>().unwrap() - 1
            }
            _ => bail!(InvalidInput, "unknown keyboard code"),
        };
        let extended = matches!(
            key,
            VK_RCONTROL
                | VK_RMENU
                | VK_LWIN
                | VK_RWIN
                | VK_UP
                | VK_DOWN
                | VK_LEFT
                | VK_RIGHT
                | VK_HOME
                | VK_END
                | VK_INSERT
                | VK_DELETE
                | VK_PRIOR
                | VK_NEXT
                | VK_SNAPSHOT
                | VK_APPS
                | VK_DIVIDE
                | VK_NUMLOCK
        ) || code == "NumpadEnter";
        keyboard(
            key,
            0,
            if down { 0 } else { KEYEVENTF_KEYUP }
                | if extended { KEYEVENTF_EXTENDEDKEY } else { 0 },
        )
    }

    pub fn text(&mut self, text: &str) -> Result<()> {
        for unit in text.encode_utf16() {
            keyboard(0, unit, KEYEVENTF_UNICODE)?;
            keyboard(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP)?;
        }
        Ok(())
    }

    pub fn scroll(&mut self, x: i32, y: i32) -> Result<()> {
        if x != 0 {
            mouse(MOUSEEVENTF_HWHEEL, (x * WHEEL_DELTA).cast_unsigned())?;
        }
        if y != 0 {
            mouse(MOUSEEVENTF_WHEEL, (-y * WHEEL_DELTA).cast_unsigned())?;
        }
        Ok(())
    }
}

struct Clipboard(HWND);
impl Clipboard {
    fn open() -> Result<Self> {
        let class: Vec<u16> = CLIPBOARD_CLASS.encode_utf16().collect();
        // SAFETY: A message-only owner window on the calling desktop thread.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if window.is_null() {
            bail!(
                PermissionDenied,
                "the clipboard owner window could not be created"
            );
        }
        if unsafe { OpenClipboard(window) } == 0 {
            unsafe {
                DestroyWindow(window);
            }
            bail!(WouldBlock, "another application is using the clipboard");
        }
        Ok(Self(window))
    }
}
impl Drop for Clipboard {
    fn drop(&mut self) {
        unsafe {
            CloseClipboard();
            DestroyWindow(self.0);
        }
    }
}

pub async fn clipboard_get(_settings: &Settings) -> Result<String> {
    let _clipboard = Clipboard::open()?;
    let handle = unsafe { GetClipboardData(CLIPBOARD_TEXT_FORMAT) };
    if handle.is_null() {
        bail!(NotFound, "clipboard text is not available");
    }
    let length = unsafe { GlobalSize(handle) };
    if length > CLIPBOARD_TEXT_BYTES {
        bail!(InvalidInput, "clipboard text exceeds its bound");
    }
    let data = unsafe { GlobalLock(handle) }.cast::<u16>();
    if data.is_null() {
        bail!(Other, "clipboard memory could not be read");
    }
    let text = unsafe { core::slice::from_raw_parts(data, length / 2) };
    let end = text
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(text.len());
    let result = String::from_utf16(&text[..end])
        .map_err(|_| ErrorKind::InvalidData.into());
    unsafe {
        GlobalUnlock(handle);
    }
    result
}

pub async fn clipboard_read(settings: &Settings) -> Result<super::Clipboard> {
    {
        let _clipboard = Clipboard::open()?;
        let handle = unsafe { GetClipboardData(CLIPBOARD_FILES_FORMAT) };
        if !handle.is_null() {
            let count =
                unsafe { DragQueryFileW(handle, u32::MAX, ptr::null_mut(), 0) };
            if count == 0 || count > CLIPBOARD_FILES_MAX {
                bail!(InvalidInput, "clipboard requires one to 256 files");
            }
            let mut paths = Vec::with_capacity(count as usize);
            let mut total = 0usize;
            for index in 0..count {
                let length = unsafe {
                    DragQueryFileW(handle, index, ptr::null_mut(), 0)
                };
                if length == 0 || length > CLIPBOARD_PATH_UNITS {
                    bail!(
                        InvalidInput,
                        "clipboard file path exceeds its bound"
                    );
                }
                let mut path = alloc::vec![0; length as usize + 1];
                if unsafe {
                    DragQueryFileW(handle, index, path.as_mut_ptr(), length + 1)
                } != length
                {
                    bail!(InvalidData, "clipboard file path changed");
                }
                let path = String::from_utf16(&path[..length as usize])
                    .map_err(|_| ErrorKind::InvalidData)?;
                total += path.len();
                if total > CLIPBOARD_PATHS_BYTES {
                    bail!(InvalidInput, "clipboard file paths exceed 1 MiB");
                }
                paths.push(path);
            }
            return Ok(super::Clipboard::Files(paths));
        }
    }
    clipboard_get(settings).await.map(super::Clipboard::Text)
}

pub async fn clipboard_set(
    _settings: &Settings,
    text: &str,
) -> Result<Option<u64>> {
    if text.len() > CLIPBOARD_UTF8_BYTES {
        bail!(InvalidInput, "clipboard text exceeds 1 MiB");
    }
    let text: Vec<u16> =
        text.encode_utf16().chain(core::iter::once(0)).collect();
    let clipboard = Clipboard::open()?;
    let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, text.len() * 2) };
    if handle.is_null() {
        bail!(OutOfMemory, "clipboard memory could not be allocated");
    }
    let data = unsafe { GlobalLock(handle) }.cast::<u16>();
    if data.is_null() {
        unsafe {
            GlobalFree(handle);
        }
        bail!(Other, "clipboard memory could not be locked");
    }
    unsafe {
        ptr::copy_nonoverlapping(text.as_ptr(), data, text.len());
        GlobalUnlock(handle);
    }
    if unsafe { EmptyClipboard() } == 0
        || unsafe { SetClipboardData(CLIPBOARD_TEXT_FORMAT, handle) }.is_null()
    {
        unsafe {
            GlobalFree(handle);
        }
        bail!(Other, "Windows did not accept clipboard text");
    }
    // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
    // CloseClipboard completes the native write before its revision is
    // returned to the owner task for acknowledgement.
    drop(clipboard);
    Ok(Some(unsafe { GetClipboardSequenceNumber() }.into()))
}

pub async fn clipboard_files(
    _settings: &Settings,
    paths: &[String],
) -> Result<Option<u64>> {
    let mut names = Vec::new();
    for path in paths {
        names.extend(path.encode_utf16());
        names.push(0);
    }
    names.push(0);
    let header = DROPFILES {
        pFiles: mem::size_of::<DROPFILES>() as u32,
        pt: POINT { x: 0, y: 0 },
        fNC: 0,
        fWide: 1,
    };
    let clipboard = Clipboard::open()?;
    let size = mem::size_of::<DROPFILES>() + names.len() * 2;
    let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, size) };
    if handle.is_null() {
        bail!(OutOfMemory, "clipboard memory could not be allocated");
    }
    let data = unsafe { GlobalLock(handle) }.cast::<u8>();
    if data.is_null() {
        unsafe {
            GlobalFree(handle);
        }
        bail!(Other, "clipboard memory could not be locked");
    }
    // SAFETY: the allocation contains the header followed by the complete
    // UTF-16 file list, including its double-null terminator.
    unsafe {
        ptr::write(data.cast::<DROPFILES>(), header);
        ptr::copy_nonoverlapping(
            names.as_ptr(),
            data.add(mem::size_of::<DROPFILES>()).cast::<u16>(),
            names.len(),
        );
        GlobalUnlock(handle);
    }
    if unsafe { EmptyClipboard() } == 0
        || unsafe { SetClipboardData(CLIPBOARD_FILES_FORMAT, handle) }.is_null()
    {
        unsafe {
            GlobalFree(handle);
        }
        bail!(Other, "Windows did not accept clipboard files");
    }
    // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
    drop(clipboard);
    Ok(Some(unsafe { GetClipboardSequenceNumber() }.into()))
}
