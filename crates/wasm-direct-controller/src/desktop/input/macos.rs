//! Quartz input and the system pasteboard in the user's desktop session.

use crate::Settings;
use alloc::{collections::BTreeSet, string::String, vec::Vec};
use core::{
    ffi::{CStr, c_char, c_void},
    ptr,
};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

#[derive(Clone, Copy)]
#[repr(C)]
struct Point {
    x: f64,
    y: f64,
}
type Object = *const c_void;

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Object;
    fn sel_registerName(name: *const c_char) -> Object;
    fn objc_msgSend();
}
#[link(name = "AppKit", kind = "framework")]
unsafe extern "C" {}

pub struct ClipboardWatch;
impl ClipboardWatch {
    pub async fn new(_settings: &Settings) -> Result<Self> {
        Ok(Self)
    }

    pub async fn revision(&mut self) -> Result<u64> {
        // Same typed Objective-C dispatch as the Cocoa lifecycle adapter.
        unsafe {
            let object: unsafe extern "C" fn(Object, Object) -> Object =
                core::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let count: unsafe extern "C" fn(Object, Object) -> isize =
                core::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let pool = object(
                objc_getClass(c"NSAutoreleasePool".as_ptr()),
                sel_registerName(c"new".as_ptr()),
            );
            let board = object(
                objc_getClass(c"NSPasteboard".as_ptr()),
                sel_registerName(c"generalPasteboard".as_ptr()),
            );
            let result = if board.is_null() {
                Err(ErrorKind::PermissionDenied.into())
            } else {
                Ok(count(board, sel_registerName(c"changeCount".as_ptr()))
                    as u64)
            };
            let drain: unsafe extern "C" fn(Object, Object) =
                core::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            drain(pool, sel_registerName(c"drain".as_ptr()));
            result
        }
    }

    pub async fn close(self) -> Result<()> {
        Ok(())
    }
}

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn CGPreflightPostEventAccess() -> bool;
    fn CGEventCreate(source: Object) -> Object;
    fn CGEventGetLocation(event: Object) -> Point;
    fn CGEventSetIntegerValueField(event: Object, field: u32, value: i64);
    fn CGEventCreateKeyboardEvent(
        source: Object,
        key: u16,
        down: bool,
    ) -> Object;
    fn CGEventKeyboardSetUnicodeString(
        event: Object,
        count: usize,
        text: *const u16,
    );
    fn CGEventCreateMouseEvent(
        source: Object,
        kind: u32,
        point: Point,
        button: u32,
    ) -> Object;
    fn CGEventCreateScrollWheelEvent(
        source: Object,
        units: u32,
        count: u32,
        first: i32,
        ...
    ) -> Object;
    fn CGEventSetFlags(event: Object, flags: u64);
    fn CGEventPost(tap: u32, event: Object);
    fn PasteboardCreate(name: Object, board: *mut Object) -> i32;
    fn PasteboardSynchronize(board: Object) -> u32;
    fn PasteboardGetItemCount(board: Object, count: *mut u64) -> i32;
    fn PasteboardGetItemIdentifier(
        board: Object,
        index: u64,
        item: *mut *const c_void,
    ) -> i32;
    fn PasteboardCopyItemFlavorData(
        board: Object,
        item: *const c_void,
        flavor: Object,
        data: *mut Object,
    ) -> i32;
    fn PasteboardClear(board: Object) -> i32;
    fn PasteboardPutItemFlavor(
        board: Object,
        item: *const c_void,
        flavor: Object,
        data: Object,
        flags: u32,
    ) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(
        allocator: Object,
        text: *const c_char,
        encoding: u32,
    ) -> Object;
    fn CFDataCreate(
        allocator: Object,
        data: *const u8,
        length: isize,
    ) -> Object;
    fn CFDataGetLength(data: Object) -> isize;
    fn CFDataGetBytePtr(data: Object) -> *const u8;
    fn CFRelease(object: Object);
}

struct Owned(Object);
impl Owned {
    fn new(object: Object) -> Result<Self> {
        if object.is_null() {
            bail!(OutOfMemory, "the desktop object could not be created");
        }
        Ok(Self(object))
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe {
            CFRelease(self.0);
        }
    }
}

pub struct Input {
    point: Point,
    buttons: u8,
    modifiers: BTreeSet<u16>,
}

impl Input {
    pub fn new() -> Result<Self> {
        if !unsafe { CGPreflightPostEventAccess() } {
            bail!(
                PermissionDenied,
                "enable controller access in macOS Accessibility settings"
            );
        }
        Ok(Self {
            point: Point { x: 0.0, y: 0.0 },
            buttons: 0,
            modifiers: BTreeSet::new(),
        })
    }

    fn post(&self, event: Object) -> Result<()> {
        let event = Owned::new(event)?;
        let flags = self.modifiers.iter().fold(0, |flags, code| {
            flags
                | match code {
                    54 | 55 => 1 << 20,
                    56 | 60 => 1 << 17,
                    58 | 61 => 1 << 19,
                    59 | 62 => 1 << 18,
                    _ => 0,
                }
        });
        unsafe {
            CGEventSetFlags(event.0, flags);
            CGEventPost(0, event.0);
        }
        Ok(())
    }

    pub fn move_mouse(&mut self, x: i32, y: i32) -> Result<()> {
        self.point = Point {
            x: f64::from(x),
            y: f64::from(y),
        };
        self.post(self.mouse_event())
    }

    pub fn move_relative(&mut self, x: i32, y: i32) -> Result<()> {
        // Query the actual pointer: a game may recenter it between events.
        let current = Owned::new(unsafe { CGEventCreate(ptr::null()) })?;
        self.point = unsafe { CGEventGetLocation(current.0) };
        self.point.x += f64::from(x);
        self.point.y += f64::from(y);
        let event = self.mouse_event();
        if !event.is_null() {
            // CGEventTypes.h: kCGMouseEventDeltaX/Y preserve relative motion.
            unsafe {
                CGEventSetIntegerValueField(event, 4, i64::from(x));
                CGEventSetIntegerValueField(event, 5, i64::from(y));
            }
        }
        self.post(event)
    }

    fn mouse_event(&self) -> Object {
        let (kind, button) = if self.buttons & 1 != 0 {
            (6, 0)
        } else if self.buttons & 4 != 0 {
            (7, 1)
        } else if self.buttons & 2 != 0 {
            (27, 2)
        } else {
            (5, 0)
        };
        unsafe {
            CGEventCreateMouseEvent(ptr::null(), kind, self.point, button)
        }
    }

    pub fn button(&mut self, button: u8, down: bool) -> Result<()> {
        let (kind, native) = match button {
            0 => (if down { 1 } else { 2 }, 0),
            2 => (if down { 3 } else { 4 }, 1),
            _ => (
                if down { 25 } else { 26 },
                if button == 1 { 2 } else { u32::from(button) },
            ),
        };
        self.post(unsafe {
            CGEventCreateMouseEvent(ptr::null(), kind, self.point, native)
        })?;
        if down {
            self.buttons |= 1 << button;
        } else {
            self.buttons &= !(1 << button);
        }
        Ok(())
    }

    pub fn key(&mut self, code: &str, down: bool) -> Result<()> {
        // HIToolbox/Events.h virtual key codes; these identify physical keys.
        let key = match code {
            "KeyA" => 0,
            "KeyS" => 1,
            "KeyD" => 2,
            "KeyF" => 3,
            "KeyH" => 4,
            "KeyG" => 5,
            "KeyZ" => 6,
            "KeyX" => 7,
            "KeyC" => 8,
            "KeyV" => 9,
            "KeyB" => 11,
            "KeyQ" => 12,
            "KeyW" => 13,
            "KeyE" => 14,
            "KeyR" => 15,
            "KeyY" => 16,
            "KeyT" => 17,
            "Digit1" => 18,
            "Digit2" => 19,
            "Digit3" => 20,
            "Digit4" => 21,
            "Digit6" => 22,
            "Digit5" => 23,
            "Equal" => 24,
            "Digit9" => 25,
            "Digit7" => 26,
            "Minus" => 27,
            "Digit8" => 28,
            "Digit0" => 29,
            "BracketRight" => 30,
            "KeyO" => 31,
            "KeyU" => 32,
            "BracketLeft" => 33,
            "KeyI" => 34,
            "KeyP" => 35,
            "Enter" => 36,
            "KeyL" => 37,
            "KeyJ" => 38,
            "Quote" => 39,
            "KeyK" => 40,
            "Semicolon" => 41,
            "Backslash" => 42,
            "Comma" => 43,
            "Slash" => 44,
            "KeyN" => 45,
            "KeyM" => 46,
            "Period" => 47,
            "Tab" => 48,
            "Space" => 49,
            "Backquote" => 50,
            "Backspace" => 51,
            "Escape" => 53,
            "MetaRight" => 54,
            "MetaLeft" => 55,
            "ShiftLeft" => 56,
            "CapsLock" => 57,
            "AltLeft" => 58,
            "ControlLeft" => 59,
            "ShiftRight" => 60,
            "AltRight" => 61,
            "ControlRight" => 62,
            "NumpadDecimal" => 65,
            "NumpadMultiply" => 67,
            "NumpadAdd" => 69,
            "NumLock" => 71,
            "NumpadDivide" => 75,
            "NumpadEnter" => 76,
            "NumpadSubtract" => 78,
            "Numpad0" => 82,
            "Numpad1" => 83,
            "Numpad2" => 84,
            "Numpad3" => 85,
            "Numpad4" => 86,
            "Numpad5" => 87,
            "Numpad6" => 88,
            "Numpad7" => 89,
            "Numpad8" => 91,
            "Numpad9" => 92,
            "F5" => 96,
            "F6" => 97,
            "F7" => 98,
            "F3" => 99,
            "F8" => 100,
            "F9" => 101,
            "F11" => 103,
            "F13" => 105,
            "F16" => 106,
            "F14" => 107,
            "F10" => 109,
            "F12" => 111,
            "F15" => 113,
            "Insert" => 114,
            "Home" => 115,
            "PageUp" => 116,
            "Delete" => 117,
            "F4" => 118,
            "End" => 119,
            "F2" => 120,
            "PageDown" => 121,
            "F1" => 122,
            "ArrowLeft" => 123,
            "ArrowRight" => 124,
            "ArrowDown" => 125,
            "ArrowUp" => 126,
            _ => bail!(InvalidInput, "unknown keyboard code"),
        };
        if down {
            self.modifiers.insert(key);
        } else {
            self.modifiers.remove(&key);
        }
        self.post(unsafe { CGEventCreateKeyboardEvent(ptr::null(), key, down) })
    }

    pub fn text(&mut self, text: &str) -> Result<()> {
        for character in text.chars() {
            let mut buffer = [0; 2];
            let units = character.encode_utf16(&mut buffer);
            for down in [true, false] {
                let event = Owned::new(unsafe {
                    CGEventCreateKeyboardEvent(ptr::null(), 0, down)
                })?;
                unsafe {
                    CGEventKeyboardSetUnicodeString(
                        event.0,
                        units.len(),
                        units.as_ptr(),
                    );
                    CGEventSetFlags(event.0, 0);
                    CGEventPost(0, event.0);
                }
            }
        }
        Ok(())
    }

    pub fn scroll(&mut self, x: i32, y: i32) -> Result<()> {
        self.post(unsafe {
            CGEventCreateScrollWheelEvent(ptr::null(), 1, 2, -y, -x)
        })
    }
}

fn clipboard(flavor: &CStr) -> Result<(Owned, Owned)> {
    let name = Owned::new(unsafe {
        CFStringCreateWithCString(
            ptr::null(),
            c"com.apple.pasteboard.clipboard".as_ptr(),
            0x0800_0100,
        )
    })?;
    let flavor = Owned::new(unsafe {
        CFStringCreateWithCString(ptr::null(), flavor.as_ptr(), 0x0800_0100)
    })?;
    let mut board = ptr::null();
    if unsafe { PasteboardCreate(name.0, &mut board) } != 0 {
        bail!(PermissionDenied, "the system pasteboard is unavailable");
    }
    let board = Owned::new(board)?;
    unsafe {
        PasteboardSynchronize(board.0);
    }
    Ok((board, flavor))
}

pub async fn clipboard_get(_settings: &Settings) -> Result<String> {
    let (board, flavor) = clipboard(c"public.utf8-plain-text")?;
    let mut item = ptr::null();
    if unsafe { PasteboardGetItemIdentifier(board.0, 1, &mut item) } != 0 {
        bail!(NotFound, "the pasteboard has no text");
    }
    let mut data = ptr::null();
    if unsafe {
        PasteboardCopyItemFlavorData(board.0, item, flavor.0, &mut data)
    } != 0
    {
        bail!(NotFound, "the pasteboard has no text");
    }
    let data = Owned::new(data)?;
    let length = usize::try_from(unsafe { CFDataGetLength(data.0) })
        .map_err(|_| ErrorKind::InvalidData)?;
    if length > 1 << 20 {
        bail!(InvalidInput, "clipboard text exceeds 1 MiB");
    }
    let bytes = unsafe {
        core::slice::from_raw_parts(CFDataGetBytePtr(data.0), length)
    };
    Ok(String::from_utf8(bytes.to_vec())?)
}

pub async fn clipboard_read(settings: &Settings) -> Result<super::Clipboard> {
    let (board, flavor) = clipboard(c"public.file-url")?;
    let mut count = 0;
    if unsafe { PasteboardGetItemCount(board.0, &mut count) } != 0
        || count > 256
    {
        bail!(InvalidInput, "invalid pasteboard item count");
    }
    let mut paths = Vec::new();
    let mut total = 0usize;
    for index in 1..=count {
        let mut item = ptr::null();
        if unsafe { PasteboardGetItemIdentifier(board.0, index, &mut item) }
            != 0
        {
            bail!(InvalidData, "pasteboard item changed");
        }
        let mut data = ptr::null();
        if unsafe {
            PasteboardCopyItemFlavorData(board.0, item, flavor.0, &mut data)
        } != 0
        {
            continue;
        }
        let data = Owned::new(data)?;
        let length = usize::try_from(unsafe { CFDataGetLength(data.0) })
            .map_err(|_| ErrorKind::InvalidData)?;
        total = total.checked_add(length).ok_or(ErrorKind::InvalidInput)?;
        if length == 0 || length > 32768 || total > 1 << 20 {
            bail!(InvalidInput, "pasteboard file paths exceed their bound");
        }
        let bytes = unsafe {
            core::slice::from_raw_parts(CFDataGetBytePtr(data.0), length)
        };
        paths.push(super::file_path(core::str::from_utf8(bytes)?)?);
    }
    if paths.is_empty() {
        clipboard_get(settings).await.map(super::Clipboard::Text)
    } else {
        Ok(super::Clipboard::Files(paths))
    }
}

pub async fn clipboard_set(
    _settings: &Settings,
    text: &str,
) -> Result<Option<u64>> {
    if text.len() > 1 << 20 {
        bail!(InvalidInput, "clipboard text exceeds 1 MiB");
    }
    let (board, flavor) = clipboard(c"public.utf8-plain-text")?;
    let data = Owned::new(unsafe {
        CFDataCreate(
            ptr::null(),
            text.as_ptr(),
            isize::try_from(text.len()).unwrap(),
        )
    })?;
    if unsafe { PasteboardClear(board.0) } != 0
        || unsafe {
            PasteboardPutItemFlavor(
                board.0,
                ptr::without_provenance(1),
                flavor.0,
                data.0,
                0,
            )
        } != 0
    {
        bail!(Other, "macOS did not accept clipboard text");
    }
    let mut watch = ClipboardWatch;
    Ok(Some(watch.revision().await?))
}

pub async fn clipboard_files(
    _settings: &Settings,
    paths: &[String],
) -> Result<Option<u64>> {
    let (board, flavor) = clipboard(c"public.file-url")?;
    let mut values = Vec::with_capacity(paths.len());
    for path in paths {
        let uri = super::file_uri(path);
        values.push(Owned::new(unsafe {
            CFDataCreate(ptr::null(), uri.as_ptr(), uri.len() as isize)
        })?);
    }
    if unsafe { PasteboardClear(board.0) } != 0 {
        bail!(Other, "macOS did not clear the pasteboard");
    }
    for (index, value) in values.iter().enumerate() {
        if unsafe {
            PasteboardPutItemFlavor(
                board.0,
                ptr::without_provenance(index + 1),
                flavor.0,
                value.0,
                0,
            )
        } != 0
        {
            bail!(Other, "macOS did not accept clipboard files");
        }
    }
    let mut watch = ClipboardWatch;
    Ok(Some(watch.revision().await?))
}
