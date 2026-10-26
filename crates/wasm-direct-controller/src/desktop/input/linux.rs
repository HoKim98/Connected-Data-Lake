//! X11 input through XTEST; clipboard tools run through core process works.

use crate::{Settings, tool::Job};
use alloc::{ffi::CString, format, string::String, vec::Vec};
use core::{
    ffi::{CStr, c_char, c_int, c_uint, c_ulong, c_void},
    mem, ptr,
    time::Duration,
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    path::PathBuf,
    result::Result,
};

type Display = *mut c_void;

#[path = "drag.rs"]
pub(super) mod drag;
#[path = "gesture.rs"]
pub(super) mod gesture;
#[path = "selection.rs"]
mod selection;

pub struct ClipboardWatch {
    backend: ClipboardBackend,
}
enum ClipboardBackend {
    X11(selection::Selection),
    Wayland {
        process: u64,
        output: PathBuf,
        errors: PathBuf,
    },
}
impl ClipboardWatch {
    pub async fn new(settings: &Settings) -> Result<Self> {
        if !wayland() {
            return Ok(Self {
                backend: ClipboardBackend::X11(selection::Selection::new()?),
            });
        }
        let tools = settings.tools();
        let program =
            tools.resolve("wl-paste").await.ok_or(ErrorKind::NotFound)?;
        let shell = tools.resolve("sh").await.ok_or(ErrorKind::NotFound)?;
        let scratch =
            crate::platform::native_path(&settings.state.join("proc"))?;
        builtins::fs::mkdir(&scratch, 0o700, true).await?;
        let mut bytes = [0; 16];
        builtins::clock::fill_random(&mut bytes).await?;
        let name = wasm_direct_fs::hex(&bytes);
        let output = scratch.join(&format!("clipboard-{name}.out"));
        let errors = scratch.join(&format!("clipboard-{name}.err"));
        // The watcher emits one marker per selection; the selected text is
        // drained to /dev/null and never appears in process output or a log.
        let process = builtins::process::spawn(
            &program,
            &["--watch", &shell, "-c", "printf x; cat >/dev/null"],
            &scratch,
            &output,
            &errors,
        )
        .await?;
        Ok(Self {
            backend: ClipboardBackend::Wayland {
                process,
                output,
                errors,
            },
        })
    }

    pub async fn revision(&mut self) -> Result<u64> {
        match &mut self.backend {
            ClipboardBackend::X11(selection) => selection.revision(),
            ClipboardBackend::Wayland {
                process,
                output,
                errors,
            } => {
                if builtins::process::status(*process).await? != -1 {
                    bail!(BrokenPipe, "the Wayland clipboard watcher stopped");
                }
                let revision = builtins::fs::statx(output).await?.size;
                if revision > 1 << 20
                    || builtins::fs::statx(errors).await?.size > 1 << 20
                {
                    bail!(
                        ResourceBusy,
                        "rotate the clipboard notification stream"
                    );
                }
                Ok(revision)
            }
        }
    }

    pub async fn close(self) -> Result<()> {
        if let ClipboardBackend::Wayland {
            process,
            output,
            errors,
        } = self.backend
        {
            let stopped = builtins::process::terminate(process).await;
            let released = builtins::process::release(process).await;
            let _ = builtins::fs::unlink(&output).await;
            let _ = builtins::fs::unlink(&errors).await;
            stopped?;
            released?;
        }
        Ok(())
    }
}

struct Library(*mut c_void);
impl Library {
    fn open(name: &CStr) -> Result<Self> {
        // SAFETY: Fixed system-library names; their ABI stays loaded below.
        let handle = unsafe {
            libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL)
        };
        if handle.is_null() {
            bail!(NotFound, "the desktop library is not installed");
        }
        Ok(Self(handle))
    }

    fn symbol(&self, name: &CStr) -> Result<*mut c_void> {
        // SAFETY: The library remains loaded throughout each symbol's use.
        let symbol = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        if symbol.is_null() {
            bail!(NotFound, "the desktop library lacks an input operation");
        }
        Ok(symbol)
    }
}
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.0);
        }
    }
}

pub struct Input {
    display: Display,
    close: unsafe extern "C" fn(Display) -> c_int,
    sync: unsafe extern "C" fn(Display, c_int) -> c_int,
    key: unsafe extern "C" fn(Display, c_uint, c_int, c_ulong) -> c_int,
    button: unsafe extern "C" fn(Display, c_uint, c_int, c_ulong) -> c_int,
    pointer:
        unsafe extern "C" fn(Display, c_int, c_int, c_int, c_ulong) -> c_int,
    relative: unsafe extern "C" fn(Display, c_int, c_int, c_ulong) -> c_int,
    keysym: unsafe extern "C" fn(*const c_char) -> c_ulong,
    keycode: unsafe extern "C" fn(Display, c_ulong) -> u8,
    mapping:
        unsafe extern "C" fn(Display, u8, c_int, *mut c_int) -> *mut c_ulong,
    change: unsafe extern "C" fn(
        Display,
        c_int,
        c_int,
        *mut c_ulong,
        c_int,
    ) -> c_int,
    codes: unsafe extern "C" fn(Display, *mut c_int, *mut c_int) -> c_int,
    free: unsafe extern "C" fn(*mut c_void) -> c_int,
    _x11: Library,
    _xtest: Library,
}

impl Input {
    pub fn new() -> Result<Self> {
        let x11 = Library::open(c"libX11.so.6")?;
        let xtest = Library::open(c"libXtst.so.6")?;
        // SAFETY: Signatures follow Xlib.h and extensions/XTest.h. Libraries
        // outlive the display and every stored function pointer.
        unsafe {
            let open: unsafe extern "C" fn(*const c_char) -> Display =
                mem::transmute(x11.symbol(c"XOpenDisplay")?);
            let mut input = Self {
                display: ptr::null_mut(),
                close: mem::transmute(x11.symbol(c"XCloseDisplay")?),
                sync: mem::transmute(x11.symbol(c"XSync")?),
                key: mem::transmute(xtest.symbol(c"XTestFakeKeyEvent")?),
                button: mem::transmute(xtest.symbol(c"XTestFakeButtonEvent")?),
                pointer: mem::transmute(xtest.symbol(c"XTestFakeMotionEvent")?),
                relative: mem::transmute(
                    xtest.symbol(c"XTestFakeRelativeMotionEvent")?,
                ),
                keysym: mem::transmute(x11.symbol(c"XStringToKeysym")?),
                keycode: mem::transmute(x11.symbol(c"XKeysymToKeycode")?),
                mapping: mem::transmute(x11.symbol(c"XGetKeyboardMapping")?),
                change: mem::transmute(x11.symbol(c"XChangeKeyboardMapping")?),
                codes: mem::transmute(x11.symbol(c"XDisplayKeycodes")?),
                free: mem::transmute(x11.symbol(c"XFree")?),
                _x11: x11,
                _xtest: xtest,
            };
            input.display = open(ptr::null());
            if input.display.is_null() {
                bail!(
                    PermissionDenied,
                    "the desktop session did not grant input access"
                );
            }
            Ok(input)
        }
    }

    fn check(&self, status: c_int) -> Result<()> {
        if status == 0 {
            bail!(Other, "the desktop rejected input");
        }
        unsafe {
            (self.sync)(self.display, 0);
        }
        Ok(())
    }

    pub fn move_mouse(&mut self, x: i32, y: i32) -> Result<()> {
        self.check(unsafe { (self.pointer)(self.display, -1, x, y, 0) })
    }

    pub fn move_relative(&mut self, x: i32, y: i32) -> Result<()> {
        self.check(unsafe { (self.relative)(self.display, x, y, 0) })
    }

    pub fn button(&mut self, button: u8, down: bool) -> Result<()> {
        let button = [1, 2, 3, 8, 9][usize::from(button)];
        self.check(unsafe {
            (self.button)(self.display, button, c_int::from(down), 0)
        })
    }

    pub fn key(&mut self, code: &str, down: bool) -> Result<()> {
        let name = match code {
            "ControlLeft" => "Control_L",
            "ControlRight" => "Control_R",
            "ShiftLeft" => "Shift_L",
            "ShiftRight" => "Shift_R",
            "AltLeft" => "Alt_L",
            "AltRight" => "Alt_R",
            "MetaLeft" => "Super_L",
            "MetaRight" => "Super_R",
            "Enter" | "NumpadEnter" => "Return",
            "Backspace" => "BackSpace",
            "Space" => "space",
            "ArrowUp" => "Up",
            "ArrowDown" => "Down",
            "ArrowLeft" => "Left",
            "ArrowRight" => "Right",
            "PageUp" => "Prior",
            "PageDown" => "Next",
            "CapsLock" => "Caps_Lock",
            "Minus" => "minus",
            "Equal" => "equal",
            "BracketLeft" => "bracketleft",
            "BracketRight" => "bracketright",
            "Backslash" => "backslash",
            "Semicolon" => "semicolon",
            "Quote" => "apostrophe",
            "Backquote" => "grave",
            "Comma" => "comma",
            "Period" => "period",
            "Slash" => "slash",
            "ContextMenu" => "Menu",
            "NumLock" => "Num_Lock",
            "ScrollLock" => "Scroll_Lock",
            "PrintScreen" => "Print",
            "Home" | "End" | "Insert" | "Delete" | "Tab" | "Escape"
            | "Pause" => code,
            code if code
                .strip_prefix('F')
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| (1..=24).contains(&n)) =>
            {
                code
            }
            code if code.starts_with("Key")
                && code.len() == 4
                && code.as_bytes()[3].is_ascii_uppercase() =>
            {
                &code[3..]
            }
            code if code.starts_with("Digit")
                && code.len() == 6
                && code.as_bytes()[5].is_ascii_digit() =>
            {
                &code[5..]
            }
            _ => bail!(InvalidInput, "unknown keyboard code"),
        };
        let name = CString::new(name)?;
        let key = unsafe {
            (self.keycode)(self.display, (self.keysym)(name.as_ptr()))
        };
        if key == 0 {
            bail!(NotFound, "the keyboard layout does not map this key");
        }
        self.check(unsafe {
            (self.key)(self.display, u32::from(key), c_int::from(down), 0)
        })
    }

    pub fn text(&mut self, text: &str) -> Result<()> {
        let (mut first, mut last) = (0, 0);
        unsafe {
            (self.codes)(self.display, &mut first, &mut last);
        }
        let code = u8::try_from(last).map_err(|_| ErrorKind::InvalidData)?;
        let mut count = 0;
        let mapping =
            unsafe { (self.mapping)(self.display, code, 1, &mut count) };
        if mapping.is_null() || !(1..=32).contains(&count) {
            bail!(InvalidData, "invalid keyboard mapping");
        }
        let answer = (|| {
            for character in text.chars() {
                let mut keysym =
                    c_ulong::from(if u32::from(character) <= 255 {
                        u32::from(character)
                    } else {
                        0x0100_0000 | u32::from(character)
                    });
                unsafe {
                    (self.change)(self.display, last, 1, &mut keysym, 1);
                }
                self.check(unsafe {
                    (self.key)(self.display, u32::from(code), 1, 0)
                })?;
                self.check(unsafe {
                    (self.key)(self.display, u32::from(code), 0, 0)
                })?;
            }
            Ok(())
        })();
        unsafe {
            (self.change)(self.display, last, count, mapping, 1);
            (self.sync)(self.display, 0);
            (self.free)(mapping.cast());
        }
        answer
    }

    pub fn scroll(&mut self, x: i32, y: i32) -> Result<()> {
        for (amount, negative, positive) in [(y, 4, 5), (x, 6, 7)] {
            let button = if amount < 0 { negative } else { positive };
            for _ in 0..amount.unsigned_abs() {
                self.check(unsafe {
                    (self.button)(self.display, button, 1, 0)
                })?;
                self.check(unsafe {
                    (self.button)(self.display, button, 0, 0)
                })?;
            }
        }
        Ok(())
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        if !self.display.is_null() {
            unsafe {
                (self.close)(self.display);
            }
        }
    }
}

fn wayland() -> bool {
    unsafe {
        let value = libc::getenv(c"WAYLAND_DISPLAY".as_ptr());
        !value.is_null() && *value != 0
    }
}

pub async fn clipboard_read(settings: &Settings) -> Result<super::Clipboard> {
    let types = if wayland() {
        Job::new("wl-paste", &["--list-types"])
    } else {
        Job::new(
            "xclip",
            &["-selection", "clipboard", "-target", "TARGETS", "-out"],
        )
    };
    let types = settings.tools().run(types, Duration::from_secs(5)).await;
    if !types.ok() {
        bail!(NotFound, "clipboard text is not available");
    }
    let targets = types.stdout.lines().map(str::trim).collect::<Vec<_>>();
    let format = if targets.contains(&"x-special/gnome-copied-files") {
        Some("x-special/gnome-copied-files")
    } else if targets.contains(&"text/uri-list") {
        Some("text/uri-list")
    } else {
        None
    };
    let output = if wayland() {
        settings
            .tools()
            .run(
                Job::new(
                    "wl-paste",
                    &["--no-newline", "--type", format.unwrap_or("text")],
                ),
                Duration::from_secs(5),
            )
            .await
    } else {
        settings
            .tools()
            .run(
                Job::new(
                    "xclip",
                    &[
                        "-selection",
                        "clipboard",
                        "-target",
                        format.unwrap_or("UTF8_STRING"),
                        "-out",
                    ],
                ),
                Duration::from_secs(5),
            )
            .await
    };
    if !output.ok() {
        bail!(NotFound, "clipboard text is not available");
    }
    if output.stdout.len() > 1 << 20 {
        bail!(InvalidInput, "clipboard text exceeds 1 MiB");
    }
    if let Some(format) = format {
        let mut paths = Vec::new();
        for (index, uri) in output.stdout.lines().enumerate() {
            let uri = uri.trim();
            if index == 0 && format == "x-special/gnome-copied-files" {
                if !matches!(uri, "copy" | "cut") {
                    bail!(InvalidData, "invalid clipboard file operation");
                }
                continue;
            }
            if uri.is_empty() || uri.starts_with('#') {
                continue;
            }
            if !uri.starts_with("file:") && format == "text/uri-list" {
                // An ordinary copied web link is still text.
                return Ok(super::Clipboard::Text(output.stdout));
            }
            paths.push(super::file_path(uri)?);
            if paths.len() > 256 {
                bail!(InvalidInput, "clipboard exceeds 256 files");
            }
        }
        if !paths.is_empty() {
            return Ok(super::Clipboard::Files(paths));
        }
        bail!(NotFound, "clipboard files are not available");
    }
    Ok(super::Clipboard::Text(output.stdout))
}

pub async fn clipboard_set(
    settings: &Settings,
    text: &str,
) -> Result<Option<u64>> {
    if text.len() > 1 << 20 {
        bail!(InvalidInput, "clipboard text exceeds 1 MiB");
    }
    clipboard_write(
        settings,
        text,
        if wayland() {
            "text/plain;charset=utf-8"
        } else {
            "UTF8_STRING"
        },
    )
    .await
}

pub async fn clipboard_files(
    settings: &Settings,
    paths: &[String],
) -> Result<Option<u64>> {
    // GNOME, Cinnamon, MATE and Xfce require an explicit copy operation;
    // KDE consumes the URI list directly. Never imply a cut/move operation.
    let kde = unsafe {
        let desktop = libc::getenv(c"XDG_CURRENT_DESKTOP".as_ptr());
        !desktop.is_null()
            && CStr::from_ptr(desktop)
                .to_bytes()
                .split(|byte| *byte == b':')
                .any(|part| part.eq_ignore_ascii_case(b"KDE"))
    };
    let mut value = if kde {
        String::new()
    } else {
        String::from("copy\n")
    };
    for path in paths {
        value.push_str(&super::file_uri(path));
        value.push_str(if kde { "\r\n" } else { "\n" });
    }
    clipboard_write(
        settings,
        &value,
        if kde {
            "text/uri-list"
        } else {
            "x-special/gnome-copied-files"
        },
    )
    .await
}

async fn clipboard_write(
    settings: &Settings,
    text: &str,
    format: &str,
) -> Result<Option<u64>> {
    let mut random = [0; 16];
    builtins::clock::fill_random(&mut random).await?;
    let name =
        alloc::format!("desktop/clipboard/{}", wasm_direct_fs::hex(&random));
    settings.filesystem.write(&name, text.as_bytes()).await?;
    let path = settings
        .state
        .join("proc")
        .join(wasm_direct_fs::hex(&random));
    let path = path.to_string_lossy();
    settings.filesystem.export(&name, &path).await?;
    let output = if wayland() {
        // The script is constant; the filename is a separate positional
        // argument.
        settings
            .tools()
            .run(
                Job::new(
                    "sh",
                    &[
                        "-c",
                        "exec wl-copy --type \"$2\" < \"$1\"",
                        "clipboard",
                        &path,
                        format,
                    ],
                ),
                Duration::from_secs(5),
            )
            .await
    } else {
        settings
            .tools()
            .run(
                Job::new(
                    "xclip",
                    &[
                        "-selection",
                        "clipboard",
                        "-target",
                        format,
                        "-in",
                        &path,
                    ],
                ),
                Duration::from_secs(5),
            )
            .await
    };
    let _ = builtins::fs::unlink(&PathBuf::try_from(path.as_ref())?).await;
    if !output.ok() {
        bail!(Other, "the desktop did not accept clipboard data");
    }
    // xclip / wl-copy publish one selection. The notification watcher
    // identifies that write as the next revision of its private stream.
    Ok(None)
}
