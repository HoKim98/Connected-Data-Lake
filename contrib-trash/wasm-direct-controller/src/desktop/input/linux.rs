//! Native desktop input and clipboard data use wasm-direct-x11 and eDMA.
#[path = "linux/consts.rs"]
mod consts;
use crate::Settings;
use alloc::{string::String, vec::Vec};
use wasm_direct_core::{
    error::ErrorKind,
    futures::{self, FutureExt, future::FusedFuture},
    result::Result,
};

#[path = "drag.rs"]
pub(super) mod drag;
#[path = "gesture.rs"]
pub(super) mod gesture;
#[path = "selection.rs"]
mod selection;

// 교시: "xcb 같은 소리하네"
// 교시: "wasm-direct-x11 는 장식이냐?"
pub struct ClipboardWatch {
    selection: selection::Selection,
    clipboard: wasm_direct_x11::clipboard::Clipboard,
}
impl ClipboardWatch {
    pub async fn new(settings: &Settings) -> Result<Self> {
        let display = display(settings).await?;
        let selection = selection::Selection::open(&display).await?;
        match wasm_direct_x11::clipboard::Clipboard::open(&display).await {
            Ok(clipboard) => Ok(Self {
                selection,
                clipboard,
            }),
            Err(error) => {
                selection.close().await;
                Err(error)
            }
        }
    }

    pub async fn revision(&mut self) -> Result<u64> {
        self.clipboard.dispatch().await?;
        self.selection.revision().await
    }

    pub fn serving(&self) -> bool {
        self.clipboard.serving()
    }

    pub async fn dispatch(&mut self) -> Result<()> {
        self.clipboard.dispatch().await
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데,
    // 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    /// Awaits the served selection's next X11 packet and `wake` together.
    /// When `wake` completes first, the selection connection sends the
    /// clipboard window a client message and the clipboard receive takes that
    /// packet, so the clipboard connection keeps zero receives in flight.
    pub async fn wait<F: FusedFuture + Unpin>(
        &mut self,
        wake: &mut F,
    ) -> Result<Option<F::Output>> {
        let window = self.clipboard.window();
        let waited = self.clipboard.wait().fuse();
        futures::pin_mut!(waited);
        futures::select! {
            waited = waited => waited.map(|()| None),
            woken = &mut *wake => {
                self.selection.wake(window).await?;
                waited.await?;
                Ok(Some(woken))
            }
        }
    }

    pub async fn read(&mut self) -> Result<super::Clipboard> {
        let (format, bytes) = self
            .clipboard
            .read(&consts::CLIPBOARD_TARGETS)
            .await?
            .ok_or(ErrorKind::NotFound)?;
        let value =
            String::from_utf8(bytes).map_err(|_| ErrorKind::InvalidData)?;
        if format == consts::GNOME_FILES || format == consts::URI_LIST {
            let mut paths = Vec::new();
            for (index, uri) in value.lines().enumerate() {
                let uri = uri.trim();
                if index == 0 && format == consts::GNOME_FILES {
                    if !matches!(uri, "copy" | "cut") {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    continue;
                }
                if uri.is_empty() || uri.starts_with('#') {
                    continue;
                }
                if !uri.starts_with("file:") && format == consts::URI_LIST {
                    return Ok(super::Clipboard::Text(value));
                }
                paths.push(super::file_path(uri)?);
            }
            return Ok(super::Clipboard::Files(paths));
        }
        Ok(super::Clipboard::Text(value))
    }

    pub async fn set(
        &mut self,
        value: &super::Clipboard,
    ) -> Result<Option<u64>> {
        match value {
            super::Clipboard::Text(text) => {
                self.clipboard
                    .write(&[
                        (consts::UTF8_STRING, text.as_bytes()),
                        (consts::UTF8_TEXT, text.as_bytes()),
                    ])
                    .await?
            }
            super::Clipboard::Files(paths) => {
                let mut uris = String::new();
                let mut copied = String::from("copy\n");
                for path in paths {
                    let uri = super::file_uri(path);
                    uris.push_str(&uri);
                    uris.push_str("\r\n");
                    copied.push_str(&uri);
                    copied.push('\n');
                }
                self.clipboard
                    .write(&[
                        (consts::GNOME_FILES, copied.as_bytes()),
                        (consts::URI_LIST, uris.as_bytes()),
                    ])
                    .await?;
            }
        }
        Ok(Some(self.selection.revision().await?))
    }

    pub async fn close(self) -> Result<()> {
        self.clipboard.close().await;
        self.selection.close().await;
        Ok(())
    }
}

pub async fn clipboard_read(settings: &Settings) -> Result<super::Clipboard> {
    let mut clipboard = ClipboardWatch::new(settings).await?;
    let answer = clipboard.read().await;
    clipboard.close().await?;
    answer
}
// 교시: "xtest 같은 소리하네"
// 교시: "wasm-direct-x11 는 장식이냐?"
pub struct Input(wasm_direct_x11::input::Input);
impl Input {
    pub async fn new(settings: &Settings) -> Result<Self> {
        let display = display(settings).await?;
        Ok(Self(wasm_direct_x11::input::Input::open(&display).await?))
    }

    pub async fn move_mouse(&mut self, x: i32, y: i32) -> Result<()> {
        self.0.pointer(x, y, false).await
    }

    pub async fn move_relative(&mut self, x: i32, y: i32) -> Result<()> {
        self.0.pointer(x, y, true).await
    }

    pub async fn button(&mut self, button: u8, down: bool) -> Result<()> {
        self.0.button(button, down).await
    }

    pub async fn key(&mut self, code: &str, down: bool) -> Result<()> {
        use wasm_direct_x11::keysym::*;
        let symbol = match code {
            "ControlLeft" => CONTROL_L,
            "ControlRight" => CONTROL_R,
            "ShiftLeft" => SHIFT_L,
            "ShiftRight" => SHIFT_R,
            "AltLeft" => ALT_L,
            "AltRight" => ALT_R,
            "MetaLeft" => SUPER_L,
            "MetaRight" => SUPER_R,
            "Enter" | "NumpadEnter" => RETURN,
            "Backspace" => BACKSPACE,
            "Space" => u32::from(b' '),
            "ArrowUp" => UP,
            "ArrowDown" => DOWN,
            "ArrowLeft" => LEFT,
            "ArrowRight" => RIGHT,
            "PageUp" => PAGE_UP,
            "PageDown" => PAGE_DOWN,
            "CapsLock" => CAPS_LOCK,
            "Minus" => u32::from(b'-'),
            "Equal" => u32::from(b'='),
            "BracketLeft" => u32::from(b'['),
            "BracketRight" => u32::from(b']'),
            "Backslash" => u32::from(b'\\'),
            "Semicolon" => u32::from(b';'),
            "Quote" => u32::from(b'\''),
            "Backquote" => u32::from(b'`'),
            "Comma" => u32::from(b','),
            "Period" => u32::from(b'.'),
            "Slash" => u32::from(b'/'),
            "ContextMenu" => MENU,
            "NumLock" => NUM_LOCK,
            "ScrollLock" => SCROLL_LOCK,
            "PrintScreen" => PRINT,
            "Home" => HOME,
            "End" => END,
            "Insert" => INSERT,
            "Delete" => DELETE,
            "Tab" => TAB,
            "Escape" => ESCAPE,
            "Pause" => PAUSE,
            code if code
                .strip_prefix('F')
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| (1..=24).contains(&n)) =>
            {
                F1 + code[1..]
                    .parse::<u32>()
                    .map_err(|_| ErrorKind::InvalidInput)?
                    - 1
            }
            code if code.starts_with("Key")
                && code.len() == 4
                && code.as_bytes()[3].is_ascii_uppercase() =>
            {
                u32::from(code.as_bytes()[3])
            }
            code if code.starts_with("Digit")
                && code.len() == 6
                && code.as_bytes()[5].is_ascii_digit() =>
            {
                u32::from(code.as_bytes()[5])
            }
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        self.0.key(symbol, down).await
    }

    pub async fn text(&mut self, text: &str) -> Result<()> {
        self.0.text(text).await
    }

    pub async fn scroll(&mut self, x: i32, y: i32) -> Result<()> {
        self.0.scroll(x, y).await
    }

    pub async fn close(self) {
        self.0.close().await;
    }
}

pub(super) async fn display(
    settings: &Settings,
) -> Result<wasm_direct_x11::Display> {
    settings
        .environment
        .x11()
        .await?
        .ok_or_else(|| ErrorKind::NotFound.into())
}
