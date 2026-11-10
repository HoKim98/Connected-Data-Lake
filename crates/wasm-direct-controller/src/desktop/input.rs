//! Native keyboard/mouse and clipboard adapters; disconnect releases held
//! input.
use super::consts::{
    INPUT_BUTTON_MAX, INPUT_RELATIVE_LIMIT, INPUT_SCROLL_LIMIT,
    INPUT_TEXT_BYTES,
};
use alloc::{collections::BTreeSet, string::String, vec::Vec};
#[path = "input/owner.rs"]
mod owner;
pub(super) use owner::Owner;
#[cfg(target_os = "linux")]
#[path = "input/linux.rs"]
mod native;
#[cfg(target_os = "macos")]
#[path = "input/macos.rs"]
mod native;
#[cfg(windows)]
#[path = "input/windows.rs"]
mod native;
use native::Input as NativeInput;
#[cfg(any(target_os = "linux", windows))]
pub(super) use native::gesture::Gesture;
use wasm_direct_console::desktop::{Input, Monitor, Options};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

#[cfg(any(target_os = "linux", windows))]
pub(super) async fn drag_files(
    _environment: &crate::platform::Environment,
    paths: &[String],
    x: i32,
    y: i32,
) -> Result<Transfer> {
    cfg_select! {
        windows => {
            native::drag::run(paths, x, y).await
        }
        target_os = "linux" => {
            native::drag::run(_environment, paths, x, y).await?;
            Ok(Transfer)
        }
    }
}

cfg_select! {
    windows => {
        pub(super) use native::drag::Transfer;
    }
    target_os = "linux" => {
        pub(super) struct Transfer;
        impl Transfer {
            pub(super) async fn finish(self) -> Result<()> {
                Ok(())
            }
        }
    }
    _ => {}
}

#[derive(Debug, PartialEq, serde::Deserialize, serde::Serialize)]
pub enum Clipboard {
    Text(String),
    Files(Vec<String>),
}
// 교시: "wasm-direct-x11 는 장식이냐?"
macro_rules! native_call {
    ($call:expr) => {{
        cfg_select! {
            target_os = "linux" => {
                $call.await
            }
            _ => {
                $call
            }
        }
    }};
}
pub struct Controls {
    native: Option<NativeInput>,
    keys: BTreeSet<String>,
    buttons: BTreeSet<u8>,
    monitor: Monitor,
    width: u32,
    height: u32,
}
impl Controls {
    pub async fn new(
        _settings: &crate::Settings,
        monitor: Monitor,
        options: &Options,
    ) -> Result<Self> {
        let native = if options.input {
            cfg_select! {
                target_os = "linux" => Some(NativeInput::new(_settings).await?),
                _ => Some(NativeInput::new()?),
            }
        } else {
            None
        };
        Ok(Self {
            native,
            keys: BTreeSet::new(),
            buttons: BTreeSet::new(),
            monitor,
            width: options.width,
            height: options.height,
        })
    }

    pub async fn apply(&mut self, input: &Input) -> Result<()> {
        if matches!(input, Input::Release) {
            self.release().await;
            return Ok(());
        }
        let Some(native) = self.native.as_mut() else {
            bail!(PermissionDenied, "this desktop session is view-only");
        };
        match input {
            Input::RelativePointer { x, y } => {
                if x.unsigned_abs() > INPUT_RELATIVE_LIMIT
                    || y.unsigned_abs() > INPUT_RELATIVE_LIMIT
                {
                    bail!(InvalidInput, "relative pointer delta exceeds limit");
                }
                native_call!(native.move_relative(*x, *y))?;
            }
            Input::Pointer { x, y } => {
                if !x.is_finite()
                    || !y.is_finite()
                    || !(0.0..=1.0).contains(x)
                    || !(0.0..=1.0).contains(y)
                {
                    bail!(
                        InvalidInput,
                        "pointer is outside the video viewport"
                    );
                }
                let scale = (f64::from(self.width)
                    / f64::from(self.monitor.width))
                .min(f64::from(self.height) / f64::from(self.monitor.height));
                let pad_x = (f64::from(self.width)
                    - f64::from(self.monitor.width) * scale)
                    / 2.0;
                let pad_y = (f64::from(self.height)
                    - f64::from(self.monitor.height) * scale)
                    / 2.0;
                let px = ((x * f64::from(self.width) - pad_x) / scale).clamp(
                    0.0,
                    f64::from(self.monitor.width.saturating_sub(1)),
                );
                let py = ((y * f64::from(self.height) - pad_y) / scale).clamp(
                    0.0,
                    f64::from(self.monitor.height.saturating_sub(1)),
                );
                native_call!(native.move_mouse(
                    self.monitor.x.saturating_add(px as i32),
                    self.monitor.y.saturating_add(py as i32),
                ))?;
            }
            Input::Button { button, down } => {
                if *button > INPUT_BUTTON_MAX {
                    bail!(InvalidInput, "invalid pointer button");
                }
                native_call!(native.button(*button, *down))?;
                if *down {
                    self.buttons.insert(*button);
                } else {
                    self.buttons.remove(button);
                }
            }
            Input::Key { code, down } => {
                native_call!(native.key(code, *down))?;
                if *down {
                    self.keys.insert(code.clone());
                } else {
                    self.keys.remove(code);
                }
            }
            Input::Text { text } => {
                if text.len() > INPUT_TEXT_BYTES {
                    bail!(InvalidInput, "text input exceeds 64 KiB");
                }
                native_call!(native.text(text))?;
            }
            Input::Scroll { x, y } => {
                if x.unsigned_abs() > INPUT_SCROLL_LIMIT
                    || y.unsigned_abs() > INPUT_SCROLL_LIMIT
                {
                    bail!(InvalidInput, "scroll delta exceeds limit");
                }
                native_call!(native.scroll(*x, *y))?;
            }
            _ => bail!(InvalidInput, "not a keyboard/mouse operation"),
        }
        Ok(())
    }

    pub async fn release(&mut self) {
        if let Some(native) = self.native.as_mut() {
            for code in core::mem::take(&mut self.keys) {
                let _ = native_call!(native.key(&code, false));
            }
            for button in core::mem::take(&mut self.buttons) {
                let _ = native_call!(native.button(button, false));
            }
        }
    }

    pub async fn close(mut self) {
        self.release().await;
        #[cfg(target_os = "linux")]
        if let Some(native) = self.native.take() {
            native.close().await;
        }
    }
}
#[cfg(not(target_os = "linux"))]
impl Drop for Controls {
    fn drop(&mut self) {
        if let Some(native) = self.native.as_mut() {
            for code in core::mem::take(&mut self.keys) {
                let _ = native.key(&code, false);
            }
            for button in core::mem::take(&mut self.buttons) {
                let _ = native.button(button, false);
            }
        }
    }
}
pub use native::{ClipboardWatch, clipboard_read};
#[cfg(not(target_os = "linux"))]
pub use native::{clipboard_files, clipboard_set};

#[cfg(not(windows))]
fn file_uri(path: &str) -> String {
    let mut uri = String::from("file://");
    for (index, part) in path.split('/').enumerate() {
        if index > 0 {
            uri.push('/');
        }
        uri.push_str(
            &wasm_direct_console::auth::form_encode(part).replace('+', "%20"),
        );
    }
    uri
}

#[cfg(not(windows))]
fn file_path(uri: &str) -> Result<String> {
    let value = uri
        .strip_prefix("file://localhost/")
        .or_else(|| uri.strip_prefix("file:///"))
        .ok_or(ErrorKind::InvalidInput)?;
    // Same percent decoder as the HTTP form codec; URI '+' is literal and
    // malformed escapes are rejected instead of replacing path bytes.
    let hex = |byte| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    let input = value.as_bytes();
    let mut output = Vec::with_capacity(input.len() + 1);
    output.push(b'/');
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'%' {
            let high = input
                .get(index + 1)
                .and_then(|byte| hex(*byte))
                .ok_or(ErrorKind::InvalidInput)?;
            let low = input
                .get(index + 2)
                .and_then(|byte| hex(*byte))
                .ok_or(ErrorKind::InvalidInput)?;
            output.push((high << 4) | low);
            index += 3;
        } else {
            output.push(input[index]);
            index += 1;
        }
    }
    if output.contains(&0) || output.len() > 32768 {
        bail!(InvalidInput, "invalid clipboard file path");
    }
    Ok(String::from_utf8(output)?)
}
