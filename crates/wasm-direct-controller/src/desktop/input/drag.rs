//! Native file export uses the existing X11 guest connection and XDND.
use crate::platform::Environment;
use alloc::string::String;
use wasm_direct_core::{error::ErrorKind, result::Result};

// 교시: "wasm-direct-x11 는 장식이냐?"
pub async fn run(
    environment: &Environment,
    paths: &[String],
    x: i32,
    y: i32,
) -> Result<()> {
    let display = wasm_direct_x11::Display::discover(
        environment.display.as_deref(),
        environment.xauthority.as_deref(),
    )
    .await?
    .ok_or(ErrorKind::NotFound)?;
    let mut uris = String::new();
    for path in paths {
        uris.push_str(&super::super::file_uri(path));
        uris.push_str("\r\n");
    }
    wasm_direct_x11::drag::files(&display, uris.as_bytes(), x, y).await
}
