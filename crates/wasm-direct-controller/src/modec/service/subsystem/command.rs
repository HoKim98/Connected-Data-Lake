// 교시: "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
use alloc::{format, string::String, vec::Vec};
use serde::Deserialize;
use serde_json::json;
use wasm_direct_core::{builtins, error::ErrorKind, result::Result};
use wasm_direct_fs::Filesystem;

use super::{Request, exchange, read};

#[derive(Deserialize)]
struct Binding {
    root: String,
    subject: String,
    channel: String,
}

// commands::configured::input: the resident owns the channel while its
// native tool sends a command and consumes that command's unique reply.
pub async fn run(binding: &str) -> Result<()> {
    let binding: Binding = serde_json::from_str(binding)?;
    let fs = Filesystem::new(binding.root.leak());
    let path = format!(
        "users/{}/modec/runtime/{}",
        wasm_direct_console::control::digest(binding.subject.as_bytes()),
        binding.channel,
    );
    let area = read::<String>(fs, &path)
        .await?
        .ok_or(ErrorKind::NotFound)?;
    let mut input = Vec::new();
    loop {
        match builtins::pipe::read(0, &mut input, 65_536, true).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if *error.kind() == ErrorKind::BrokenPipe => break,
            Err(error) => return Err(error),
        }
    }
    let value = exchange(
        fs,
        &area,
        &Request::Command {
            command: serde_json::from_slice(&input)?,
        },
    )
    .await?;
    let mut output = serde_json::to_vec(&json!({"ok":true,"result":value}))?;
    output.push(b'\n');
    let mut rest = output.as_slice();
    while !rest.is_empty() {
        let count =
            builtins::pipe::write(rest, 1, rest.len() as u64, false).await?;
        if count == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        rest = &rest[count as usize..];
    }
    Ok(())
}
