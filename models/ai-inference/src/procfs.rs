//! Locates the kernel data used by checkpoint selection and placement.

use alloc::{format, vec::Vec};

use wasm_direct_core::{
    builtins::pipe,
    fd::AsRawFd,
    fs::{File, FileOptions},
    path::PathBuf,
};

const BOOTSTRAP: &str = "/proc";

pub(crate) async fn open(entry: &str) -> Option<File> {
    let mount = mount_point().await;
    let directory = mount.as_deref().unwrap_or(BOOTSTRAP);
    let path = format!("{}/{entry}", directory.trim_end_matches('/'));
    File::open(
        &PathBuf::try_from(path.as_str()).ok()?,
        FileOptions::default().read_only(),
    )
    .await
    .ok()
}

async fn mount_point() -> Option<alloc::string::String> {
    let path = format!("{BOOTSTRAP}/self/mountinfo");
    let file = File::open(
        &PathBuf::try_from(path.as_str()).ok()?,
        FileOptions::default().read_only(),
    )
    .await
    .ok()?;
    let read = async {
        let mut bytes = Vec::new();
        loop {
            let offset = i64::try_from(bytes.len()).ok()?;
            if pipe::pread(file.fd.as_raw_fd(), offset, &mut bytes, 4096, false)
                .await
                .ok()?
                == 0
            {
                return Some(bytes);
            }
        }
    }
    .await;
    file.close().await.ok()?;
    let table = read?;
    let mounts = table.split(|byte| *byte == b'\n').filter_map(|line| {
        let line = core::str::from_utf8(line).ok()?;
        let (mount, filesystem) = line.split_once(" - ")?;
        if filesystem.split_ascii_whitespace().next()? != "proc" {
            return None;
        }
        let mut fields = mount.split_ascii_whitespace().skip(3);
        if fields.next()? != "/" {
            return None;
        }
        fields.next().filter(|directory| directory.starts_with('/'))
    });
    let directory = mounts.min_by_key(|directory| *directory != BOOTSTRAP)?;
    // Decode the escaped backslash last to preserve literal escape text.
    Some(
        directory
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\"),
    )
}
