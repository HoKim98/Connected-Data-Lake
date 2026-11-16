//! Native archive bytes are transferred by the filesystem's eDMA owner.
mod consts;

use alloc::{format, string::String, vec, vec::Vec};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fs::{self, File, FileOptions, FileType},
    futures::TryStreamExt,
    path::PathBuf,
    result::Result,
};

// 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
// gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지 않는다."
pub(super) async fn create(
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let name = source.file_name().ok_or(ErrorKind::InvalidInput)?;
    let output = File::open(
        destination,
        FileOptions::default().write_only().create().truncate(),
    )
    .await?;
    let result = async {
        let mut pending = vec![(source.clone(), name.to_string())];
        let mut offset = 0u64;
        while let Some((source, path)) = pending.pop() {
            let metadata = builtins::fs::statx(&source).await?;
            let mut header = tar::Header::new_gnu();
            header.set_mode(metadata.mode & consts::PERMISSION_BITS);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(metadata.mtime.secs.max(0) as u64);
            let mut archive = tar::Builder::new(Vec::new());
            match metadata.ty() {
                FileType::Directory => {
                    header.set_entry_type(tar::EntryType::Directory);
                    header.set_size(0);
                    archive.append_data(
                        &mut header,
                        &path,
                        [0u8; 0].as_slice(),
                    )?;
                    let mut entries =
                        builtins::fs_stream::listdir(&source).await?;
                    while let Some(entry) = entries.try_next().await? {
                        let name =
                            entry.name().map_err(|_| ErrorKind::InvalidData)?;
                        let name = name
                            .to_str()
                            .map_err(|_| ErrorKind::InvalidData)?;
                        if matches!(name, "." | "..") {
                            continue;
                        }
                        pending.push((
                            source.join(name),
                            format!("{path}/{name}"),
                        ));
                    }
                }
                FileType::File => {
                    let bytes = fs::read(&source).await?;
                    header.set_entry_type(tar::EntryType::Regular);
                    header.set_size(bytes.len() as u64);
                    archive.append_data(
                        &mut header,
                        &path,
                        bytes.as_slice(),
                    )?;
                }
                FileType::Symlink => {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_size(0);
                    let target = builtins::fs::read_link(&source).await?;
                    archive.append_link(&mut header, &path, &**target)?;
                }
                _ => bail!(
                    InvalidData,
                    "archive contains a special filesystem entry"
                ),
            }
            let bytes = archive.into_inner()?;
            let bytes = &bytes[..bytes.len() - consts::END_BYTES];
            write(&output, &mut offset, bytes).await?;
        }
        write(&output, &mut offset, &[0; consts::END_BYTES]).await?;
        output.flush().await
    }
    .await;
    result.and(output.close().await)
}

async fn write(
    output: &File,
    offset: &mut u64,
    mut bytes: &[u8],
) -> Result<()> {
    while !bytes.is_empty() {
        let size = output.write_to(*offset as i64, bytes).await? as usize;
        if size == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        *offset += size as u64;
        bytes = &bytes[size..];
    }
    Ok(())
}

pub(super) async fn extract(
    source: &PathBuf,
    destination: &PathBuf,
) -> Result<()> {
    let bytes = fs::read(source).await?;
    let mut archive = tar::Archive::new(bytes.as_slice());
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path_bytes();
        let path =
            core::str::from_utf8(&path).map_err(|_| ErrorKind::InvalidData)?;
        if path.starts_with('/') {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut relative = String::new();
        for name in path.split('/') {
            match name {
                "" | "." => continue,
                ".." => return Err(ErrorKind::InvalidData.into()),
                name => {
                    if !relative.is_empty() {
                        relative.push('/');
                    }
                    relative.push_str(super::name(name)?);
                }
            }
        }
        if relative.is_empty() {
            continue;
        }
        let path = destination.join(&relative);
        if entry.header().entry_type().is_dir() {
            builtins::fs::mkdir(&path, super::consts::DIRECTORY, true).await?;
        } else if entry.header().entry_type().is_file() {
            if let Some(parent) = path.parent() {
                builtins::fs::mkdir(
                    &PathBuf::try_from(parent)?,
                    super::consts::DIRECTORY,
                    true,
                )
                .await?;
            }
            // 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
            // 가능하고, 예외는 없다."
            // The entry data stays inside the bytes the eDMA read returned.
            let start = usize::try_from(entry.raw_file_position())
                .map_err(|_| ErrorKind::InvalidData)?;
            let size = usize::try_from(entry.size())
                .map_err(|_| ErrorKind::InvalidData)?;
            let data = start
                .checked_add(size)
                .and_then(|end| bytes.get(start..end))
                .ok_or(ErrorKind::InvalidData)?;
            if builtins::fs::statx(&path).await.is_ok() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            let output =
                File::open(&path, FileOptions::default().write_only().create())
                    .await?;
            let result = write(&output, &mut 0, data).await;
            result.and(output.close().await)?;
        } else {
            bail!(
                InvalidData,
                "archive contains links or a special filesystem entry"
            );
        }
    }
    Ok(())
}
