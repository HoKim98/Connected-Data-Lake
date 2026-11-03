//! Native archive bytes are transferred by the filesystem's eDMA owner.
mod consts;

use alloc::{format, string::String, vec, vec::Vec};
use std::io::{Cursor, Read};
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
                    archive.append_data(&mut header, &path, Cursor::new([]))?;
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
                        Cursor::new(bytes),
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
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let mut relative = String::new();
        for component in path.components() {
            match component {
                std::path::Component::CurDir => continue,
                std::path::Component::Normal(name) => {
                    let name = name.to_str().ok_or(ErrorKind::InvalidData)?;
                    if !relative.is_empty() {
                        relative.push('/');
                    }
                    relative.push_str(super::name(name)?);
                }
                _ => return Err(ErrorKind::InvalidData.into()),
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
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            if builtins::fs::statx(&path).await.is_ok() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            let output =
                File::open(&path, FileOptions::default().write_only().create())
                    .await?;
            let result = write(&output, &mut 0, &bytes).await;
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
