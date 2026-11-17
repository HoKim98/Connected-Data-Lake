//! The Delete command of the file store of a root on wasm-direct-core eDMA.

mod consts;

use alloc::{format, vec::Vec};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{DirEntry, FileType},
    futures::{TryStreamExt, future::try_join_all},
    path::PathBuf,
    result::Result,
};

use crate::{hex::Hex, name::Name, row_path::RowPath};

use self::consts::{CURRENT, DOT, PARENT, SEPARATOR, STAGED, TOKEN};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The Delete command of the file store of a root: each command removes the
/// file of a name and the table directory of the name.
#[derive(Copy, Clone)]
pub struct Deleter<'a> {
    root: &'a str,
}

impl<'a> Deleter<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Takes the Delete command of the file store of the root directory
    /// `root`.
    pub fn new(root: &'a str) -> Self {
        Self { root }
    }

    /// Removes the row file of `name`, then moves the table directory of
    /// `name` under a staged name of the parent table directory with a single
    /// rename and removes every file and directory of the moved directory. A
    /// name with zero rows and zero directories answers a missing entity.
    pub async fn delete(&self, name: &str) -> Result<()> {
        let path = RowPath::new(self.root, &Name::new(name)?)?;
        let file = found(builtins::fs::unlink(&path.row()?).await)?;
        let parent = name.rsplit_once(SEPARATOR);
        let parent = parent.map_or("", |(parent, _)| parent);
        let parent = RowPath::new(self.root, &Name::new(parent)?)?;
        let mut token = [0; TOKEN];
        builtins::clock::fill_random(&mut token).await?;
        let token = Hex::of(&token);
        let staged = format!("{}{SEPARATOR}{DOT}{}{STAGED}", &*parent, &*token);
        let staged = PathBuf::try_from(staged)?;
        let directory = PathBuf::try_from(&*path)?;
        if found(builtins::fs::rename(&directory, &staged).await)? {
            remove(staged).await
        } else if file {
            Ok(())
        } else {
            Err(ErrorKind::NotFound.into())
        }
    }
}

/// Answers true for a removal or a move, and false for an entry outside the
/// node.
fn found(result: Result<()>) -> Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Removes every file under the directory `top` through the eDMA removals of
/// each directory side by side, then every directory from the deepest one up
/// to `top`.
async fn remove(top: PathBuf) -> Result<()> {
    let mut directories = Vec::from([top]);
    let mut index = 0;
    while let Some(directory) = directories.get(index).cloned() {
        let entries = builtins::fs_stream::listdir(&directory).await?;
        let entries: Vec<DirEntry> = entries.try_collect().await?;
        let mut files = Vec::new();
        for entry in entries {
            let name = entry.name().ok().and_then(|name| name.to_str().ok());
            let name = name.ok_or(ErrorKind::InvalidData)?;
            match entry.ty() {
                FileType::Directory if name != CURRENT && name != PARENT => {
                    directories.push(directory.join(name));
                }
                FileType::Directory => (),
                _ => files.push(directory.join(name)),
            }
        }
        try_join_all(files.iter().map(|file| builtins::fs::unlink(file)))
            .await?;
        index += 1;
    }
    for directory in directories.iter().rev() {
        builtins::fs::rmdir(directory).await?;
    }
    Ok(())
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, error::ErrorKind,
        path::PathBuf,
    };

    use crate::{listing::Listing, writer::Writer};

    use super::Deleter;

    #[test]
    fn deleted_files() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.deletes");
        let (deleter, writer) = (Deleter::new(root), Writer::new(root));
        runtime.block_on(async {
            for name in ["lake", "lake/orders", "lake/x/y", "manifest.json"] {
                writer.write(name, b"").await.unwrap();
            }
            for name in ["lake", "manifest.json"] {
                deleter.delete(name).await.unwrap();
            }
            for (name, kind) in [
                ("lake", ErrorKind::NotFound),
                ("lake/orders", ErrorKind::NotFound),
                ("manifest.json", ErrorKind::NotFound),
                ("", ErrorKind::InvalidInput),
                ("/lake", ErrorKind::InvalidInput),
            ] {
                let error = deleter.delete(name).await.err();
                assert_eq!(error.map(|error| *error.kind()), Some(kind));
            }
            let listing = Listing::of(root, "").await.unwrap();
            assert_eq!(listing.entries().count(), 0);
            for directory in ["/table/u", "/table/8", "/table", ""] {
                let directory = PathBuf::try_from(format!("{root}{directory}"));
                fs::rmdir(&directory.unwrap()).await.unwrap();
            }
        });
    }
}
