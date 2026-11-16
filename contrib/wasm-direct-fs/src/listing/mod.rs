//! The List command of the file store of a root on wasm-direct-core eDMA.

mod consts;

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{DirEntry, FileType},
    futures::{TryStreamExt, future::try_join_all},
    path::PathBuf,
    result::Result,
};

use crate::{bucket::Bucket, name::Name, row_path::RowPath};

use self::consts::{CURRENT, PARENT, SEPARATOR, SUFFIX};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The entries of a table directory: the published files and the child
/// directories, in the byte order of the names.
pub struct Listing {
    entries: Vec<(String, bool)>,
}

impl Listing {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Answers the entries of the table directory `directory` in the root
    /// directory `root` through the eDMA reads of the 32 buckets side by
    /// side. Staged files stay outside the entries, and a directory outside
    /// the node answers the error of its read.
    pub async fn of(root: &str, directory: &str) -> Result<Self> {
        let path = RowPath::new(root, &Name::new(directory)?)?;
        let buckets = Bucket::every().map(|bucket| {
            PathBuf::try_from(format!("{}{SEPARATOR}{}", &*path, &*bucket))
        });
        let buckets = buckets.collect::<Result<Vec<_>>>()?;
        let buckets = try_join_all(buckets.iter().map(read)).await?;
        if buckets.iter().all(Option::is_none) {
            builtins::fs::statx(&PathBuf::try_from(&*path)?).await?;
        }
        let mut entries = Vec::new();
        for entry in buckets.into_iter().flatten().flatten() {
            let name = entry.name().ok().and_then(|name| name.to_str().ok());
            let name = name.ok_or(ErrorKind::InvalidData)?;
            match entry.ty() {
                FileType::Directory if name != CURRENT && name != PARENT => {
                    entries.push((name.into(), true));
                }
                FileType::File
                    if let Some(name) = name.strip_suffix(SUFFIX) =>
                {
                    entries.push((name.into(), false));
                }
                _ => (),
            }
        }
        entries.sort_unstable();
        Ok(Self { entries })
    }

    /// Answers each entry in order: the name segment, and the value true for
    /// a child directory or false for a file.
    pub fn entries(&self) -> impl Iterator<Item = (&str, bool)> {
        self.entries
            .iter()
            .map(|(name, directory)| (&**name, *directory))
    }
}

/// Answers the entries of the bucket directory `path`, and zero buckets for a
/// bucket outside the node.
async fn read(path: &PathBuf) -> Result<Option<Vec<DirEntry>>> {
    let entries: Result<Vec<_>> = async {
        builtins::fs_stream::listdir(path)
            .await?
            .try_collect()
            .await
    }
    .await;
    match entries {
        Ok(entries) => Ok(Some(entries)),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, error::ErrorKind,
        path::PathBuf,
    };

    use crate::{name::Name, row_path::RowPath, writer::Writer};

    use super::Listing;

    #[test]
    fn entries_of_directories() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.lists");
        let writer = Writer::new(root);
        runtime.block_on(async {
            for name in ["b", "a/c", ".d.parquet"] {
                writer.write(name, b"").await.unwrap();
            }
            for (directory, entries) in [
                (
                    "",
                    Vec::from([
                        (".d.parquet", false),
                        ("a", true),
                        ("b", false),
                    ]),
                ),
                ("a", Vec::from([("c", false)])),
            ] {
                let listing = Listing::of(root, directory).await.unwrap();
                assert_eq!(listing.entries().collect::<Vec<_>>(), entries);
            }
            let listing = Listing::of(root, "e").await;
            let kind = listing.err().map(|error| *error.kind());
            assert_eq!(kind, Some(ErrorKind::NotFound));
            assert!(Listing::of(root, "/a").await.is_err());
            for name in ["a/c", "b", ".d.parquet"] {
                let path = RowPath::new(root, &Name::new(name).unwrap());
                let mut path = path.unwrap().row().unwrap();
                fs::unlink(&path).await.unwrap();
                while let Some(parent) = path.parent() {
                    path = PathBuf::try_from(parent).unwrap();
                    if fs::rmdir(&path).await.is_err() {
                        break;
                    }
                }
            }
            assert!(
                fs::statx(&PathBuf::try_from(root).unwrap()).await.is_err()
            );
        });
    }
}
