//! The file store of a root directory on wasm-direct-core eDMA.

use alloc::vec::Vec;

use wasm_direct_core::{error::ErrorKind, fs, result::Result};

use crate::{name::Name, object_path::ObjectPath, row::Row, row_path::RowPath};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The file store of a root directory: the table area holds a row for each
/// file, and the object area holds the contents over 4,096 bytes.
#[derive(Clone, Copy)]
pub struct Filesystem<'a> {
    root: &'a str,
}

impl<'a> Filesystem<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Takes the file store of the root directory `root`.
    pub fn new(root: &'a str) -> Self {
        Self { root }
    }

    /// Answers the root directory.
    pub fn root(&self) -> &'a str {
        self.root
    }

    /// Answers the whole contents of the file `name` through the eDMA reads
    /// of wasm-direct-core: the carried contents of the row, or the object of
    /// the row up to the size of the row.
    pub async fn read(&self, name: &str) -> Result<Vec<u8>> {
        let row = RowPath::new(self.root, &Name::new(name)?)?.row()?;
        let bytes = fs::read(&row).await?;
        let row = Row::decode(&bytes)?;
        if let Some(contents) = row.contents() {
            return Ok(contents.to_vec());
        }
        let object = ObjectPath::new(self.root, row.key())?.object()?;
        let mut contents = fs::read(&object).await?;
        let size = usize::try_from(row.size()).ok();
        let size = size.filter(|size| *size <= contents.len());
        contents.truncate(size.ok_or(ErrorKind::UnexpectedEof)?);
        Ok(contents)
    }
}

#[cfg(test)]
mod cases {
    use alloc::{format, vec::Vec};

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, error::ErrorKind,
        fs::File, path::PathBuf,
    };

    use crate::{
        name::Name, object_path::ObjectPath, row::Row, row_path::RowPath,
    };

    use super::Filesystem;

    #[test]
    fn stored_files() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.cases");
        let store = Filesystem::new(root);
        let key = &"0a".repeat(32);
        let object = [1; 4_098];
        runtime.block_on(async {
            let path = ObjectPath::new(root, key).unwrap().object().unwrap();
            let mut files = Vec::from([(path, object.to_vec())]);
            for (name, size, contents) in [
                ("a", 3, Some(b"abc".as_slice())),
                ("b", 4_097, None),
                ("c", 4_099, None),
            ] {
                let path = RowPath::new(root, &Name::new(name).unwrap());
                let row = Row::new(name, key, size, 1, 2, contents);
                files.push((path.unwrap().row().unwrap(), row.encode()));
            }
            for (path, bytes) in &files {
                let file = File::create(path, true).await.unwrap();
                file.write_all(bytes).await.unwrap();
                file.close().await.unwrap();
            }
            for (name, read) in [
                ("a", Ok(b"abc".as_slice())),
                ("b", Ok(&object[..4_097])),
                ("c", Err(ErrorKind::UnexpectedEof)),
                ("d", Err(ErrorKind::NotFound)),
                ("/a", Err(ErrorKind::InvalidInput)),
                ("", Err(ErrorKind::InvalidInput)),
            ] {
                let bytes = store.read(name).await;
                let bytes = bytes.as_deref().map_err(|error| *error.kind());
                assert_eq!(bytes, read);
            }
            for (path, _) in &files {
                fs::unlink(path).await.unwrap();
                let parent = PathBuf::try_from(path.parent().unwrap());
                fs::rmdir(&parent.unwrap()).await.unwrap();
            }
            for directory in ["/objects", "/table", ""] {
                let directory = PathBuf::try_from(format!("{root}{directory}"));
                fs::rmdir(&directory.unwrap()).await.unwrap();
            }
        });
    }
}
