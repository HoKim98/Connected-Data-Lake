//! The Rename command of the file store of a root on wasm-direct-core eDMA.

mod consts;

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{self, File},
    path::PathBuf,
    result::Result,
};

use crate::{hex::Hex, name::Name, row::Row, row_path::RowPath};

use self::consts::{MODE, TOKEN};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The Rename command of the file store of a root: each command moves the
/// table directory and the file of a name to a destination name.
#[derive(Copy, Clone)]
pub struct Renamer<'a> {
    root: &'a str,
}

impl<'a> Renamer<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Takes the Rename command of the file store of the root directory
    /// `root`.
    pub fn new(root: &'a str) -> Self {
        Self { root }
    }

    /// Moves the table directory of `name` to the table directory of
    /// `destination` with a single rename, then the row file of `name` into
    /// the bucket directory of `destination` with a single rename, and
    /// publishes the moved row under the destination name through a staged
    /// row file. A name with zero rows and zero directories answers a missing
    /// entity.
    pub async fn rename(&self, name: &str, destination: &str) -> Result<()> {
        let path = RowPath::new(self.root, &Name::new(name)?)?;
        let target = RowPath::new(self.root, &Name::new(destination)?)?;
        let (row, moved) = (path.row()?, target.row()?);
        let directory = PathBuf::try_from(&*path)?;
        let found = match builtins::fs::statx(&directory).await {
            Ok(_) => {
                let bucket = moved.parent().ok_or(ErrorKind::InvalidInput)?;
                let bucket = PathBuf::try_from(bucket)?;
                builtins::fs::mkdir(&bucket, MODE, true).await?;
                let target = PathBuf::try_from(&*target)?;
                builtins::fs::rename(&directory, &target).await?;
                true
            }
            Err(error) if *error.kind() == ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        let bytes = match fs::read(&row).await {
            Ok(bytes) => bytes,
            Err(error) if found && *error.kind() == ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let old = Row::decode(&bytes)?;
        let (key, size, contents) = (old.key(), old.size(), old.contents());
        let new =
            Row::new(destination, key, size, old.first(), old.last(), contents);
        let mut token = [0; TOKEN];
        builtins::clock::fill_random(&mut token).await?;
        let staged = target.staged(&Hex::of(&token))?;
        let file = File::create(&staged, true).await?;
        file.write_all(new.encode().as_slice()).await?;
        file.flush().await?;
        file.close().await?;
        builtins::fs::rename(&row, &moved).await?;
        builtins::fs::rename(&staged, &moved).await
    }
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use wasm_direct_core::{
        RuntimeBuilder, builtins, default::TryDefault, error::ErrorKind, fs,
        path::PathBuf,
    };

    use crate::{
        deleter::Deleter, filesystem::Filesystem, name::Name,
        object_path::ObjectPath, row::Row, row_path::RowPath, writer::Writer,
    };

    use super::Renamer;

    #[test]
    fn renamed_files() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.renames");
        let (renamer, writer) = (Renamer::new(root), Writer::new(root));
        let object = [1; 4_097];
        runtime.block_on(async {
            for (name, contents) in [
                ("lake", &b"abc"[..]),
                ("lake/orders", &b"de"[..]),
                ("lake/x/y", &b""[..]),
                ("manifest.json", &object[..]),
            ] {
                writer.write(name, contents).await.unwrap();
            }
            for (name, destination) in [
                ("lake", "downloads"),
                ("manifest.json", "downloads/installers.tsv"),
                ("downloads/orders", "downloads/orders"),
            ] {
                renamer.rename(name, destination).await.unwrap();
            }
            for (name, contents) in [
                ("downloads", &b"abc"[..]),
                ("downloads/orders", &b"de"[..]),
                ("downloads/x/y", &b""[..]),
                ("downloads/installers.tsv", &object[..]),
            ] {
                let read = Filesystem::new(root).read(name).await.unwrap();
                assert_eq!(read, contents);
            }
            for (name, destination, kind) in [
                ("lake", "a", ErrorKind::NotFound),
                ("manifest.json", "a", ErrorKind::NotFound),
                ("", "a", ErrorKind::InvalidInput),
                ("downloads", "", ErrorKind::InvalidInput),
                ("/a", "a", ErrorKind::InvalidInput),
            ] {
                let error = renamer.rename(name, destination).await.err();
                assert_eq!(error.map(|error| *error.kind()), Some(kind));
            }
            let name = Name::new("downloads/installers.tsv").unwrap();
            let row = RowPath::new(root, &name).unwrap().row().unwrap();
            let bytes = fs::read(&row).await.unwrap();
            let row = Row::decode(&bytes).unwrap();
            assert_eq!(row.name(), "downloads/installers.tsv");
            let object = ObjectPath::new(root, row.key()).unwrap();
            let object = object.object().unwrap();
            Deleter::new(root).delete("downloads").await.unwrap();
            builtins::fs::unlink(&object).await.unwrap();
            let parent = PathBuf::try_from(object.parent().unwrap()).unwrap();
            builtins::fs::rmdir(&parent).await.unwrap();
            for directory in ["/objects", "/table/u", "/table/8", "/table", ""]
            {
                let directory = PathBuf::try_from(format!("{root}{directory}"));
                builtins::fs::rmdir(&directory.unwrap()).await.unwrap();
            }
        });
    }
}
