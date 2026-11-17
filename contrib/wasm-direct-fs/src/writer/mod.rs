//! The Write command of the file store of a root on wasm-direct-core eDMA.

mod consts;

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins,
    digest::{SHA256, digest},
    error::ErrorKind,
    fs::{self, File},
    path::Path,
    primitive::U64Primitive,
    result::Result,
};

use crate::{
    hex::Hex, name::Name, object_path::ObjectPath, row::Row, row_path::RowPath,
};

use self::consts::{CARRIED_LIMIT, TOKEN};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The Write command of the file store of a root: each write forms a group
/// commit of a single file under a batch token drawn from the random source
/// of the node.
#[derive(Copy, Clone)]
pub struct Writer<'a> {
    root: &'a str,
}

impl<'a> Writer<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Takes the Write command of the file store of the root directory
    /// `root`.
    pub fn new(root: &'a str) -> Self {
        Self { root }
    }

    /// Writes `contents` as the file `name` and answers the row file of the
    /// file. Contents up to the Carried Contents Limit land in the row, and
    /// larger contents land in the object of the object key first. The row
    /// keeps the first write instant of the standing row, and the last write
    /// instant takes the start of the command.
    pub async fn write(&self, name: &str, contents: &[u8]) -> Result<Vec<u8>> {
        let path = RowPath::new(self.root, &Name::new(name)?)?;
        let row = path.row()?;
        let last = builtins::clock::wall_clock_now().await?.as_millisecond();
        let first = match fs::read(&row).await {
            Ok(bytes) => Row::decode(&bytes)?.first(),
            Err(error) if *error.kind() == ErrorKind::NotFound => last,
            Err(error) => return Err(error),
        };
        let mut token = [0; TOKEN];
        builtins::clock::fill_random(&mut token).await?;
        let token = Hex::of(&token);
        let key = Hex::of(digest(&SHA256, contents).as_ref());
        let size = contents.len().to_u64();
        let carried = (size <= CARRIED_LIMIT).then_some(contents);
        if carried.is_none() {
            let object = ObjectPath::new(self.root, &key)?;
            publish(&object.staged(&token)?, contents, &object.object()?)
                .await?;
        }
        let bytes = Row::new(name, &key, size, first, last, carried).encode();
        publish(&path.staged(&token)?, &bytes, &row).await?;
        Ok(bytes)
    }
}

/// Writes `bytes` to the staged file `staged`, makes the file durable, and
/// publishes it under `published` with a single rename.
async fn publish(staged: &Path, bytes: &[u8], published: &Path) -> Result<()> {
    let file = File::create(staged, true).await?;
    file.write_all(bytes).await?;
    file.flush().await?;
    file.close().await?;
    builtins::fs::rename(staged, published).await
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, path::PathBuf,
    };

    use crate::{
        filesystem::Filesystem, name::Name, object_path::ObjectPath, row::Row,
        row_path::RowPath,
    };

    use super::Writer;

    #[test]
    fn written_files() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.writes");
        let (store, writer) = (Filesystem::new(root), Writer::new(root));
        let object = [1; 4_097];
        runtime.block_on(async {
            let bytes = writer.write("a", b"").await.unwrap();
            let row = Row::decode(&bytes).unwrap();
            let key =
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
            let empty = Some(&b""[..]);
            assert_eq!((row.key(), row.size(), row.contents()), (key, 0, empty));
            let first = row.first();
            let bytes = writer.write("a", b"abc").await.unwrap();
            let row = Row::decode(&bytes).unwrap();
            assert_eq!((row.first(), row.contents()), (first, Some(&b"abc"[..])));
            assert!(row.last() >= first);
            let bytes = writer.write("b", &object).await.unwrap();
            let key = Row::decode(&bytes).unwrap().key();
            assert_eq!(store.read("a").await.unwrap(), b"abc");
            assert_eq!(store.read("b").await.unwrap(), object);
            assert!(writer.write("/b", b"").await.is_err());
            let object = ObjectPath::new(root, key).unwrap();
            let rows = ["a", "b"].map(|name| {
                let path = RowPath::new(root, &Name::new(name).unwrap());
                path.unwrap().row().unwrap()
            });
            for path in [object.object().unwrap()].into_iter().chain(rows) {
                fs::unlink(&path).await.unwrap();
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
