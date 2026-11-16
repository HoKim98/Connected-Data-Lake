//! The Metadata command of the file store of a root on wasm-direct-core eDMA.

use alloc::string::String;

use wasm_direct_core::{fs, result::Result};

use crate::{name::Name, row::Row, row_path::RowPath};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The row of a file but the contents: the object key of the contents, the
/// count of bytes of the contents, and the first and the last write instants.
pub struct Stat {
    first: i64,
    key: String,
    last: i64,
    size: u64,
}

impl Stat {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Answers the row of the file `name` in the root directory `root`
    /// through a single eDMA read of the row file, with zero bytes of the
    /// contents.
    pub async fn of(root: &str, name: &str) -> Result<Self> {
        let row = RowPath::new(root, &Name::new(name)?)?.row()?;
        let bytes = fs::read(&row).await?;
        let row = Row::decode(&bytes)?;
        Ok(Self {
            first: row.first(),
            key: row.key().into(),
            last: row.last(),
            size: row.size(),
        })
    }

    /// Answers the first write instant in milliseconds from the start of 1970
    /// in Coordinated Universal Time.
    pub fn first(&self) -> i64 {
        self.first
    }

    /// Answers the object key of the contents.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Answers the last write instant in milliseconds from the start of 1970
    /// in Coordinated Universal Time.
    pub fn last(&self) -> i64 {
        self.last
    }

    /// Answers the count of bytes of the contents.
    pub fn size(&self) -> u64 {
        self.size
    }
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::fs, default::TryDefault, error::ErrorKind,
        path::PathBuf,
    };

    use crate::{name::Name, row::Row, row_path::RowPath, writer::Writer};

    use super::Stat;

    #[test]
    fn rows_of_files() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/.stats");
        runtime.block_on(async {
            let bytes = Writer::new(root).write("a", b"abc").await.unwrap();
            let row = Row::decode(&bytes).unwrap();
            let stat = Stat::of(root, "a").await.unwrap();
            assert_eq!((stat.key(), stat.size()), (row.key(), row.size()));
            assert_eq!((stat.first(), stat.last()), (row.first(), row.last()));
            for (name, kind) in [
                ("b", ErrorKind::NotFound),
                ("/a", ErrorKind::InvalidInput),
                ("", ErrorKind::InvalidInput),
            ] {
                let stat = Stat::of(root, name).await;
                assert_eq!(stat.err().map(|error| *error.kind()), Some(kind));
            }
            let path = RowPath::new(root, &Name::new("a").unwrap()).unwrap();
            let path = path.row().unwrap();
            fs::unlink(&path).await.unwrap();
            let parent = PathBuf::try_from(path.parent().unwrap());
            fs::rmdir(&parent.unwrap()).await.unwrap();
            for directory in ["/table", ""] {
                let directory = PathBuf::try_from(format!("{root}{directory}"));
                fs::rmdir(&directory.unwrap()).await.unwrap();
            }
        });
    }
}
