//! The row path of a name in the table area.

mod consts;

use alloc::{format, string::String};
use core::ops::Deref;

use wasm_direct_core::{error::ErrorKind, path::PathBuf, result::Result};

use crate::{bucket::Bucket, name::Name};

use self::consts::{DOT, RESERVED, SEPARATOR, STAGED, SUFFIX, TABLE};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The table directory of a name: the root directory, the table area
/// directory, then the bucket directory and the segment directory of each
/// segment of the name.
pub struct RowPath {
    bucket: Option<usize>,
    directory: String,
}

impl RowPath {
    /// Answers the row path of `name` in the root at `root`, and an invalid
    /// input for a segment holding a byte that the volume reads as path
    /// syntax.
    pub fn new(root: &str, name: &Name<'_>) -> Result<Self> {
        let mut directory = format!("{root}{SEPARATOR}{TABLE}");
        let mut bucket = None;
        for segment in name.segments() {
            if segment.contains(RESERVED) {
                return Err(ErrorKind::InvalidInput.into());
            }
            directory.push(SEPARATOR);
            directory.push_str(&Bucket::of(segment));
            bucket = Some(directory.len());
            directory.push(SEPARATOR);
            directory.push_str(segment);
        }
        Ok(Self { bucket, directory })
    }

    /// Answers the row file: the last segment, followed by the Parquet
    /// suffix, in the bucket directory of that segment. The top directory
    /// holds no row file and answers an invalid input.
    pub fn row(&self) -> Result<PathBuf> {
        self.bucket.ok_or(ErrorKind::InvalidInput)?;
        PathBuf::try_from(format!("{}{SUFFIX}", self.directory))
    }

    /// Answers the staged row file of the batch `token`: the dot, the batch
    /// token and the staged suffix, in the bucket directory of the last
    /// segment. The top directory answers an invalid input.
    pub fn staged(&self, token: &str) -> Result<PathBuf> {
        let bucket = self.bucket.ok_or(ErrorKind::InvalidInput)?;
        let bucket = &self.directory[..bucket];
        PathBuf::try_from(format!("{bucket}{SEPARATOR}{DOT}{token}{STAGED}"))
    }
}

impl Deref for RowPath {
    type Target = str;

    fn deref(&self) -> &str {
        &self.directory
    }
}

#[cfg(test)]
mod cases {
    use crate::name::Name;

    use super::RowPath;

    #[test]
    fn top_directory() {
        let path = RowPath::new("/r", &Name::new("").unwrap()).unwrap();
        assert_eq!(&*path, "/r/table");
        assert!(path.row().is_err());
        assert!(path.staged("0a").is_err());
    }

    #[test]
    fn row_files() {
        for (name, row) in [
            ("manifest.json", "/r/table/8/manifest.json.parquet"),
            ("lake/orders", "/r/table/u/lake/c/orders.parquet"),
            (
                "downloads/installers.tsv",
                "/r/table/u/downloads/b/installers.tsv.parquet",
            ),
        ] {
            let path = RowPath::new("/r", &Name::new(name).unwrap());
            let path = path.unwrap().row().unwrap();
            let path: &str = &path;
            assert_eq!(path, row);
        }
    }

    #[test]
    fn staged_row_file() {
        let name = Name::new("lake/orders").unwrap();
        let path = RowPath::new("/r", &name).unwrap();
        assert_eq!(&*path, "/r/table/u/lake/c/orders");
        let staged: &str = &path.staged("0a").unwrap();
        assert_eq!(staged, "/r/table/u/lake/c/.0a.tmp");
    }

    #[test]
    fn path_syntax_of_the_volume() {
        let name = Name::new("a\\..\\..\\b").unwrap();
        let reserved = cfg_select! {
            windows => true,
            _ => false,
        };
        assert_eq!(RowPath::new("/r", &name).is_err(), reserved);
    }
}
