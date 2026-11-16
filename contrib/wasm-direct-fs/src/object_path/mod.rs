//! The object path of an object key in the object area.

mod consts;

use alloc::{format, string::String};
use core::ops::Deref;

use wasm_direct_core::{error::ErrorKind, path::PathBuf, result::Result};

use self::consts::{DIGITS, DOT, OBJECTS, SEPARATOR, SHARD, STAGED};

// 교시: "wasm-direct-fs 도 원칙을 준수하도록 처음부터 다시 구현해라."
/// The shard directory of an object key: the root directory, the object area
/// directory, then the first two digits of the key.
pub struct ObjectPath<'a> {
    directory: String,
    key: &'a str,
}

impl<'a> ObjectPath<'a> {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Answers the object path of `key` in the root at `root`, and an invalid
    /// input for a key outside the 64 lowercase hexadecimal digits.
    pub fn new(root: &str, key: &'a str) -> Result<Self> {
        let digits = key.len() == DIGITS
            && key.bytes().all(|byte| {
                byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
            });
        let shard = key.get(..SHARD).filter(|_| digits);
        let shard = shard.ok_or(ErrorKind::InvalidInput)?;
        let directory = format!("{root}{SEPARATOR}{OBJECTS}{SEPARATOR}{shard}");
        Ok(Self { directory, key })
    }

    /// Answers the object file: the 64 digits of the key in the shard
    /// directory.
    pub fn object(&self) -> Result<PathBuf> {
        PathBuf::try_from(format!("{}{SEPARATOR}{}", self.directory, self.key))
    }

    /// Answers the staged object file of the batch `token`: the dot, the batch
    /// token and the staged suffix, in the shard directory.
    pub fn staged(&self, token: &str) -> Result<PathBuf> {
        let directory = &self.directory;
        PathBuf::try_from(format!("{directory}{SEPARATOR}{DOT}{token}{STAGED}"))
    }
}

impl Deref for ObjectPath<'_> {
    type Target = str;

    fn deref(&self) -> &str {
        &self.directory
    }
}

#[cfg(test)]
mod cases {
    use alloc::format;

    use super::ObjectPath;

    #[test]
    fn object_files() {
        let key =
            "ee14e2d60ee67334ac77df1e05ae38b52300aca9a6e65632df9defe72b5fd0b6";
        let path = ObjectPath::new("/r", key).unwrap();
        assert_eq!(&*path, "/r/objects/ee");
        let object: &str = &path.object().unwrap();
        assert_eq!(object, format!("/r/objects/ee/{key}"));
        let staged: &str = &path.staged("0a1o2").unwrap();
        assert_eq!(staged, "/r/objects/ee/.0a1o2.tmp");
    }

    #[test]
    fn keys_outside_the_defined_digits() {
        let key = "0a".repeat(32);
        for key in [
            "",
            &key[1..],
            &key.to_uppercase(),
            &format!("{}/b", &key[2..]),
            &format!("{}..", &key[2..]),
            &format!("{key}0"),
        ] {
            assert!(ObjectPath::new("/r", key).is_err());
        }
    }
}
