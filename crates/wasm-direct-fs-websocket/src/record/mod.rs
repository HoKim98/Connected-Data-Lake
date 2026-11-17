//! One file or directory of the file command set over WebSocket: its metadata
//! and its name.

use alloc::vec::Vec;
use core::str;

use wasm_direct_core::{
    error::bail, fs::FileMetadata, result::Result, time::Duration,
};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
// 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
// 하며"
/// One file or directory of the file command set over WebSocket: the
/// `FileMetadata` the `statx` work of wasm-direct-core answers on every
/// platform (the mode with the kind of the file, the time of the last write
/// and the size) and its name, the data of the completion of a stat and, one
/// after another, of a listing.
///
/// A record holds the size, the seconds and the nanoseconds of the time of the
/// last write, the mode and the length of the name in little-endian order,
/// then the name: 26 bytes and the name.
pub struct Record<'a> {
    length: u16,
    metadata: FileMetadata,
    name: &'a str,
}

impl<'a> Record<'a> {
    /// Writes the record of `metadata` under `name`, empty in the completion
    /// of a stat; a name beyond the 16 bits of its length answers
    /// `InvalidInput`.
    pub fn new(metadata: FileMetadata, name: &'a str) -> Result<Self> {
        let Ok(length) = u16::try_from(name.len()) else {
            bail!(InvalidInput, "name of {} bytes", name.len());
        };
        Ok(Self {
            length,
            metadata,
            name,
        })
    }

    /// Reads the record at the head of `data` and answers it with the data
    /// after it; data shorter than the record or a name outside UTF-8 answers
    /// `InvalidData`.
    pub fn decode(data: &'a [u8]) -> Result<(Self, &'a [u8])> {
        let fields = data.split_first_chunk().and_then(|(size, rest)| {
            let (secs, rest) = rest.split_first_chunk()?;
            let (nsecs, rest) = rest.split_first_chunk()?;
            let (mode, rest) = rest.split_first_chunk()?;
            let (length, rest) = rest.split_first_chunk()?;
            let length = u16::from_le_bytes(*length);
            let (name, rest) = rest.split_at_checked(usize::from(length))?;
            let mtime = Duration::new_unchecked(
                i64::from_le_bytes(*secs),
                i32::from_le_bytes(*nsecs),
            );
            let metadata = FileMetadata {
                mode: u32::from_le_bytes(*mode),
                mtime,
                size: u64::from_le_bytes(*size),
            };
            Some((length, metadata, name, rest))
        });
        let Some((length, metadata, name, rest)) = fields else {
            bail!(InvalidData, "record in {} bytes", data.len());
        };
        let Ok(name) = str::from_utf8(name) else {
            bail!(InvalidData, "name outside UTF-8");
        };
        let record = Self {
            length,
            metadata,
            name,
        };
        Ok((record, rest))
    }

    /// Appends the record to `message`.
    pub fn encode(&self, message: &mut Vec<u8>) {
        let FileMetadata { mode, mtime, size } = self.metadata;
        message.extend_from_slice(&size.to_le_bytes());
        message.extend_from_slice(&mtime.secs.to_le_bytes());
        message.extend_from_slice(&mtime.nsecs.to_le_bytes());
        message.extend_from_slice(&mode.to_le_bytes());
        message.extend_from_slice(&self.length.to_le_bytes());
        message.extend_from_slice(self.name.as_bytes());
    }

    /// The metadata of the file or the directory.
    pub const fn metadata(&self) -> FileMetadata {
        self.metadata
    }

    /// The name of the file or the directory.
    pub const fn name(&self) -> &'a str {
        self.name
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::{
        error::ErrorKind, fs::FileMetadata, time::Duration,
    };

    use super::Record;

    /// The metadata of a directory, a file and a symbolic link.
    const METADATA: [FileMetadata; 3] = [
        FileMetadata {
            mode: 0o4_0755,
            mtime: Duration::new_unchecked(1_794_886_161, 589_000_000),
            size: 4096,
        },
        FileMetadata {
            mode: 0o10_0644,
            mtime: Duration::new_unchecked(-11_644_473_600, 0),
            size: u64::MAX,
        },
        FileMetadata {
            mode: 0o12_0777,
            mtime: Duration::UNIX_EPOCH,
            size: 0,
        },
    ];

    /// A listing of records reads back record by record to the same metadata
    /// and names, the stat record with its empty name among them.
    #[test]
    fn listings() {
        let names = ["Program Files", "데이터.parquet", ""];
        let mut message = Vec::new();
        for (metadata, name) in METADATA.into_iter().zip(names) {
            Record::new(metadata, name).unwrap().encode(&mut message);
        }
        let sizes: usize = names.iter().map(|name| 26 + name.len()).sum();
        assert_eq!(message.len(), sizes);
        assert_eq!(message[..8], 4096_u64.to_le_bytes());
        assert_eq!(message[24..26], 13_u16.to_le_bytes());
        let mut data = &message[..];
        for (metadata, name) in METADATA.into_iter().zip(names) {
            let (record, rest) = Record::decode(data).unwrap();
            let read = record.metadata();
            assert_eq!(
                (read.mode, read.mtime, read.size, record.name()),
                (metadata.mode, metadata.mtime, metadata.size, name),
            );
            data = rest;
        }
        assert!(data.is_empty());
    }

    /// A name beyond 65,535 bytes answers `InvalidInput`, a name of exactly
    /// 65,535 bytes stands, and data shorter than its record or a name outside
    /// UTF-8 answers `InvalidData`.
    #[test]
    fn records_out_of_form() {
        let long = "a".repeat(usize::from(u16::MAX));
        assert!(Record::new(METADATA[0], &long).is_ok());
        let longer = "a".repeat(usize::from(u16::MAX) + 1);
        let fault = Record::new(METADATA[0], &longer).err().unwrap();
        assert_eq!(*fault.kind(), ErrorKind::InvalidInput);

        let mut message = Vec::new();
        Record::new(METADATA[1], "ab").unwrap().encode(&mut message);
        let mut foreign = message.clone();
        foreign[26] = 0xff;
        for data in [&message[..27], &message[..25], &[][..], &foreign] {
            let fault = Record::decode(data).err().unwrap();
            assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        }
    }
}
