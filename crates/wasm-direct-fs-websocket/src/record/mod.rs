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
/// and the size), the owner the volume holds for it and its name, the data of
/// the completion of a stat and, one after another, of a listing. The owner
/// holds the user in its high half and the group in its low half, `u32::MAX`
/// in both for a volume that names no owner, so the drive gives the entry to
/// the user who asks.
///
/// A record holds the size, the seconds and the nanoseconds of the time of the
/// last write, the mode, the owner and the length of the name in little-endian
/// order, then the name: 34 bytes and the name.
pub struct Record<'a> {
    length: u16,
    metadata: FileMetadata,
    name: &'a str,
    owner: u64,
}

impl<'a> Record<'a> {
    /// Writes the record of `metadata` and `owner` under `name`, empty in the
    /// completion of a stat; a name beyond the 16 bits of its length answers
    /// `InvalidInput`.
    pub fn new(
        metadata: FileMetadata,
        owner: u64,
        name: &'a str,
    ) -> Result<Self> {
        let Ok(length) = u16::try_from(name.len()) else {
            bail!(InvalidInput, "name of {} bytes", name.len());
        };
        Ok(Self {
            length,
            metadata,
            name,
            owner,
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
            let (owner, rest) = rest.split_first_chunk()?;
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
            let owner = u64::from_le_bytes(*owner);
            Some((length, metadata, name, owner, rest))
        });
        let Some((length, metadata, name, owner, rest)) = fields else {
            bail!(InvalidData, "record in {} bytes", data.len());
        };
        let Ok(name) = str::from_utf8(name) else {
            bail!(InvalidData, "name outside UTF-8");
        };
        let record = Self {
            length,
            metadata,
            name,
            owner,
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
        message.extend_from_slice(&self.owner.to_le_bytes());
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

    /// The owner of the file or the directory: the user in the high half and
    /// the group in the low half.
    pub const fn owner(&self) -> u64 {
        self.owner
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

    /// The owners of the directory, the file and the symbolic link: root, a
    /// user in a group of its own and a volume that names no owner.
    const OWNERS: [u64; 3] = [0, 1000 << 32 | 1000, u64::MAX];

    /// A listing of records reads back record by record to the same metadata,
    /// owners and names, the stat record with its empty name among them.
    #[test]
    fn listings() {
        let names = ["Program Files", "데이터.parquet", ""];
        let entries = METADATA.into_iter().zip(OWNERS).zip(names);
        let mut message = Vec::new();
        for ((metadata, owner), name) in entries.clone() {
            let record = Record::new(metadata, owner, name).unwrap();
            record.encode(&mut message);
        }
        let sizes: usize = names.iter().map(|name| 34 + name.len()).sum();
        assert_eq!(message.len(), sizes);
        assert_eq!(message[..8], 4096_u64.to_le_bytes());
        assert_eq!(message[24..32], 0_u64.to_le_bytes());
        assert_eq!(message[32..34], 13_u16.to_le_bytes());
        let mut data = &message[..];
        for ((metadata, owner), name) in entries {
            let (record, rest) = Record::decode(data).unwrap();
            let read = record.metadata();
            assert_eq!(
                (read.mode, read.mtime, read.size),
                (metadata.mode, metadata.mtime, metadata.size),
            );
            assert_eq!((record.owner(), record.name()), (owner, name));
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
        assert!(Record::new(METADATA[0], OWNERS[0], &long).is_ok());
        let longer = "a".repeat(usize::from(u16::MAX) + 1);
        let fault = Record::new(METADATA[0], OWNERS[0], &longer).err().unwrap();
        assert_eq!(*fault.kind(), ErrorKind::InvalidInput);

        let mut message = Vec::new();
        let record = Record::new(METADATA[1], OWNERS[1], "ab").unwrap();
        record.encode(&mut message);
        let mut foreign = message.clone();
        foreign[34] = 0xff;
        for data in [&message[..35], &message[..33], &[][..], &foreign] {
            let fault = Record::decode(data).err().unwrap();
            assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        }
    }
}
