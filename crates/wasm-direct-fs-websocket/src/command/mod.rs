//! One command of the file command set over WebSocket.

mod consts;

use alloc::vec::Vec;
use core::str;

use wasm_direct_core::{
    error::bail,
    primitive::SplitPrimitive,
    result::Result,
    sys::device::nvme::squeue::{Entry, NvmeCommandOpcode},
    zerocopy::{FromBytes, IntoBytes},
};

use self::consts::{
    CREATE, DIRECTORY, LINK, MODE, NODE, OWNER, READLINK, RENAME, RESIZE,
    STATFS, SYMLINK, TIMES,
};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘
// 작동되는지 검증해야 하며"
/// One command of the file command set over WebSocket: the NVMe submission
/// queue entry of wasm-direct-core and the bytes that follow it in one binary
/// message, the path of the command and then its data (the bytes of a write,
/// the target path of a rename).
///
/// The entry keeps the dwords of the NVM command set as `build_io_entry` of
/// wasm-direct-core writes them: the byte offset in Command Dwords 10 and 11
/// where a read or a write names its starting block, the byte count of a read
/// in Command Dword 12 where it names its block count, and the length of the
/// path in Command Dword 13.
pub struct Command<'a> {
    entry: Entry,
    path: &'a str,
    data: &'a [u8],
}

impl<'a> Command<'a> {
    /// Creates an empty file of the mode of the length at the path, owned by
    /// the user of the high half and the group of the low half of the offset.
    pub const CREATE: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(CREATE);
    /// Creates a directory of the mode of the length at the path, owned by
    /// the user and the group of the halves of the offset.
    pub const DIRECTORY: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(DIRECTORY);
    /// Moves the writes of the file at the path to its storage, the NVMe Flush.
    pub const FLUSH: NvmeCommandOpcode = NvmeCommandOpcode::Flush;
    /// Gives the file at the path the second name of the target path of the
    /// data.
    pub const LINK: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(LINK);
    /// Answers the entries of the directory at the path, the NVMe KV List.
    pub const LIST: NvmeCommandOpcode = NvmeCommandOpcode::KVList;
    /// Sets the rights of the file or the directory at the path itself to the
    /// mode of the length for the user of the high half of the offset, the
    /// owner of the entry or the superuser, as chmod(2) lets them.
    pub const MODE: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(MODE);
    /// Makes the special file of the mode of the length at the path, a FIFO
    /// or a socket, owned by the user and the group of the halves of the
    /// offset.
    pub const NODE: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(NODE);
    /// Gives the file or the directory at the path itself the user of the
    /// high half and the group of the low half of the offset, a half of
    /// `u32::MAX` leaving its own as it stands, for the user of the length,
    /// the owner of the entry or the superuser, as chown(2) lets them.
    pub const OWNER: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(OWNER);
    /// Answers the bytes of the file at the path from the offset on, up to the
    /// length, the NVMe Read.
    pub const READ: NvmeCommandOpcode = NvmeCommandOpcode::Read;
    /// Answers the target of the symbolic link at the path.
    pub const READLINK: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(READLINK);
    /// Removes the file or the empty directory at the path, the NVMe KV
    /// Delete.
    pub const REMOVE: NvmeCommandOpcode = NvmeCommandOpcode::KVDelete;
    /// Moves the file or the directory at the path to the target path of the
    /// data.
    pub const RENAME: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(RENAME);
    /// Sets the size of the file at the path to the offset.
    pub const RESIZE: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(RESIZE);
    /// Answers the kind, the size and the times of the file or the directory
    /// at the path, the NVMe KV Exist.
    pub const STAT: NvmeCommandOpcode = NvmeCommandOpcode::KVExist;
    /// Answers the filesystem allocation units and inode counts of the path.
    pub const STATFS: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(STATFS);
    /// Makes a symbolic link at the path to the target of the data, owned by
    /// the user and the group of the halves of the offset.
    pub const SYMLINK: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(SYMLINK);
    /// Sets the modification time of the file or the directory at the path
    /// to the seconds of the offset and the nanoseconds of the length.
    pub const TIMES: NvmeCommandOpcode =
        NvmeCommandOpcode::from_bits_retain(TIMES);
    /// Writes the data into the file at the path from the offset on, the NVMe
    /// Write.
    pub const WRITE: NvmeCommandOpcode = NvmeCommandOpcode::Write;

    /// Writes the command `opcode` under the identifier `cid` on `path`, at
    /// `offset` for `length` bytes, with `data` after the path; a path beyond
    /// the 32 bits of Command Dword 13 answers `InvalidInput`.
    pub fn new(
        opcode: NvmeCommandOpcode,
        cid: u16,
        path: &'a str,
        offset: u64,
        length: u32,
        data: &'a [u8],
    ) -> Result<Self> {
        let Ok(bytes) = u32::try_from(path.len()) else {
            bail!(InvalidInput, "path of {} bytes", path.len());
        };
        let entry = Entry {
            opcode,
            cid,
            cdw10: offset.low_half(),
            cdw11: offset.high_half(),
            cdw12: length,
            cdw13: bytes,
            ..Entry::default()
        };
        Ok(Self { entry, path, data })
    }

    /// Reads the command of one binary message; a message shorter than the
    /// entry, a path past the end of the message or a path outside UTF-8
    /// answers `InvalidData`.
    pub fn decode(message: &'a [u8]) -> Result<Self> {
        let Ok((entry, rest)) = Entry::read_from_prefix(message) else {
            bail!(InvalidData, "command of {} bytes", message.len());
        };
        let Some((path, data)) = usize::try_from(entry.cdw13)
            .ok()
            .and_then(|bytes| rest.split_at_checked(bytes))
        else {
            bail!(
                InvalidData,
                "path of {} bytes past the command",
                entry.cdw13
            );
        };
        let Ok(path) = str::from_utf8(path) else {
            bail!(InvalidData, "path outside UTF-8");
        };
        Ok(Self { entry, path, data })
    }

    /// Appends the binary message of the command to `message`: the entry, the
    /// path and the data.
    pub fn encode(&self, message: &mut Vec<u8>) {
        message.extend_from_slice(self.entry.as_bytes());
        message.extend_from_slice(self.path.as_bytes());
        message.extend_from_slice(self.data);
    }

    /// The identifier of the command, which its completion answers.
    pub const fn cid(&self) -> u16 {
        self.entry.cid
    }

    /// The data after the path.
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The byte count of a read.
    pub const fn length(&self) -> u32 {
        self.entry.cdw12
    }

    /// The byte offset of a read or a write, the size of a resize.
    pub fn offset(&self) -> u64 {
        u64::from_halves(self.entry.cdw11, self.entry.cdw10)
    }

    /// The opcode of the command.
    pub const fn opcode(&self) -> NvmeCommandOpcode {
        self.entry.opcode
    }

    /// The path of the command.
    pub const fn path(&self) -> &'a str {
        self.path
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::{
        error::ErrorKind, sys::device::nvme::squeue::NvmeCommandOpcode,
    };

    use super::Command;

    /// A read and a write take the entry of 64 bytes with the offset across
    /// Command Dwords 10 and 11, the length in Command Dword 12 and the path
    /// length in Command Dword 13, and read back to the same command.
    #[test]
    fn messages_of_commands() {
        let offset = 0x0001_0002_0003_0004;
        let read = Command::new(
            Command::READ,
            0xbeef,
            "C:/Data/a.bin",
            offset,
            4096,
            &[],
        )
        .unwrap();
        let mut message = Vec::new();
        read.encode(&mut message);
        assert_eq!(message.len(), 64 + 13);
        assert_eq!(message[0], NvmeCommandOpcode::Read.bits());
        assert_eq!(message[2..4], 0xbeef_u16.to_le_bytes());
        assert_eq!(message[40..48], offset.to_le_bytes());
        assert_eq!(message[48..52], 4096_u32.to_le_bytes());
        assert_eq!(message[52..56], 13_u32.to_le_bytes());
        assert_eq!(&message[64..], b"C:/Data/a.bin");
        let decoded = Command::decode(&message).unwrap();
        assert_eq!(decoded.opcode(), Command::READ);
        assert_eq!(decoded.cid(), 0xbeef);
        assert_eq!(decoded.offset(), offset);
        assert_eq!(decoded.length(), 4096);
        assert_eq!(decoded.path(), "C:/Data/a.bin");
        assert!(decoded.data().is_empty());

        let bytes = [7; 300];
        let write =
            Command::new(Command::WRITE, 1, "/run/데이터", u64::MAX, 0, &bytes)
                .unwrap();
        message.clear();
        write.encode(&mut message);
        let decoded = Command::decode(&message).unwrap();
        assert_eq!(decoded.opcode(), Command::WRITE);
        assert_eq!(decoded.offset(), u64::MAX);
        assert_eq!(decoded.path(), "/run/데이터");
        assert_eq!(decoded.data(), bytes);

        let root = Command::new(Command::LIST, 2, "", 0, 0, &[]).unwrap();
        message.clear();
        root.encode(&mut message);
        assert_eq!(message.len(), 64);
        assert_eq!(Command::decode(&message).unwrap().path(), "");
    }

    /// A message shorter than the entry, a path past its end and a path
    /// outside UTF-8 answer `InvalidData`.
    #[test]
    fn messages_out_of_form() {
        let mut message = Vec::new();
        Command::new(Command::RENAME, 3, "a", 0, 0, b"b")
            .unwrap()
            .encode(&mut message);
        let mut past = message.clone();
        past[52] = 3;
        let mut foreign = message.clone();
        foreign[64] = 0xff;
        for message in [&message[..63], &[][..], &past, &foreign] {
            let fault = Command::decode(message).err().unwrap();
            assert_eq!(*fault.kind(), ErrorKind::InvalidData);
        }
        let decoded = Command::decode(&message).unwrap();
        assert_eq!((decoded.path(), decoded.data()), ("a", &b"b"[..]));
    }

    /// The seventeen commands take seventeen opcodes, the eleven of their own
    /// above `CustomCommandBase` with the data of the host.
    #[test]
    fn opcodes() {
        let opcodes = [
            Command::CREATE,
            Command::DIRECTORY,
            Command::FLUSH,
            Command::LINK,
            Command::LIST,
            Command::MODE,
            Command::NODE,
            Command::OWNER,
            Command::READ,
            Command::READLINK,
            Command::REMOVE,
            Command::RENAME,
            Command::RESIZE,
            Command::STAT,
            Command::SYMLINK,
            Command::TIMES,
            Command::WRITE,
        ];
        for (at, opcode) in opcodes.iter().enumerate() {
            assert!(!opcodes[at + 1..].contains(opcode), "{opcode:?}");
        }
        for opcode in [
            Command::CREATE,
            Command::DIRECTORY,
            Command::LINK,
            Command::MODE,
            Command::NODE,
            Command::OWNER,
            Command::READLINK,
            Command::RENAME,
            Command::RESIZE,
            Command::SYMLINK,
            Command::TIMES,
        ] {
            assert!(opcode > NvmeCommandOpcode::CustomCommandBase);
            assert_eq!(opcode.bits() & 0b11, 0b01);
        }
    }
}
