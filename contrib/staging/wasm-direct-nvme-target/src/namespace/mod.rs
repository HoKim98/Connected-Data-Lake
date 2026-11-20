//! The namespace of an NVMe target on a file or a block device.

mod consts;

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins,
    error::bail,
    fd::{AsRawFd, OwnedFd},
    fs::FileOptions,
    path::Path,
    primitive::{SplitPrimitive, U64Primitive, UnsignedPrimitive},
    result::Result,
    sys::device::nvme::{
        cqueue::Entry as Completion,
        squeue::{Entry, NvmeCommandOpcode},
    },
};

use self::consts::{
    BLOCKS, CAPACITY_AT, CNS, DATA_SIZE_AT, FORMAT_AT, GUID_AT, IDENTIFY,
    INTERNAL, INVALID_FIELD, INVALID_OPCODE, LENGTH, NAMESPACE, RANGE, SHIFT,
    SIZE_AT, SUCCESS, USED_AT,
};

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "데몬셋 배포 환경에서는 비어있는 디스크에 대한
// NVMe-over-WebSocket 검증을 수행해야 한다" and "모든 I/O 와 프로세스 작업은
// 오직 eDMA 를 통해서만 가능하고, 예외는 없다."
/// The namespace of an NVMe target on a file or a block device: it answers
/// each command of the NVM Command Set that reaches it, entry and in-capsule
/// data, with its completion entry, the way the namespace of an NVMe
/// controller answers the entries of its submission queues, each through one
/// eDMA work of wasm-direct-core. The entry keeps the dwords as
/// `build_io_entry` of wasm-direct-core writes them: the Starting LBA in
/// Command Dwords 10 and 11 and the 0's based Number of Logical Blocks in
/// Command Dword 12. A Read appends its blocks straight after the bytes the
/// caller already holds, so its bytes take one eDMA read and zero copies
/// here, and a Write hands its in-capsule data to one eDMA write. It holds no
/// task, timer or poll, so a namespace at rest spends zero CPU.
///
/// Each logical block holds 4096 bytes, the page the block layer of a kernel
/// moves, and the Identify Namespace data structure names the 128 bits of the
/// identity of the namespace as its NGUID.
pub struct Namespace {
    device: OwnedFd,
    blocks: u64,
    id: u128,
}

impl Namespace {
    /// Opens the file or the block device at `path` through the eDMA open
    /// for reads and writes as a namespace of the whole logical blocks that
    /// `bytes` holds, named by `id`; a size under one logical block answers
    /// `InvalidInput`.
    pub async fn open(path: &Path, bytes: u64, id: u128) -> Result<Self> {
        let blocks = bytes >> SHIFT;
        if blocks == 0 {
            bail!(InvalidInput, "a namespace of {bytes} bytes");
        }
        let options = FileOptions::default().read_write();
        let device = builtins::fs::open_file(path, options).await?;
        Ok(Self { device, blocks, id })
    }

    /// Answers the command `entry` with its in-capsule data `data` and
    /// returns its completion entry under the identifier of the command,
    /// appending the bytes a Read or an Identify answers to `read`: a Read
    /// and a Write of a range inside the namespace move its blocks through
    /// one eDMA read or write, a Flush moves the writes of the device to its
    /// storage through the eDMA fsync, and an Identify of CNS 00h answers
    /// the Identify Namespace data structure. A range past the last logical
    /// block answers LBA Out of Range, a Write whose data differs from its
    /// blocks Data SGL Length Invalid, an Identify of another structure
    /// Invalid Field in Command, any other opcode Invalid Command Opcode, and
    /// a work that answers an error Internal Error with one warn line; every
    /// status besides success leaves `read` as it stood.
    pub async fn answer(
        &self,
        entry: &Entry,
        data: &[u8],
        read: &mut Vec<u8>,
    ) -> Completion {
        let start = read.len();
        let status = self.work(entry, data, read).await;
        if status != SUCCESS {
            read.truncate(start);
        }
        Completion {
            cid: entry.cid,
            status,
            ..Completion::default()
        }
    }

    /// Closes the device through the eDMA close.
    pub async fn close(self) -> Result<()> {
        self.device.close().await
    }

    /// Runs the work of `entry` with `data`, appending to `read`, and
    /// answers its Status Field.
    async fn work(
        &self,
        entry: &Entry,
        data: &[u8],
        read: &mut Vec<u8>,
    ) -> u16 {
        let fd = self.device.as_raw_fd();
        let done = match entry.opcode {
            NvmeCommandOpcode::AdminIdentify => {
                return self.identify(entry, read);
            }
            NvmeCommandOpcode::Flush => builtins::fs::fsync(fd).await,
            NvmeCommandOpcode::Read => {
                let Some((offset, bytes)) = self.range(entry) else {
                    return RANGE;
                };
                let offset = offset.to_signed();
                builtins::pipe::pread(fd, offset, read, bytes, false)
                    .await
                    .and_then(|count| Self::whole(count, bytes))
            }
            NvmeCommandOpcode::Write => {
                let Some((offset, bytes)) = self.range(entry) else {
                    return RANGE;
                };
                if data.len().to_u64() != bytes {
                    return LENGTH;
                }
                let offset = offset.to_signed();
                builtins::pipe::pwrite(data, fd, offset, bytes, false)
                    .await
                    .and_then(|count| Self::whole(count, bytes))
            }
            _ => return INVALID_OPCODE,
        };
        match done {
            Ok(()) => SUCCESS,
            Err(error) => {
                ::wasm_direct_core::tracing::warn!(
                    "failed to answer a command of opcode {:?}: {error}",
                    entry.opcode
                );
                INTERNAL
            }
        }
    }

    /// The byte offset and the byte count of the blocks `entry` names, when
    /// every one of them stands inside the namespace.
    fn range(&self, entry: &Entry) -> Option<(u64, u64)> {
        let first = u64::from_halves(entry.cdw11, entry.cdw10);
        let count = u64::from(entry.cdw12 & BLOCKS) + 1;
        let end = first.checked_add(count)?;
        (end <= self.blocks).then_some((first << SHIFT, count << SHIFT))
    }

    /// Answers the eDMA work that moved `count` of `bytes` bytes, the whole
    /// of them or `UnexpectedEof`.
    fn whole(count: u64, bytes: u64) -> Result<()> {
        if count != bytes {
            bail!(UnexpectedEof, "{count} of {bytes} bytes moved");
        }
        Ok(())
    }

    /// Appends the Identify Namespace data structure to `read` for an
    /// Identify of CNS 00h, its size, capacity and use the count of its
    /// blocks, its NGUID the identity of the namespace and its one LBA
    /// Format of 4096 bytes, and answers its Status Field.
    fn identify(&self, entry: &Entry, read: &mut Vec<u8>) -> u16 {
        if entry.cdw10 & CNS != NAMESPACE {
            return INVALID_FIELD;
        }
        let start = read.len();
        read.resize(start + IDENTIFY, 0);
        let data = &mut read[start..];
        for at in [SIZE_AT, CAPACITY_AT, USED_AT] {
            data[at..at + 8].copy_from_slice(&self.blocks.to_le_bytes());
        }
        data[GUID_AT..GUID_AT + 16].copy_from_slice(&self.id.to_be_bytes());
        let format = SHIFT << DATA_SIZE_AT;
        data[FORMAT_AT..FORMAT_AT + 4].copy_from_slice(&format.to_le_bytes());
        SUCCESS
    }
}

#[cfg(test)]
mod cases {
    use alloc::vec::Vec;

    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        error::ErrorKind,
        fs::File,
        path::PathBuf,
        primitive::SplitPrimitive,
        sys::device::nvme::squeue::{Entry, NvmeCommandOpcode},
    };

    use super::{
        Namespace,
        consts::{
            BLOCKS, FORMAT_AT, GUID_AT, IDENTIFY, INVALID_FIELD,
            INVALID_OPCODE, LENGTH, RANGE, SHIFT, SUCCESS,
        },
    };

    /// The file of the namespace of the case, in the working directory of
    /// the case.
    const FILE: &str = "nvme-target-namespace-case.img";

    /// The whole logical blocks of the namespace of the case.
    const COUNT: u64 = 64;

    /// The bytes past the last whole block, which the namespace leaves out.
    const TAIL: u64 = 100;

    /// The identity of the namespace of the case.
    const ID: u128 = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210;

    /// The identifier of the commands of the case.
    const CID: u16 = 7;

    /// The bytes the caller holds ahead of the answer of a Read.
    const AHEAD: &[u8] = b"pdu head";

    /// The entry of `opcode` over `blocks` blocks from `first` on.
    fn entry(opcode: NvmeCommandOpcode, first: u64, blocks: u32) -> Entry {
        Entry {
            opcode,
            cid: CID,
            nsid: 1,
            cdw10: first.low_half(),
            cdw11: first.high_half(),
            cdw12: blocks.wrapping_sub(1) & BLOCKS,
            ..Entry::default()
        }
    }

    /// A namespace of 64 blocks on a file of the case answers each command:
    /// a size under one block answers `InvalidInput`; Identify Namespace
    /// names 64 blocks of 4096 bytes and the identity, and another structure
    /// answers Invalid Field in Command; a Write of two blocks reads back
    /// after the bytes the caller held, the last block reads whole, a range
    /// one block past it and a range that overflows answer LBA Out of Range,
    /// a Write whose data differs from its blocks answers Data SGL Length
    /// Invalid, a Flush stands, and Write Zeroes answers Invalid Command
    /// Opcode with zero bytes; every completion carries the identifier of
    /// its command.
    #[test]
    fn commands_of_a_namespace() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let path = PathBuf::try_from(FILE).unwrap();
            File::create(&path, false)
                .await
                .unwrap()
                .close()
                .await
                .unwrap();
            let short = Namespace::open(&path, TAIL, ID).await;
            assert_eq!(*short.err().unwrap().kind(), ErrorKind::InvalidInput);
            let bytes = (COUNT << SHIFT) + TAIL;
            let namespace = Namespace::open(&path, bytes, ID).await.unwrap();
            let block: usize = 1 << SHIFT;
            let mut read = Vec::new();

            let last = Vec::from([0x5A; 1 << SHIFT]);
            let write = entry(NvmeCommandOpcode::Write, COUNT - 1, 1);
            let done = namespace.answer(&write, &last, &mut read).await;
            assert_eq!((done.cid, done.status), (CID, SUCCESS));

            let mut identify = entry(NvmeCommandOpcode::AdminIdentify, 0, 1);
            identify.cdw12 = 0;
            let done = namespace.answer(&identify, &[], &mut read).await;
            assert_eq!(done.status, SUCCESS);
            assert_eq!(read.len(), IDENTIFY);
            assert_eq!(read[..8], COUNT.to_le_bytes());
            assert_eq!(read[GUID_AT..GUID_AT + 16], ID.to_be_bytes());
            assert_eq!(u32::from(read[FORMAT_AT + 2]), SHIFT);
            read.clear();
            identify.cdw10 = 1;
            let done = namespace.answer(&identify, &[], &mut read).await;
            assert_eq!((done.status, read.len()), (INVALID_FIELD, 0));

            let data: Vec<u8> =
                (0..2 * block).map(|at| at.to_le_bytes()[0]).collect();
            let write = entry(NvmeCommandOpcode::Write, 3, 2);
            let done = namespace.answer(&write, &data, &mut read).await;
            assert_eq!(done.status, SUCCESS);
            read.extend_from_slice(AHEAD);
            let again = entry(NvmeCommandOpcode::Read, 3, 2);
            let done = namespace.answer(&again, &[], &mut read).await;
            assert_eq!(done.status, SUCCESS);
            assert_eq!(&read[..AHEAD.len()], AHEAD);
            assert_eq!(read[AHEAD.len()..], data);
            read.clear();

            let end = entry(NvmeCommandOpcode::Read, COUNT - 1, 1);
            let done = namespace.answer(&end, &[], &mut read).await;
            assert_eq!((done.status, read.as_slice()), (SUCCESS, &last[..]));
            read.clear();
            let past = entry(NvmeCommandOpcode::Read, COUNT - 1, 2);
            let done = namespace.answer(&past, &[], &mut read).await;
            assert_eq!((done.status, read.len()), (RANGE, 0));
            let wrap = entry(NvmeCommandOpcode::Read, u64::MAX, 1);
            let done = namespace.answer(&wrap, &[], &mut read).await;
            assert_eq!((done.status, read.len()), (RANGE, 0));
            let done = namespace.answer(&write, &last, &mut read).await;
            assert_eq!(done.status, LENGTH);

            let flush = entry(NvmeCommandOpcode::Flush, 0, 1);
            let done = namespace.answer(&flush, &[], &mut read).await;
            assert_eq!(done.status, SUCCESS);
            let zeroes = entry(NvmeCommandOpcode::WriteZeroes, 0, 1);
            let done = namespace.answer(&zeroes, &[], &mut read).await;
            assert_eq!((done.cid, done.status), (CID, INVALID_OPCODE));
            assert_eq!(read.len(), 0);

            namespace.close().await.unwrap();
            builtins::fs::unlink(&path).await.unwrap();
        })
    }
}
