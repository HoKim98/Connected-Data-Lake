// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다.
// 서브시스템 등 gated 된 mod 는 mod 별로 consts.rs 를 운용한다."
use wasm_direct_core::error::ErrorKind;

pub const SUBMISSION: usize = 64;
pub const COMPLETION: usize = 16;
pub const MAX_METADATA: usize = 512 << 10;
pub const MAX_DATA: usize = 1 << 20;
pub const MAX_MESSAGE: usize = SUBMISSION + MAX_METADATA + MAX_DATA;
pub const FILE_COMMAND: u8 = 0xc1;
pub const FS_PROTOCOL: &str = "fs-over-websocket";
pub const NVME_PROTOCOL: &str = "nvme-over-websocket";
pub const FLUSH: u8 = 0;
pub const WRITE: u8 = 1;
pub(crate) const MAX_QUEUES: u16 = 64;
pub(crate) const MAX_DEPTH: u16 = 1024;
pub(crate) const MAX_BYTES: u32 = 64 << 20;
pub const READ: u8 = 2;

// 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
pub const HANDOFF_FIELD: &str = "handoff";
pub(crate) const HANDOFF_REQUEST: &[u8] = b"{\"type\":\"handoff\"}";
pub(crate) const HANDOFF_ACK: &[u8] = b"{\"type\":\"drained\"}";
pub(crate) const HANDOFF_READY: &[u8] = b"{\"type\":\"retained\"}";
pub(crate) const QUEUE_CLOSE: &[u8] = b"{\"type\":\"close\"}";

pub(crate) const ERROR_STATUSES: &[(ErrorKind, u16)] = &[
    (ErrorKind::InvalidInput, 0x004),
    (ErrorKind::InvalidData, 0x004),
    (ErrorKind::PermissionDenied, 0x10c),
    (ErrorKind::NotFound, 0xe02),
    (ErrorKind::AlreadyExists, 0xe04),
    (ErrorKind::WouldBlock, 0xe06),
    (ErrorKind::TimedOut, 0xe08),
    (ErrorKind::ReadOnlyFilesystem, 0xe0a),
    (ErrorKind::DirectoryNotEmpty, 0xe0c),
    (ErrorKind::NotADirectory, 0xe0e),
    (ErrorKind::IsADirectory, 0xe10),
    (ErrorKind::StorageFull, 0xe12),
];

const _: () =
    assert!(core::mem::size_of::<crate::wire::Submission>() == SUBMISSION);
const _: () = assert!(core::mem::size_of::<crate::wire::Entry>() == COMPLETION);
