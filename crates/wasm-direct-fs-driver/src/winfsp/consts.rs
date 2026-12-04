use wasm_direct_core::error::ErrorKind;

/// The volume path of the WinFsp disk device ahead of its side-by-side
/// suffix (WinFsp `src/dll/fsctl.c`, `FSP_FSCTL_DISK_DEVICE_NAME`).
pub(super) const DEVICE: &str = r"\\?\GLOBALROOT\Device\WinFsp.Disk";

/// The directory each side-by-side install of WinFsp keeps its driver in,
/// one `sxs.<identity>` directory per install.
pub(super) const INSTALLS: &str = "C:/Program Files (x86)/WinFsp/SxS";

/// The name of an install directory ahead of its identity.
pub(super) const INSTALL: &str = "sxs.";

/// The mark between the device name and the identity of its install.
pub(super) const SIDE: char = '+';

/// The service of the WinFsp driver ahead of its side-by-side suffix
/// (WinFsp `inc/winfsp/fsctl.h`, `FSP_FSCTL_DRIVER_NAME`).
pub(super) const SERVICE: &str = "WinFsp";

/// The service control program that starts the driver.
pub(super) const CONTROL: &str = r"C:\Windows\System32\sc.exe";

/// The command of `CONTROL` that starts a service.
pub(super) const START: &str = "start";

/// The directory the service control program runs in.
pub(super) const ROOT: &str = r"C:\";

/// The milliseconds the start of the driver takes at most.
pub(super) const STARTED: u32 = 10_000;

/// The name that opens a volume, ahead of its parameters
/// (`FSP_FSCTL_VOLUME_PARAMS_PREFIX`).
pub(super) const PARAMETERS: &str = r"\VolumeParams=";

/// The unit each byte of the parameters takes in the volume name: the byte
/// in the low half of a private-use character.
pub(super) const UNIT: u32 = 0xF000;

/// The control that answers the name of a volume (`FSP_FSCTL_VOLUME_NAME`,
/// `CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 0x800 + 'N', METHOD_BUFFERED,
/// FILE_ANY_ACCESS)`).
pub(super) const VOLUME_NAME: u32 = 0x0009_2138;

/// The bytes of the longest volume name (`FSP_FSCTL_VOLUME_NAME_SIZEMAX`).
pub(super) const NAME_SIZE: usize = 512;

/// The control that hands the driver answers and takes the next requests
/// of a volume (`FSP_FSCTL_TRANSACT`, `CTL_CODE(FILE_DEVICE_FILE_SYSTEM,
/// 0x800 + 'T', METHOD_BUFFERED, FILE_ANY_ACCESS)`).
pub(super) const TRANSACT: u32 = 0x0009_2150;

/// The control that stops the requests of a volume, so every request
/// still waiting ends (`FSP_FSCTL_STOP`, `CTL_CODE(FILE_DEVICE_FILE_SYSTEM,
/// 0x800 + 'S', METHOD_BUFFERED, FILE_ANY_ACCESS)`).
pub(super) const STOP: u32 = 0x0009_214C;

/// Wakes transact without canceling the request buffers already in use
/// (`FSP_FSCTL_STOP0`).
pub(super) const STOP0: u32 = 0x0009_21CC;

/// The flags that define a drive as a link to the name of a volume
/// (`DDD_RAW_TARGET_PATH`).
pub(super) const DEFINE: u32 = 0x1;

/// The flags that remove the drive of exactly that volume
/// (`DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION |
/// DDD_EXACT_MATCH_ON_REMOVE`).
pub(super) const REMOVE: u32 = 0x7;

/// The bytes of `FSP_FSCTL_VOLUME_PARAMS` of version 1.
pub(super) const VOLUME: usize = 504;

/// The first field of the parameters, the size of their version 1.
pub(super) const VERSION: u16 = 504;

/// The offset of the sector size, a `u16`.
pub(super) const SECTOR_AT: usize = 2;

/// The offset of the sectors of an allocation unit, a `u16`.
pub(super) const SECTORS_AT: usize = 4;

/// The offset of the longest name component in bytes, a `u16`.
pub(super) const COMPONENT_AT: usize = 6;

/// The offset of the serial number of the volume, a `u32`.
pub(super) const SERIAL_AT: usize = 16;

/// The offset of the attribute bits of the file system, a `u32`.
pub(super) const ATTRIBUTES_AT: usize = 36;

/// The offset of the name of the file system, 16 UTF-16 units.
pub(super) const NAME_AT: usize = 424;

/// The bytes of one sector of the volume.
pub(super) const SECTOR: u16 = 4096;

/// The sectors of one allocation unit of the volume.
pub(super) const SECTORS: u16 = 1;

/// The longest name component of a resource in bytes of UTF-16, 255
/// characters as unix names them.
pub(super) const COMPONENT: u16 = 510;

/// The attribute bits of the volume: case-sensitive search, case-preserved
/// names and Unicode on disk, the names of a resource of unix as they stand.
pub(super) const ATTRIBUTES: u32 = 0b111;

/// The name of the file system of the volume.
pub(super) const NAME: &str = "DataPond";

/// The bytes of the requests of one transact
/// (`FSP_FSCTL_TRANSACT_BUFFER_SIZEMIN`).
pub(super) const REQUESTS: usize = 16_320;

/// The boundary each request and each answer of a transact starts at
/// (`FSP_FSCTL_DEFAULT_ALIGNMENT`).
pub(super) const ALIGN: usize = 8;

/// The offset of the size of a request or an answer, a `u16`.
pub(super) const SIZE_AT: usize = 2;

/// The offset of the kind of a request or an answer, a `u32`.
pub(super) const KIND_AT: usize = 4;

/// The offset of the `IoStatus` of an answer, right past the kind and the
/// hint it repeats from its request: `Information`, a `u32`.
pub(super) const IO_STATUS_AT: usize = 16;

/// The offset of the `IoStatus.Status` of an answer, an `NTSTATUS`.
pub(super) const STATUS_AT: usize = 20;

/// The offset of the `UserContext2` of a request on an open file, the
/// context of that open.
pub(super) const CONTEXT_AT: usize = 24;

/// The offset of the file name of a request, an `FSP_FSCTL_TRANSACT_BUF`
/// (a `u16` offset into the buffer of the request, then a `u16` size).
pub(super) const FILE_NAME_AT: usize = 80;

/// The offset of the buffer of a request.
pub(super) const BUFFER_AT: usize = 88;

/// The bytes of an answer without its buffer.
pub(super) const ANSWER: usize = 128;

/// The size an answer of `ANSWER` bytes names in its `Size` field.
pub(super) const ANSWER_SIZE: u16 = 128;

/// The kind of a request that opens or creates a file
/// (`FspFsctlTransactCreateKind`).
pub(super) const CREATE: u32 = 1;

/// The kind of a request that empties a file a create opened to overwrite
/// (`FspFsctlTransactOverwriteKind`).
pub(super) const OVERWRITE: u32 = 2;

/// The kind of a request at the close of the last handle of an open
/// (`FspFsctlTransactCleanupKind`).
pub(super) const CLEANUP: u32 = 3;

/// The kind of a request that ends an open (`FspFsctlTransactCloseKind`).
pub(super) const CLOSE: u32 = 4;

/// The kind of a request that reads a file (`FspFsctlTransactReadKind`).
pub(super) const READ: u32 = 5;

/// The kind of a request that writes a file (`FspFsctlTransactWriteKind`).
pub(super) const WRITE: u32 = 6;

/// The kind of a request for the information of a file
/// (`FspFsctlTransactQueryInformationKind`).
pub(super) const QUERY_INFORMATION: u32 = 7;

/// The kind of a request that sets the information of a file
/// (`FspFsctlTransactSetInformationKind`).
pub(super) const SET_INFORMATION: u32 = 8;

/// The kind of a request that flushes a file
/// (`FspFsctlTransactFlushBuffersKind`).
pub(super) const FLUSH_BUFFERS: u32 = 11;

/// The kind of a request for the information of the volume
/// (`FspFsctlTransactQueryVolumeInformationKind`).
pub(super) const QUERY_VOLUME_INFORMATION: u32 = 12;

/// The kind of a request that lists a directory
/// (`FspFsctlTransactQueryDirectoryKind`).
pub(super) const QUERY_DIRECTORY: u32 = 14;

/// The offset of the `CreateOptions` of a create, its disposition in the
/// high 8 bits and its options in the low 24.
pub(super) const OPTIONS_AT: usize = 16;

/// The shift of the disposition of a create in its `CreateOptions`.
pub(super) const DISPOSITION_SHIFT: u32 = 24;

/// The offset of the `DesiredAccess` of a create.
pub(super) const DESIRED_AT: usize = 48;

/// The offset of the `GrantedAccess` of a create, the rights granted ahead
/// of the file system, which the open keeps beside the rights it asks.
pub(super) const PREVIOUS_AT: usize = 52;

/// The offset of the flag bits of a create.
pub(super) const FLAGS_AT: usize = 64;

/// The flag of a create that opens the directory of its name
/// (`OpenTargetDirectory`), the open a rename makes of its target.
pub(super) const TARGET: u32 = 1 << 4;

/// The option of a create of a directory (`FILE_DIRECTORY_FILE`).
pub(super) const FILE_DIRECTORY_FILE: u32 = 0x1;

/// The option of a create of a file alone (`FILE_NON_DIRECTORY_FILE`).
pub(super) const FILE_NON_DIRECTORY_FILE: u32 = 0x40;

/// The disposition that replaces a file (`FILE_SUPERSEDE`).
pub(super) const FILE_SUPERSEDE: u32 = 0;

/// The disposition that opens a file (`FILE_OPEN`).
pub(super) const FILE_OPEN: u32 = 1;

/// The disposition that creates a new file (`FILE_CREATE`).
pub(super) const FILE_CREATE: u32 = 2;

/// The disposition that empties a file (`FILE_OVERWRITE`).
pub(super) const FILE_OVERWRITE: u32 = 4;

/// The disposition that empties or creates a file (`FILE_OVERWRITE_IF`).
pub(super) const FILE_OVERWRITE_IF: u32 = 5;

/// The information of a create that replaced its file (`FILE_SUPERSEDED`);
/// the driver then sends `OVERWRITE`.
pub(super) const FILE_SUPERSEDED: u32 = 0;

/// The information of a create that opened its file (`FILE_OPENED`).
pub(super) const FILE_OPENED: u32 = 1;

/// The information of a create that made its file (`FILE_CREATED`).
pub(super) const FILE_CREATED: u32 = 2;

/// The information of a create that opened its file to empty it
/// (`FILE_OVERWRITTEN`); the driver then sends `OVERWRITE`.
pub(super) const FILE_OVERWRITTEN: u32 = 3;

/// The information of an open of the directory of a name that stands
/// (`FILE_EXISTS`).
pub(super) const FILE_EXISTS: u32 = 4;

/// The information of an open of the directory of a name that stands
/// nowhere (`FILE_DOES_NOT_EXIST`).
pub(super) const FILE_DOES_NOT_EXIST: u32 = 5;

/// The right a create asks for every right it may have
/// (`MAXIMUM_ALLOWED`).
pub(super) const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

/// Every right of a file (`FILE_ALL_ACCESS`, the `GenericAll` of the
/// generic mapping of a file).
pub(super) const FILE_ALL_ACCESS: u32 = 0x001F_01FF;

/// The offset of the `UserContext` of an answer of an opened create.
pub(super) const OPENED_AT: usize = 24;

/// The offset of the `UserContext2` of an answer of an opened create.
pub(super) const OPENED2_AT: usize = 32;

/// The offset of the `GrantedAccess` of an answer of an opened create.
pub(super) const GRANTED_AT: usize = 40;

/// The offset of the `FILE_INFO` of an answer of an opened create.
pub(super) const OPENED_INFO_AT: usize = 48;

/// The offset of the flag bits of an answer of an opened create.
pub(super) const OPENED_FLAGS_AT: usize = 124;

/// The flag of an opened create that keeps the cache of the driver off for
/// the file (`DisableCache`), so each read and write of a user comes as a
/// request of its own.
pub(super) const DISABLE_CACHE: u32 = 1;

/// The offset of the `FILE_INFO` or `VOLUME_INFO` of every other answer.
pub(super) const INFO_AT: usize = 24;

/// The offset of the address a read fills, a write takes its bytes from and
/// a listing fills, mapped into the process for the life of its request.
pub(super) const ADDRESS_AT: usize = 32;

/// The offset of the file offset of a read or a write, a `u64`.
pub(super) const OFFSET_AT: usize = 40;

/// The offset of the length of a read or a write, a `u32`.
pub(super) const LENGTH_AT: usize = 48;

/// The file offset that names the end of its file
/// (`FILE_WRITE_TO_END_OF_FILE`, `-1`).
pub(super) const END: u64 = u64::MAX;

/// The offset of the bits of a cleanup, and of the class of a set of
/// information.
pub(super) const CLASS_AT: usize = 32;

/// The bit of a cleanup and of a disposition that removes the file.
pub(super) const DELETE: u32 = 1;

/// The offset of the value of a set of information: the size, the bits of
/// a disposition, or the new name of a rename.
pub(super) const VALUE_AT: usize = 40;

/// The offset of the time of the last write of a set of basic
/// information.
pub(super) const WRITE_TIME_AT: usize = 64;

/// The offset of the `AccessToken` of a rename, nonzero when the rename
/// replaces a file of its new name.
pub(super) const TOKEN_AT: usize = 48;

/// The class of the basic information of a file (`FileBasicInformation`).
pub(super) const BASIC: u32 = 4;

/// The class of a rename (`FileRenameInformation`).
pub(super) const RENAME: u32 = 10;

/// The class of a disposition (`FileDispositionInformation`).
pub(super) const DISPOSITION: u32 = 13;

/// The class of the allocation of a file (`FileAllocationInformation`).
pub(super) const ALLOCATION: u32 = 19;

/// The class of the size of a file (`FileEndOfFileInformation`).
pub(super) const END_OF_FILE: u32 = 20;

/// The class of a disposition with flags
/// (`FileDispositionInformationEx`).
pub(super) const DISPOSITION_EX: u32 = 64;

/// The class of a rename with flags (`FileRenameInformationEx`).
pub(super) const RENAME_EX: u32 = 65;

/// The offset of the length of a listing, a `u32`.
pub(super) const LISTING_AT: usize = 40;

/// The offset of the marker of a listing, the name of the last entry the
/// driver holds.
pub(super) const MARKER_AT: usize = 48;

/// The bytes of an `FSP_FSCTL_DIR_INFO` ahead of its name.
pub(super) const DIR_INFO: usize = 104;

/// The offset of the `FILE_INFO` of an `FSP_FSCTL_DIR_INFO`.
pub(super) const DIR_INFO_AT: usize = 8;

/// The end of a listing, a `DIR_INFO` of size zero.
pub(super) const LISTED: [u8; 2] = [0; 2];

/// The bytes of an `FSP_FSCTL_FILE_INFO`.
pub(super) const FILE_INFO: usize = 72;

/// The offset of the `AllocationSize` of a `FILE_INFO`.
pub(super) const ALLOCATION_AT: usize = 8;

/// The offset of the `FileSize` of a `FILE_INFO`.
pub(super) const FILE_SIZE_AT: usize = 16;

/// The offsets of the times of a `FILE_INFO`: its creation, last access,
/// last write and change.
pub(super) const TIMES_AT: [usize; 4] = [24, 32, 40, 48];

/// The attribute of a directory (`FILE_ATTRIBUTE_DIRECTORY`).
pub(super) const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// The attribute of a file with no other attribute
/// (`FILE_ATTRIBUTE_NORMAL`).
pub(super) const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

/// The seconds from 1601-01-01, where the time of Windows starts, to
/// 1970-01-01, where the time of unix starts.
pub(super) const EPOCH: u64 = 11_644_473_600;

/// The units of the time of Windows in one second, 100 ns each.
pub(super) const TICKS: u64 = 10_000_000;

/// The nanoseconds of one unit of the time of Windows.
pub(super) const NANOS: u32 = 100;

/// The offset of the `VolumeLabelLength` of a `VOLUME_INFO`, a `u16` of
/// bytes.
pub(super) const LABEL_LENGTH_AT: usize = 16;

/// The offset of the free byte count after the total in a `VOLUME_INFO`.
pub(super) const FREE_SIZE_AT: usize = 8;

/// The offset of the `VolumeLabel` of a `VOLUME_INFO`.
pub(super) const LABEL_AT: usize = 18;

/// The separator of the names of a path of the volume.
pub(super) const BACKSLASH: char = '\\';

/// The separator of the names of a path of the resource.
pub(super) const SLASH: char = '/';

/// The owner of each entry the drive makes: none of its own, so the
/// controller keeps its own.
pub(super) const KEEP: u64 = u64::MAX;

/// The identifier of each command: the drive asks one command at a time.
pub(super) const CID: u16 = 0;

/// The status of a request that succeeded (`STATUS_SUCCESS`).
pub(super) const SUCCESS: u32 = 0;

/// The status of a fault of a kind outside `FAULTS`
/// (`STATUS_IO_DEVICE_ERROR`).
pub(super) const DEVICE_ERROR: u32 = 0xC000_0185;

/// The status of each kind of error of wasm-direct-core that the file works
/// of a drive answer (`ntstatus.h`); `Unsupported` answers the
/// `STATUS_INVALID_DEVICE_REQUEST` the WinFsp library answers for a request
/// without its operation.
pub(super) const FAULTS: [(ErrorKind, u32); 14] = [
    (ErrorKind::AlreadyExists, 0xC000_0035),
    (ErrorKind::CrossesDevices, 0xC000_00D4),
    (ErrorKind::DirectoryNotEmpty, 0xC000_0101),
    (ErrorKind::FileTooLarge, 0xC000_0904),
    (ErrorKind::InvalidData, 0xC000_000D),
    (ErrorKind::InvalidFilename, 0xC000_0033),
    (ErrorKind::InvalidInput, 0xC000_000D),
    (ErrorKind::IsADirectory, 0xC000_00BA),
    (ErrorKind::NotADirectory, 0xC000_0103),
    (ErrorKind::NotFound, 0xC000_0034),
    (ErrorKind::PermissionDenied, 0xC000_0022),
    (ErrorKind::StorageFull, 0xC000_007F),
    (ErrorKind::UnexpectedEof, 0xC000_0011),
    (ErrorKind::Unsupported, 0xC000_0010),
];
