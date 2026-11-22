//! The NVMe/TCP transport of an NVMe target: the values of the NVM Express
//! TCP Transport Specification, of the NVM Express Base Specification and of
//! the NVMe over Fabrics commands it answers with.

/// The admin opcodes the controller answers itself: Get Log Page, Identify,
/// Abort, Set Features, Asynchronous Event Request and Keep Alive.
pub(super) const ADMIN: [u8; 6] = [0x02, 0x06, 0x08, 0x09, 0x0C, 0x18];

/// The connections the listening socket holds before the eDMA accept takes
/// them, one admin queue and the I/O queues of a host.
pub(super) const BACKLOG: i32 = 16;

/// The bits a number of logical blocks shifts by to its bytes: the 4,096
/// bytes of the one LBA Format of the namespace.
pub(super) const BLOCK_SHIFT: u32 = 12;

/// The PDU-type of a C2HData PDU, which carries the data of a command to the
/// host, and of a CapsuleResp PDU, which carries its completion.
pub(super) const C2H: [u8; 2] = [0x07, 0x05];

/// The bytes of the PDU header of a C2HData PDU and of a CapsuleResp PDU.
pub(super) const C2H_HEADER: [u8; 2] = [24, 24];

/// The Controller Capabilities (CAP): Maximum Queue Entries Supported of 128
/// (0's based 127), Contiguous Queues Required, a Timeout of 7.5 s (15 units
/// of 500 ms), and the NVM Command Set among the Command Sets Supported.
pub(super) const CAPABILITIES: u64 = 1 << 37 | 0x0F << 24 | 1 << 16 | 0x7F;

/// The offset of the Controller Capabilities property.
pub(super) const CAPABILITIES_AT: u32 = 0x00;

/// The PDU-type of a CapsuleCmd PDU, which carries one command from the host.
pub(super) const CAPSULE: u8 = 0x04;

/// The bits of Command Dword 10 that name the CNS of an Identify and the
/// Feature Identifier of a Set Features, and of Command Dword 1 that name
/// the Fabrics Command Type.
pub(super) const CNS: u32 = 0xFF;

/// The offset of the Controller Configuration property.
pub(super) const CONFIGURATION_AT: u32 = 0x14;

/// The Fabrics Command Type of a Connect.
pub(super) const CONNECT: u32 = 0x01;

/// The Status Field of a Connect whose data falls short: Connect Invalid
/// Parameters (01h/82h) with Do Not Retry.
pub(super) const CONNECT_INVALID: u16 = 0x8000 | 0x01 << 9 | 0x82 << 1;

/// The Controller ID of the controller of every association.
pub(super) const CONTROLLER: u16 = 1;

/// The one-byte fields of the Identify Controller data structure a host
/// reads: the Maximum Data Transfer Size (MDTS) at 77 of 256 pages of 4096
/// bytes, the Controller Type (CNTRLTYPE) at 111 an I/O controller, the
/// Submission and Completion Queue Entry Sizes (SQES, CQES) at 512 and 513
/// of 64 and 16 bytes, the Volatile Write Cache (VWC) at 525 present, and
/// the Maximum SGL Data Block Descriptors (MSDBD) at 1803 of one.
pub(super) const CONTROLLER_BYTES: [(usize, u8); 6] = [
    (77, 8),
    (111, 1),
    (512, 0x66),
    (513, 0x44),
    (525, 1),
    (1803, 1),
];

/// The CNS value of the Identify Controller data structure (CNS 01h).
pub(super) const CONTROLLER_CNS: u32 = 0x01;

/// The four-byte fields of the Identify Controller data structure: the
/// Version (VER) at 80, the Number of Namespaces (NN) at 516, the SGL
/// Support (SGLS) at 536 with SGLs and the offset of in-capsule data, the
/// I/O Queue Command Capsule Supported Size (IOCCSZ) at 1792 of the command
/// and the largest transfer in 16-byte units, and the I/O Queue Response
/// Capsule Supported Size (IORCSZ) at 1796 of one completion.
pub(super) const CONTROLLER_DWORDS: [(usize, u32); 5] = [
    (80, VERSION),
    (516, 1),
    (536, 1 << 20 | 1),
    (1792, (64 + TRANSFER) / 16),
    (1796, 1),
];

/// The text fields of the Identify Controller data structure, padded with
/// spaces: the Serial Number (SN) at 4, the Model Number (MN) at 24 and the
/// Firmware Revision (FR) at 64.
pub(super) const CONTROLLER_TEXT: [(usize, usize, &str); 3] = [
    (4, 20, "wasm-direct"),
    (24, 40, "wasm-direct-nvme-target"),
    (64, 8, "eDMA"),
];

/// The two-byte fields of the Identify Controller data structure: the
/// Controller ID (CNTLID) at 78, the Keep Alive Support (KAS) at 320 of 100
/// ms, and the Maximum Outstanding Commands (MAXCMD) at 514 of 128.
pub(super) const CONTROLLER_WORDS: [(usize, u16); 3] =
    [(78, CONTROLLER), (320, 1), (514, 128)];

/// The CNS value of the Namespace Identification Descriptor list (CNS 03h).
pub(super) const DESCRIPTORS: u32 = 0x03;

/// The Enable bit of the Controller Configuration.
pub(super) const ENABLE: u32 = 1;

/// The opcode of the NVMe over Fabrics commands, whose Fabrics Command Type
/// stands in the first byte of Command Dword 1.
pub(super) const FABRICS: u8 = 0x7F;

/// The most bytes the first receive of a PDU takes: the common header, a
/// command entry and one logical block, so a Write of one logical block
/// arrives whole in one receive and a larger Write leaves the rest of its
/// data on the connection for the namespace.
pub(super) const FIRST: usize = 8 + 64 + 4096;

/// The bytes of the common header of every PDU.
pub(super) const HEADER: usize = 8;

/// The PDU-type of an ICReq PDU, the first PDU of a host on a connection,
/// and of the ICResp PDU that answers it.
pub(super) const IC: [u8; 2] = [0x00, 0x01];

/// The bytes of an ICReq PDU and of an ICResp PDU.
pub(super) const IC_BYTES: usize = 128;

/// The bytes of an Identify data structure and of the largest log page the
/// controller answers.
pub(super) const IDENTIFY: usize = 4096;

/// The Status Field of a command with a field the controller leaves aside:
/// Invalid Field in Command (00h/02h) with Do Not Retry.
pub(super) const INVALID_FIELD: u16 = 0x8000 | 0x02 << 1;

/// The Status Field of a command on a namespace besides the one of the
/// controller: Invalid Namespace or Format (00h/0Bh) with Do Not Retry.
pub(super) const INVALID_NAMESPACE: u16 = 0x8000 | 0x0B << 1;

/// The Status Field of a command whose opcode the controller leaves aside:
/// Invalid Command Opcode (00h/01h) with Do Not Retry.
pub(super) const INVALID_OPCODE: u16 = 0x8000 | 0x01 << 1;

/// The I/O opcodes the controller hands to the namespace: Flush, Write and
/// Read.
pub(super) const IO: [u8; 3] = [0x00, 0x01, 0x02];

/// The Last PDU flag of a C2HData PDU.
pub(super) const LAST: u8 = 0x04;

/// The CNS value of the Active Namespace ID list (CNS 02h).
pub(super) const LIST: u32 = 0x02;

/// The bits of Command Dword 12 that name the Number of Logical Blocks (NLB)
/// of a Read or a Write, a 0's based value.
pub(super) const LOGICAL_BLOCKS: u32 = 0xFFFF;

/// The largest data of one H2CData PDU the controller takes, which the
/// ICResp names and the in-capsule data of every write leaves unused.
pub(super) const MAX_DATA: u32 = TRANSFER;

/// The Namespace ID of the one namespace of the controller.
pub(super) const NAMESPACE: u32 = 1;

/// The CNS value of the Identify Namespace data structure (CNS 00h).
pub(super) const NAMESPACE_CNS: u32 = 0x00;

/// The offset of the Subsystem NVMe Qualified Name (SUBNQN) in the data of a
/// Connect and in the Identify Controller data structure, and its bytes.
pub(super) const NQN: [usize; 3] = [256, 768, 256];

/// The offset of the PDU Data Offset (PDO) in the common header.
pub(super) const OFFSET_AT: usize = 3;

/// The Fabrics Command Types of a Property Get and a Property Set.
pub(super) const PROPERTY: [u32; 2] = [0x04, 0x00];

/// The Feature Identifier of the Number of Queues.
pub(super) const QUEUES: u32 = 0x07;

/// The opcode of the Read command of the NVM Command Set.
pub(super) const READ: u8 = 0x02;

/// The Status Field of a command out of the sequence of its queue, any
/// command but a Connect first: Command Sequence Error (00h/0Ch) with Do Not
/// Retry.
pub(super) const SEQUENCE: u16 = 0x8000 | 0x0C << 1;

/// The Shutdown Notification bits of the Controller Configuration, and the
/// Shutdown Status of the Controller Status that answers them, shutdown
/// processing complete.
pub(super) const SHUTDOWN: [u32; 2] = [0b11 << 14, 0b10 << 2];

/// The offset of the Controller Status property.
pub(super) const STATUS_AT: u32 = 0x1C;

/// The Status Field of a command that completed successfully.
pub(super) const SUCCESS: u16 = 0;

/// The largest data of one command, the 256 pages of 4096 bytes of the
/// Maximum Data Transfer Size.
pub(super) const TRANSFER: u32 = 256 * 4096;

/// The Version property, NVM Express 1.3.
pub(super) const VERSION: u32 = 0x0001_0300;

/// The offset of the Version property.
pub(super) const VERSION_AT: u32 = 0x08;

/// The opcode of the Write command of the NVM Command Set.
pub(super) const WRITE: u8 = 0x01;
