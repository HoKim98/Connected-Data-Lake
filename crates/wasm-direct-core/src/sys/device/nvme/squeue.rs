#![allow(
    clippy::unusual_byte_groupings,
    reason = "the literals in this module mirror the NVMe command \
layout, whose bit fields group on the boundaries the specification \
draws, and clippy reads those groups against a four-digit habit"
)]

use core::fmt;

use bitflags::bitflags;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// NVMe io_uring command opcodes
#[derive(
    Copy,
    Clone,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    KnownLayout,
    Immutable,
    FromBytes,
    IntoBytes,
)]
#[repr(transparent)]
pub struct NvmeCommandOpcode(u8);

impl fmt::Debug for NvmeCommandOpcode {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.bits(), f)
    }
}

const impl Default for NvmeCommandOpcode {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

/// NVMe io_uring command flags
#[derive(
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    KnownLayout,
    Immutable,
    FromBytes,
    IntoBytes,
)]
#[repr(transparent)]
pub struct NvmeCommandFlags(u8);

const impl Default for NvmeCommandFlags {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

bitflags! {
    impl NvmeCommandOpcode: u8 {
        /*
            * NVM Express Base Specification, Revision 2.3
            * Date: 2025.08.01-Ratified
        */

        const Flush                                         = 0b000000_00;
        const ReservationRegister                           = 0b000011_01;
        const ReservationReport                             = 0b000011_10;
        const ReservationAcquire                            = 0b000100_01;
        const IOManagementReceive                           = 0b000100_10;
        const ReservationRelease                            = 0b000101_01;
        const Cancel                                        = 0b000110_00;
        const IOManagementSend                              = 0b000111_01;
        const FabricCommands                                = 0b011111_11;

        const AdminDeleteIOSubmissionQueue                  = 0b000000_00;
        const AdminCreateIOSubmissionQueue                  = 0b000000_01;
        const AdminGetLogPage                               = 0b000000_10;
        const AdminDeleteIOCompletionQueue                  = 0b000001_00;
        const AdminCreateIOCompletionQueue                  = 0b000001_01;
        const AdminIdentify                                 = 0b000001_10;
        const AdminAbort                                    = 0b000010_00;
        const AdminSetFeatures                              = 0b000010_01;
        const AdminGetFeatures                              = 0b000010_10;
        const AdminAsynchronousEventRequest                 = 0b000011_00;
        const AdminNamespaceManagement                      = 0b000011_01;
        const AdminFirmwareCommit                           = 0b000100_00;
        const AdminFirmwareImageUpload                      = 0b000100_01;
        const AdminDeviceSelfTest                           = 0b000101_00;
        const AdminNamespaceAttachment                      = 0b000101_01;
        const AdminKeepAlive                                = 0b000110_00;
        const AdminDirectiveSend                            = 0b000110_01;
        const AdminDirectiveReceive                         = 0b000110_10;
        const AdminVirtualizationManagement                 = 0b000111_00;
        const AdminNvmeMiSend                               = 0b000111_01;
        const AdminNvmeMiReceive                            = 0b000111_10;
        const AdminCapacityManagement                       = 0b001000_00;
        const AdminDiscoveryInformationManagement           = 0b001000_01;
        const AdminFabricZoningReceive                      = 0b001000_10;
        const AdminLockdown                                 = 0b001001_00;
        const AdminFabricZoningLookup                       = 0b001001_01;
        const AdminClearExportedNvmResourceConfiguration    = 0b001010_00;
        const AdminFabricZoningSend                         = 0b001010_01;
        const AdminCreateExportedNvmSubsystem               = 0b001010_10;
        const AdminManageExportedNvmSubsystem               = 0b001011_01;
        const AdminManageExportedNamespace                  = 0b001100_01;
        const AdminManageExportedPort                       = 0b001101_01;
        const AdminSendDiscoveryLogPage                     = 0b001110_01;
        const AdminTrackSend                                = 0b001111_01;
        const AdminTrackReceive                             = 0b001111_10;
        const AdminMigrationSend                            = 0b010000_01;
        const AdminMigrationReceive                         = 0b010000_10;
        const AdminControllerDataQueue                      = 0b010001_01;
        const AdminDoorbellBufferConfig                     = 0b011111_00;
        const AdminFabricsCommands                          = 0b011111_11;
        const AdminFormatNvm                                = 0b100000_00;
        const AdminSecuritySend                             = 0b100000_01;
        const AdminSecurityReceive                          = 0b100000_10;
        const AdminSanitize                                 = 0b100001_00;
        const AdminLoadProgram                              = 0b100001_01;
        const AdminGetLBAStatus                             = 0b100001_10;
        const AdminProgramActivationManagement              = 0b100010_00;
        const AdminMemoryRangeSetManagement                 = 0b100010_01;
        const AdminSanitizeNamespace                        = 0b100011_00;

        const CustomCommandBase                             = 0b110000_00;

        /*
            * NVM Express NVM Command Set Specification, Revision 1.1
            * Date: 2024.08.05-Ratified
        */

        const Write                                         = 0b000000_01;
        const Read                                          = 0b000000_10;
        const WriteUncorrectable                            = 0b000001_00;
        const Compare                                       = 0b000001_01;
        const WriteZeroes                                   = 0b000010_00;
        const DatasetManagement                             = 0b000010_01;
        const Verify                                        = 0b000011_00;
        const Copy                                          = 0b000110_01;

        /*
            * NVM Express Zoned Namespace Command Set Specification, Revision 1.4
            * Date: 2025.08.01-Ratified
        */

        const ZoneManagementSend                            = 0b011110_01;
        const ZoneManagementReceive                         = 0b011110_10;
        const ZoneManagementAppend                          = 0b011111_01;

        /*
            * NVM Express Key Value Command Set Specification, Revision 1.3
            * Date: 2025.08.01-Ratified
        */

        const KVStore                                       = 0b000000_01;
        const KVRetrieve                                    = 0b000000_10;
        const KVList                                        = 0b000001_10;
        const KVDelete                                      = 0b000100_00;
        const KVExist                                       = 0b000101_00;

        /*
            * NVM Express Subsystem Local Memory Command Set Specification, Revision 1.2
            * Date: 2025.08.01-Ratified
        */

        const MemoryCopy                                    = 0b000000_01;
        const MemoryRead                                    = 0b000000_10;
        const MemoryFill                                    = 0b000001_00;
        const MemoryWrite                                   = 0b000001_01;

        /*
            * NVM Express NVM Command Set Specification, Revision 1.2
            * Date: 2025.08.01-Ratified
        */

        #[doc(hidden)]
        const ExecuteProgram                                = 0b000000_01;

        /*
            * Custom Commands
        */

        const DmaAttach                                     = 0b110000_01;
    }

    impl NvmeCommandFlags: u8 {
        /*
            * Lowest two bits of the flags field (FUSE field in the spec):
        */

        /// Fused Operation, first command
        const FUSE_FIRST = 1 << 0;

        /// Fused Operation, second command
        const FUSE_SECOND = 1 << 1;

        /*
            * Highest two bits in the flags field (PSDT field in the spec):
        */

        /// Use SGLS for this transfer,
        /// If used, MPTR contains addr of single physical buffer (byte aligned).
        const SGL_METABUF = 1 << 6;

        /// Use SGLS for this transfer,
        /// If used, MPTR contains an address of an SGL segment containing
        /// exactly 1 SGL descriptor (qword aligned).
        const SGL_METASEG = 1 << 7;
    }
}

#[derive(
    Copy, Clone, Debug, Default, KnownLayout, Immutable, FromBytes, IntoBytes,
)]
#[repr(C, align(64))]
pub struct Entry {
    /// Command dword 00 (Command Opcode)
    pub opcode: NvmeCommandOpcode,
    /// Flags: fuse(2),rsvd0(4),psdt(2)
    pub flags: NvmeCommandFlags,
    /// Command Identifier
    pub cid: u16,

    /// Command dword 01 (Namespace Identifier)
    pub nsid: u32,
    /// Command dword 02
    pub cdw02: u32,
    /// Command dword 03
    pub cdw03: u32,

    /// Command dword 04-05 (Metadata Pointer)
    pub mptr: u64,
    /// Command dword 06-07 (Data Pointer)
    pub dptr: u64,

    /// Command dword 08
    pub cdw08: u32,
    /// Command dword 09
    pub cdw09: u32,
    /// Command dword 10
    pub cdw10: u32,
    /// Command dword 11
    pub cdw11: u32,
    /// Command dword 12
    pub cdw12: u32,
    /// Command dword 13
    pub cdw13: u32,
    /// Command dword 14
    pub cdw14: u32,
    /// Command dword 15
    pub cdw15: u32,
}
