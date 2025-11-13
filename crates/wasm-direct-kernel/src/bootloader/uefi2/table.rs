use super::{
    console::{EfiSimpleTextInputProtocol, EfiSimpleTextOutputProtocol},
    handle::EfiHandle,
};

/// Data structure that precedes all of the standard EFI table types.
///
/// The data type [EfiTableHeader] is the data structure that precedes all of the standard EFI table types.
/// It includes a signature that is unique for each table type,
/// a revision of the table that may be updated as extensions are added to the EFI table types,
/// and a 32-bit CRC so a consumer of an EFI table type can validate the contents of the EFI table.
///
#[repr(C)]
struct EfiTableHeader {
    /// A 64-bit signature that identifies the type of table that follows.
    /// Unique signatures have been generated for the [EfiSystemTable],
    /// the [EfiBootServicesTable], and the [EFIRuntimeServicesTable].
    signature: u64,

    /// The revision of the EFI Specification to which this table conforms.
    /// The upper 16 bits of this field contain the major revision value,
    /// and the lower 16 bits contain the minor revision value.
    /// The minor revision values are binary coded decimals and are limited to the range of 00..99.
    ///
    /// When printed or displayed UEFI spec revision is referred as
    /// `(Major revision).(Minor revision upper decimal).(Minor revision lower decimal)` or
    /// `(Major revision).(Minor revision upper decimal)` in case Minor revision lower decimal is set to 0.
    /// For example:
    ///
    /// - Specification with the revision value `((2<<16) | (30))` would be referred as 2.3;
    /// - A specification with the revision value `((2<<16) | (31))` would be referred as 2.3.1
    revision: u32,

    /// The size, in bytes, of the entire table including the FI_TABLE_HEADER.
    header_size: u32,

    /// The 32-bit CRC for the entire table.
    /// This value is computed by setting this field to `0`,
    /// and computing the 32-bit CRC for `header_size` bytes.
    crd32: u32,

    /// Reserved field that must be set to `0`.
    reserved: u32,
}

/// Contains pointers to the runtime and boot services tables.
///
/// UEFI uses the [EfiSystemTable], which contains pointers to the runtime and boot services tables.
/// The definition for this table is shown in the following code fragments.
/// Except for the table header, all elements in the service tables are pointers to functions as defined in Services
/// — Boot Services and Services — Runtime Services .
/// Prior to a call to [EfiBootServices::exit], all of the fields of the [EfiSystemTable] are valid.
/// After an operating system has taken control of the platform with a call to [EfiBootServices::exit],
/// only the `hdr`, `firmware_vendor`, `firmware_revision`, `runtime_services`,
/// `number_of_table_entries`, and `configuration_table` fields are valid.
///
#[repr(C)]
pub(super) struct EfiSystemTable<'a> {
    /// The table header for the [EfiSystemTable].
    /// This header contains the `signature` and `revision` values
    /// along with the size of the [EfiSystemTable] structure and a 32-bit CRC to verify
    /// that the contents of the [EfiSystemTable] are valid.
    hdr: EfiTableHeader,

    /// A pointer to a null terminated string that identifies the vendor that produces the system firmware for the platform.
    firmware_vendor: u16,

    /// A firmware vendor specific value that identifies the revision of the system firmware for the platform.
    firmware_revision: u32,

    /// The handle for the active console input device.
    /// This handle must support [EfiSimpleTextInputProtocol] and [EfiSimpleTextOutputProtocol].
    /// If there is no active console, these protocols must still be present.
    console_in_handle: EfiHandle,

    /// A pointer to the [EfiSimpleTextInputProtocol] interface that is associated with `console_in_handle`.
    con_in: EfiSimpleTextInputProtocol<'a>,

    /// The handle for the active console output device.
    /// This handle must support the [EfiSimpleTextOutputProtocol].
    ///
    /// If there is no active console, this protocol must still be present.
    console_out_handle: EfiHandle,

    /// A pointer to the [EfiSimpleTextOutputProtocol] interface that is associated with `console_out_handle`.
    con_out: EfiSimpleTextOutputProtocol<'a>,

    /// The handle for the active standard error console device.
    /// This handle must support the [EfiSimpleTextOutputProtocol].
    /// If there is no active console, this protocol must still be present.
    standard_error_handle: EfiHandle,

    /// A pointer to the [EfiSimpleTextOutputProtocol] interface that is associated with `standard_error_handle`.
    std_err: EfiSimpleTextOutputProtocol<'a>,

    /// A pointer to the [EfiRuntimeServices].
    runtime_services: &'a mut EfiRuntimeServices,

    /// A pointer to the [EfiBootServices]. See ref:efi-boot-services-table_efi_system_table.
    boot_services: &'a mut EfiBootServices,

    /// The number of system configuration tables in the buffer `configuration_table`.
    number_of_table_entries: usize,

    /// A pointer to the system configuration tables.
    /// The number of entries in the table is `number_of_table_entries`.
    configuration_table: EfiConfigurationTable,
}
