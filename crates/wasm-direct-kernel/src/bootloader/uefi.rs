use core::ptr;

use uefi_raw::{
    Boolean, Handle, Status,
    protocol::console::SimpleTextOutputProtocol,
    table::{
        boot::{BootServices, MemoryType},
        system::SystemTable,
    },
};

use super::info::{BootInfo, BootSerialsInfo, SerialPortBuilder};

/// The number of UCS-2 code units of a NUL-terminated copy of `N` bytes.
const CSTR16_LEN<const N: usize>: usize = N + 1;

type Result<T> = ::core::result::Result<T, Status>;

macro_rules! uefi_call {
    ( $item:tt . $fn:ident ( $($arg:expr),* $(,)? ) ) => {{
        uefi_call!( $item.$fn($($arg),*) == Status::SUCCESS )
    }};
    ( $item:tt . $fn:ident ( $($arg:expr),* $(,)? ) == $expected:expr ) => {{
        let status = ($item.$fn)($($arg),*);
        if status == $expected {
            Ok(())
        } else {
            Err(status)
        }
    }};
    ( @method $item:tt . $fn:ident ( $($arg:expr),* $(,)? ) ) => {{
        uefi_call!( $item.$fn($item, $($arg),*) )
    }};
}

/// # Safety
///
/// The item pointer should be valid.
#[inline]
const unsafe fn try_get<'a, T>(item: *mut T) -> Result<&'a mut T> {
    unsafe { item.as_mut() }.ok_or(Status::NOT_FOUND)
}

#[inline]
const fn to_cstr16<const N: usize>(
    bytes: &[u8; N],
) -> [u16; ::core::gca!(CSTR16_LEN::<N>)]
where
    [(); ::core::gca!(CSTR16_LEN::<N>)]:,
{
    let mut out = [0; ::core::gca!(CSTR16_LEN::<N>)];
    let mut index = 0;
    while index < N {
        out[index] = bytes[index].into();
        index += 1;
    }
    out
}

fn load_image_from_current(
    boot_services: &mut BootServices,
    stdout: &mut SimpleTextOutputProtocol,
) -> Result<usize> {
    // Read the memory map size
    {
        let message = to_cstr16(b"[UEFI] Read the current memory map size\n");
        // SAFETY: Valid stdout
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    let mut map_size = 0;
    let mut map_key = 0;
    let mut desc_size = 0;
    let mut desc_ver = 0;
    unsafe {
        let expected = Status::BUFFER_TOO_SMALL;
        uefi_call!(
            boot_services.get_memory_map(
                &mut map_size,
                ptr::null_mut(),
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            ) == expected
        )?
    }

    // Reserve some descriptor space
    map_size += desc_size * 8;

    // Allocate an image memory pool
    {
        let message = to_cstr16(b"[UEFI] Allocate an image memory pool\n");
        // SAFETY: Valid stdout
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? };
    }
    let mut buffer = ptr::null_mut();
    // SAFETY: Valid memory map size
    unsafe {
        let memory_type = MemoryType::LOADER_DATA;
        uefi_call!(boot_services.allocate_pool(
            memory_type,
            map_size,
            &mut buffer
        ))?
    }

    // Load the image memory map
    {
        let message = to_cstr16(b"[UEFI] Load the image memory map\n");
        // SAFETY: Valid stdout
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    // SAFETY: Valid memory map buffer
    unsafe {
        let buffer = buffer.cast();
        uefi_call!(boot_services.get_memory_map(
            &mut map_size,
            buffer,
            &mut map_key,
            &mut desc_size,
            &mut desc_ver,
        ))?
    }

    // Complete loading an image
    Ok(map_key)
}

#[inline]
fn try_efi_image_entry_point(
    image_handle: Handle,
    system_table: &mut SystemTable,
) -> Result<()> {
    // Do nothing if the system table is empty
    // SAFETY: The `system_table` pointer should be valid
    let system_table = unsafe { try_get(system_table)? };

    // Take a stdio
    // SAFETY: Valid system table
    let stdout = unsafe { try_get(system_table.stdout)? };

    // Reset the screen
    // SAFETY: Valid stdout
    unsafe {
        let extended_verification = Boolean::FALSE;
        uefi_call!(@method stdout.reset(extended_verification))?
    }

    // Do nothing if the boot services table is empty
    {
        let message = to_cstr16(b"[UEFI] Load boot services\n");
        // SAFETY: Valid stdout
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    // SAFETY: Valid system table
    let boot_services = unsafe { try_get(system_table.boot_services)? };

    // Load an image
    let image_map_key = load_image_from_current(boot_services, stdout)?;

    // Collect boot information
    let boot_info = BootInfo {
        #[cfg(target_arch = "x86_64")]
        serials: BootSerialsInfo {
            com1: super::info::X86SerialPort::init(crate::consts::COM1_PORT),
        },
    };

    // Exit boot services
    // NOTE: We cannot use boot services unless failed
    for _ in 0..2 {
        // SAFETY: Valid memory map key
        let status = unsafe {
            (boot_services.exit_boot_services)(image_handle, image_map_key)
        };
        if status == Status::SUCCESS {
            crate::init(boot_info) // -> !
        }
    }

    // Reset
    {
        let message = to_cstr16(b"[UEFI] Failed to boot\n");
        // SAFETY: Valid stdout
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    Err(Status::ABORTED)

    // SAFETY: Valid system table
    // let runtime_services = unsafe { try_get(system_table.runtime_services)?
    // }; unsafe {
    //     let rt = ResetType::SHUTDOWN;
    //     let status = Status::ABORTED;
    //     let data_size = 0;
    //     let data = ptr::null();
    //     (runtime_services.reset_system)(rt, status, data_size, data)
    // }
}

/// This is the main entry point for a UEFI Image.
/// This entry point is the same for UEFI applications and UEFI drivers.
///
/// The most significant parameter that is passed to an image is a pointer to
/// the [SystemTable] (see definition immediately below), the main entry point
/// for a UEFI Image. The [SystemTable] contains pointers to the active console
/// devices, a pointer to the Boot Services Table, a pointer to the Runtime
/// Services Table, and a pointer to the list of system configuration tables
/// such as ACPI, SMBIOS, and the SAL [SystemTable]. This section describes the
/// [SystemTable] in detail.
#[cfg(target_os = "uefi")]
#[cold]
#[unsafe(export_name = "efi_main")]
pub extern "efiapi" fn efi_image_entry_point(
    image_handle: Handle,
    system_table: &mut SystemTable,
) -> Status {
    match try_efi_image_entry_point(image_handle, system_table) {
        Ok(()) => Status::SUCCESS,
        Err(status) => status,
    }
}
