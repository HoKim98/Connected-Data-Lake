mod console;
mod event;
mod handle;
mod status;
mod table;

use core::ptr;

use self::{handle::EfiHandle, status::EfiStatus, table::EfiSystemTable};

/// The number of UCS-2 code units of a NUL-terminated copy of `N` bytes.
const CSTR16_LEN<const N: usize>: usize = N + 1;

type Result<T> = ::core::result::Result<T, EfiStatus>;

macro_rules! uefi_call {
    ( $item:tt . $fn:ident ( $($arg:expr),* $(,)? ) ) => {{
        uefi_call!( $item.$fn($($arg),*) == EfiStatus::Success )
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
const unsafe fn get_or_abort<'a, T>(item: *mut T) -> Result<&'a mut T> {
    unsafe { item.as_mut() }.ok_or(EfiStatus::Aborted)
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
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    let mut map_size = 0;
    let mut map_key = 0;
    let mut desc_size = 0;
    let mut desc_ver = 0;
    unsafe {
        let expected = EfiStatus::BufferTooSmall;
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
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    let mut buffer = ptr::null_mut();
    unsafe {
        // SAFETY: Valid memory map size
        uefi_call!(boot_services.allocate_pool(
            MemoryType::LOADER_DATA,
            map_size,
            &mut buffer
        ))?
    }

    {
        let message = to_cstr16(b"[UEFI] Load the image memory map\n");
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
    image_handle: EfiHandle,
    system_table: &mut EfiSystemTable,
) -> Result<()> {
    // Do nothing if the system table is empty
    // SAFETY: The `system_table` pointer should be valid
    let system_table = unsafe { get_or_abort(system_table)? };

    // Take a stdio
    // SAFETY: Valid system table
    let stdout = unsafe { get_or_abort(system_table.stdout)? };

    // Reset the screen
    // SAFETY: Valid call
    unsafe {
        let extended_verification = false;
        uefi_call!(@method stdout.reset(extended_verification))?
    }

    // Do nothing if the boot services table is empty
    // SAFETY: Valid system table
    {
        let message = to_cstr16(b"[UEFI] Load boot services\n");
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    let boot_services = unsafe { get_or_abort(system_table.boot_services)? };

    // Load an image
    let image_map_key = load_image_from_current(boot_services, stdout)?;

    // Exit boot services
    // SAFETY: Valid memory map key
    {
        let message =
            to_cstr16(b"[UEFI] Done; Disable VGA and Enter to the kernel\n");
        unsafe { uefi_call!(@method stdout.output_string(message.as_ptr()))? }
    }
    unsafe {
        uefi_call!(
            boot_services.exit_boot_services(image_handle, image_map_key)
        )?
    }

    crate::main()
}

/// This is the main entry point for a UEFI Image.
/// This entry point is the same for UEFI applications and UEFI drivers.
///
/// The most significant parameter that is passed to an image is a pointer to
/// the [EfiSystemTable] (see definition immediately below), the main entry
/// point for a UEFI Image. The [EfiSystemTable] contains pointers to the active
/// console devices, a pointer to the Boot Services Table, a pointer to the
/// Runtime Services Table, and a pointer to the list of system configuration
/// tables such as ACPI, SMBIOS, and the SAL [EfiSystemTable]. This section
/// describes the [EfiSystemTable] in detail.
#[cfg(target_os = "uefi")]
#[cold]
#[unsafe(export_name = "efi_main")]
pub extern "efiapi" fn efi_image_entry_point(
    image_handle: EfiHandle,
    system_table: &mut EfiSystemTable,
) -> EfiStatus {
    match try_efi_image_entry_point(image_handle, system_table) {
        Ok(()) => EfiStatus::Success,
        Err(status) => status,
    }
}
