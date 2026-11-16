//! Query the Windows Installer inventory without creating marker files.

mod trust;
pub(super) use trust::publisher;

use alloc::{string::String, vec::Vec};
use core::ptr::null;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, ERROR_UNKNOWN_PRODUCT},
    System::ApplicationInstallationAndServicing::{
        MSIINSTALLCONTEXT_MACHINE, MsiCloseHandle, MsiDatabaseOpenViewW,
        MsiGetProductInfoExW, MsiOpenDatabaseW, MsiRecordGetStringW,
        MsiViewExecute, MsiViewFetch,
    },
};

use super::consts::*;

struct Handle(u32);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { MsiCloseHandle(self.0) };
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn checked(code: u32) -> Result<()> {
    if code != ERROR_SUCCESS {
        bail!(Other, "Windows Installer query: {code}");
    }
    Ok(())
}

fn property(database: &Handle, query: &str) -> Result<String> {
    let mut view = 0;
    checked(unsafe {
        MsiDatabaseOpenViewW(database.0, wide(query).as_ptr(), &mut view)
    })?;
    let view = Handle(view);
    checked(unsafe { MsiViewExecute(view.0, 0) })?;
    let mut record = 0;
    checked(unsafe { MsiViewFetch(view.0, &mut record) })?;
    let record = Handle(record);
    let mut value = [0; MSI_PROPERTY_UNITS];
    let mut length = value.len() as u32;
    checked(unsafe {
        MsiRecordGetStringW(record.0, 1, value.as_mut_ptr(), &mut length)
    })?;
    String::from_utf16(&value[..length as usize])
        .map_err(|_| ErrorKind::InvalidData.into())
}

pub(super) fn installed(package: &str) -> Result<bool> {
    let mut database = 0;
    // MSIDBOPEN_READONLY is zero. No transaction or repair is started.
    checked(unsafe {
        MsiOpenDatabaseW(wide(package).as_ptr(), null(), &mut database)
    })?;
    let database = Handle(database);
    let product = wide(&property(&database, MSI_CODE_QUERY)?);
    let expected = property(&database, MSI_VERSION_QUERY)?;
    let mut version = [0; MSI_PROPERTY_UNITS];
    let mut length = version.len() as u32;
    let status = unsafe {
        MsiGetProductInfoExW(
            product.as_ptr(),
            null(),
            MSIINSTALLCONTEXT_MACHINE,
            wide(MSI_INSTALLED_VERSION).as_ptr(),
            version.as_mut_ptr(),
            &mut length,
        )
    };
    if status == ERROR_UNKNOWN_PRODUCT {
        return Ok(false);
    }
    checked(status)?;
    Ok(String::from_utf16(&version[..length as usize])
        .map_err(|_| ErrorKind::InvalidData)?
        == expected)
}
