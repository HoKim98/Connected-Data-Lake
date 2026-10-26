//! Validate the pinned driver's Authenticode chain without network access.

use core::{mem::size_of, ptr::null_mut};
use wasm_direct_core::{
    error::{Error, bail},
    result::Result,
};
use windows_sys::Win32::Security::{
    Cryptography::{
        CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_PROV_SYSTEM_W,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, CertAddCertificateContextToStore,
        CertCloseStore, CertOpenStore,
    },
    WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE, WTHelperGetProvCertFromChain,
        WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
        WinVerifyTrust,
    },
};

use super::{super::consts::TRUSTED_PUBLISHER, wide};

pub(crate) fn publisher(path: &str) -> Result<()> {
    let path = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        ..unsafe { core::mem::zeroed() }
    };
    let mut trust = Trust(WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..unsafe { core::mem::zeroed() }
    });
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            null_mut(),
            &mut action,
            core::ptr::from_mut(&mut trust.0).cast(),
        )
    };
    if status != 0 {
        bail!(PermissionDenied, "driver Authenticode: {status:#x}");
    }
    let provider =
        unsafe { WTHelperProvDataFromStateData(trust.0.hWVTStateData) };
    if provider.is_null() {
        return Err(Error::last_os_error());
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
    if signer.is_null() {
        return Err(Error::last_os_error());
    }
    let certificate = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if certificate.is_null() {
        return Err(Error::last_os_error());
    }
    let name = wide(TRUSTED_PUBLISHER);
    let store = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            name.as_ptr().cast(),
        )
    };
    if store.is_null() {
        return Err(Error::last_os_error());
    }
    let added = unsafe {
        CertAddCertificateContextToStore(
            store,
            (*certificate).pCert,
            CERT_STORE_ADD_REPLACE_EXISTING,
            null_mut(),
        )
    };
    let result = match added {
        0 => Err(Error::last_os_error()),
        _ => Ok(()),
    };
    unsafe { CertCloseStore(store, 0) };
    result
}

struct Trust(WINTRUST_DATA);

impl Drop for Trust {
    fn drop(&mut self) {
        self.0.dwStateAction = WTD_STATEACTION_CLOSE;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        unsafe {
            WinVerifyTrust(
                null_mut(),
                &mut action,
                core::ptr::from_mut(&mut self.0).cast(),
            )
        };
    }
}
