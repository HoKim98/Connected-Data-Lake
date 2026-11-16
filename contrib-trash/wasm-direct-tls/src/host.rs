//! Whole reads of host files: the resolver configuration and the trust
//! bundle.

use alloc::vec::Vec;

use wasm_direct_core::{fs, path::PathBuf, result::Result};

/// Reads a whole host file.
pub(crate) async fn read(path: &str) -> Result<Vec<u8>> {
    fs::read(&PathBuf::try_from(path)?).await
}

/// System certificate authorities: a PEM bundle on Unix, certificate stores on Windows.
pub(crate) async fn trust() -> Result<Vec<u8>> {
    cfg_select! {
        windows => {
            use base64::{Engine, engine::general_purpose::STANDARD};
            use wasm_direct_core::error::ErrorKind;
            use windows_sys::Win32::Security::Cryptography::{
                CertCloseStore, CertEnumCertificatesInStore,
                CertOpenSystemStoreW,
            };
            let mut pem = Vec::new();
            for name in ["ROOT", "CA"] {
                let name: Vec<u16> =
                    name.encode_utf16().chain(core::iter::once(0)).collect();
                // SAFETY: the null-terminated store name is owned; each
                // certificate is copied while the enumeration keeps it live,
                // then the store is closed.
                unsafe {
                    let store = CertOpenSystemStoreW(0, name.as_ptr());
                    if store.is_null() {
                        return Err(ErrorKind::PermissionDenied.into());
                    }
                    let mut certificate = core::ptr::null();
                    loop {
                        certificate =
                            CertEnumCertificatesInStore(store, certificate);
                        if certificate.is_null() {
                            break;
                        }
                        let bytes = core::slice::from_raw_parts(
                            (*certificate).pbCertEncoded,
                            usize::try_from((*certificate).cbCertEncoded)
                                .unwrap_or(0),
                        );
                        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
                        pem.extend_from_slice(
                            STANDARD.encode(bytes).as_bytes(),
                        );
                        pem.extend_from_slice(b"\n-----END CERTIFICATE-----\n");
                    }
                    CertCloseStore(store, 0);
                }
            }
            Ok(pem)
        }
        _ => read(crate::consts::handshake::TRUST_BUNDLE).await,
    }
}
