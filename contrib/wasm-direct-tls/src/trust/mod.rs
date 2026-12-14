//! The certificate authorities the machine trusts for TLS servers.

mod consts;

use alloc::vec::Vec;
use core::ops::Deref;

use wasm_direct_core::result::Result;

use crate::certificate::Certificate;

// 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다." and "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint
// 를 가진다." and "버전은 get.mobilex.kr 에서 공표하며"
/// The certificate authorities the machine trusts for TLS servers, the DER
/// certificates of its store in store order that `Certificate` reads (keys
/// of the kinds ring accepts, under any signature): the first certificate
/// authority bundle or directory configured by the Linux process, the
/// Linux system bundle when neither is configured, the
/// system trust anchors on macOS, and the `ROOT` system store on Windows.
/// `Deref<Target = [Vec<u8>]>` reads them as the `authorities` of a
/// `Client`.
pub struct Trust {
    authorities: Vec<Vec<u8>>,
}

impl Trust {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Reads the certificate authorities of the machine, keeps those that
    /// `Certificate` reads and writes one log line with the kept and the
    /// skipped counts; a machine without a bundle answers `NotFound`, a
    /// bundle out of PEM form the faults of `Pem`.
    pub async fn open() -> Result<Self> {
        let mut authorities = Self::machine().await?;
        let total = authorities.len();
        authorities.retain(|authority| Certificate::decode(authority).is_ok());
        let kept = authorities.len();
        ::wasm_direct_core::tracing::info!(
            "The trust store keeps {kept} certificate authorities and skips {}",
            total - kept,
        );
        Ok(Self { authorities })
    }
}

impl Deref for Trust {
    type Target = [Vec<u8>];

    fn deref(&self) -> &[Vec<u8>] {
        &self.authorities
    }
}

cfg_select! {
    target_os = "macos" => {
        use core::{ptr, slice};

        use wasm_direct_core::error::bail;

        use crate::os::macos::{
            CFArrayGetCount, CFArrayGetValueAtIndex, CFDataGetBytePtr,
            CFDataGetLength, CFRelease, SecCertificateCopyData,
            SecTrustCopyAnchorCertificates,
        };

        impl Trust {
            /// Reads the DER encodings of the system trust anchors.
            async fn machine() -> Result<Vec<Vec<u8>>> {
                let mut anchors = ptr::null();
                // SAFETY: The output slot stays valid for the call. On
                // success, Security transfers ownership of the array.
                let status =
                    unsafe { SecTrustCopyAnchorCertificates(&mut anchors) };
                if status != 0 || anchors.is_null() {
                    bail!(
                        Other,
                        "could not read the system trust anchors ({status})"
                    );
                }

                let mut authorities = Vec::new();
                // SAFETY: The array stays owned throughout the iteration.
                // Its entries are Security certificates, and each data
                // object stays owned until its DER bytes have been copied.
                unsafe {
                    for index in 0..CFArrayGetCount(anchors) {
                        let certificate =
                            CFArrayGetValueAtIndex(anchors, index);
                        let data = SecCertificateCopyData(certificate);
                        if data.is_null() {
                            continue;
                        }
                        let length = CFDataGetLength(data);
                        let bytes = CFDataGetBytePtr(data);
                        if length > 0 && !bytes.is_null() {
                            authorities.push(
                                slice::from_raw_parts(bytes, length as usize)
                                    .to_vec(),
                            );
                        }
                        CFRelease(data);
                    }
                    CFRelease(anchors);
                }
                Ok(authorities)
            }
        }
    }
    windows => {
        use core::{ptr, slice};

        use wasm_direct_core::{error::bail, primitive::Primitive};

        use crate::os::windows::{
            CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW,
        };

        use self::consts::{CLOSE, PROVIDER, ROOT};

        impl Trust {
            /// Answers the encoded certificates of the `ROOT` system store
            /// through one enumeration of the store.
            async fn machine() -> Result<Vec<Vec<u8>>> {
                // SAFETY: The default provider and a name with its NUL open
                // the system store.
                let store =
                    unsafe { CertOpenSystemStoreW(PROVIDER, ROOT.as_ptr()) };
                if store.is_null() {
                    bail!(NotFound, "the ROOT system store");
                }
                let mut authorities = Vec::new();
                let mut context = ptr::null();
                // SAFETY: The store stays open, and each context passes back
                // to the enumeration, which frees it; a null one ends it.
                while let Some(certificate) = unsafe {
                    context = CertEnumCertificatesInStore(store, context);
                    context.as_ref()
                } {
                    let length = certificate.length.to_usize_or_max();
                    // SAFETY: The context holds its encoding of `length` bytes.
                    let encoded = unsafe {
                        slice::from_raw_parts(certificate.encoded, length)
                    };
                    authorities.push(encoded.to_vec());
                }
                // SAFETY: The enumeration ended, so the store holds no open
                // context.
                unsafe { CertCloseStore(store, CLOSE) };
                Ok(authorities)
            }
        }
    }
    _ => {
        #[cfg(target_os = "linux")]
        use wasm_direct_core::fs;
        #[cfg(not(target_os = "linux"))]
        use wasm_direct_core::{
            error::{ErrorKind, bail},
            fs,
            path::PathBuf,
        };

        use crate::pem::Pem;

        use self::consts::BUNDLES;

        impl Trust {
            /// Reads the process's trust configuration or the OS bundle.
            async fn machine() -> Result<Vec<Vec<u8>>> {
                #[cfg(target_os = "linux")]
                {
                    let environment = trust_environment().await?;
                    if let Some(bundle) =
                        trust_path(&environment, b"SSL_CERT_FILE=")
                    {
                        let path =
                            wasm_direct_core::path::PathBuf::try_new(bundle)?;
                        let text = fs::read(&path).await?;
                        return Ok(Pem::decode(&text)?.to_vec());
                    }
                    if let Some(directories) =
                        trust_path(&environment, b"SSL_CERT_DIR=")
                    {
                        return read_trust_directories(directories).await;
                    }
                    let text =
                        wasm_direct_host::mounts::Mounts::read_system_file(
                            BUNDLES,
                        )
                        .await?;
                    Ok(Pem::decode(&text)?.to_vec())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    for &bundle in BUNDLES {
                        match fs::read(&PathBuf::try_new(bundle)?).await {
                            Ok(text) => return Ok(Pem::decode(&text)?.to_vec()),
                            Err(error)
                                if *error.kind() == ErrorKind::NotFound => {}
                            Err(error) => return Err(error),
                        }
                    }
                    bail!(NotFound, "zero certificate authority bundles")
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn trust_environment() -> Result<Vec<u8>> {
    use wasm_direct_core::{
        builtins::pipe,
        error::{ErrorKind, bail},
        fd::AsRawFd,
        fs::{File, FileOptions},
    };
    use wasm_direct_host::mounts::Mounts;

    let procfs = match Mounts::read().await.and_then(|mounts| mounts.procfs()) {
        Ok(procfs) => procfs,
        Err(error)
            if matches!(
                *error.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let path = procfs.join("self/environ");
    let file = match File::open(&path, FileOptions::default().read_only()).await
    {
        Ok(file) => file,
        Err(error)
            if matches!(
                *error.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let read = async {
        let mut bytes = Vec::new();
        loop {
            let Ok(offset) = i64::try_from(bytes.len()) else {
                bail!(InvalidData, "the process environment is too large");
            };
            if pipe::pread(file.as_raw_fd(), offset, &mut bytes, 4096, false)
                .await?
                == 0
            {
                break Ok(bytes);
            }
        }
    }
    .await;
    let closed = file.close().await;
    let environment = read?;
    closed?;
    Ok(environment)
}

#[cfg(target_os = "linux")]
fn trust_path<'a>(environment: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    environment
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(key))
        .filter(|path| !path.is_empty())
}

#[cfg(target_os = "linux")]
async fn read_trust_directories(directories: &[u8]) -> Result<Vec<Vec<u8>>> {
    use core::pin::pin;

    use wasm_direct_core::{
        builtins::fs_stream::listdir, error::ErrorKind, fs, futures::StreamExt,
        path::PathBuf,
    };

    let mut authorities = Vec::new();
    for directory in directories
        .split(|byte| *byte == b':')
        .filter(|path| !path.is_empty())
    {
        let directory = PathBuf::try_new(directory)?;
        let entries = match listdir(&directory).await {
            Ok(entries) => entries,
            Err(error) if *error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let mut entries = pin!(entries);
        while let Some(entry) = entries.next().await {
            let entry = entry?;
            let Ok(name) = entry.name() else { continue };
            let Ok(name) = name.to_str() else {
                continue;
            };
            // OpenSSL stores trusted certificates as hash.number entries.
            // Revocation lists use hash.rnumber and are a separate format.
            let Some((hash, index)) = name.split_once('.') else {
                continue;
            };
            if hash.len() != 8
                || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                || index.is_empty()
                || !index.bytes().all(|byte| byte.is_ascii_digit())
            {
                continue;
            }
            let text = match fs::read(&directory.join(name)).await {
                Ok(text) => text,
                Err(error) if *error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            authorities.extend(crate::pem::Pem::decode(&text)?.iter().cloned());
        }
    }
    if authorities.is_empty() {
        return Err(ErrorKind::NotFound.into());
    }
    Ok(authorities)
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{RuntimeBuilder, default::TryDefault};

    use crate::certificate::Certificate;

    use super::Trust;

    /// The machine trusts at least one certificate authority; each one that
    /// the trust store keeps reads as a `Certificate`, a trust anchor taken
    /// by its name and its key (RFC 5280 clause 6.1.1 (d)), and at least one
    /// of them reads as signed by its own key, so the bytes of the encodings
    /// stand as the store holds them; a second read answers the same
    /// authorities in the same order.
    #[test]
    fn authorities_of_this_machine() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let trust = Trust::open().await.unwrap();
            let mut own = usize::MIN;
            for authority in trust.iter() {
                let certificate = Certificate::decode(authority).unwrap();
                own += usize::from(certificate.issued_by(&certificate).is_ok());
            }
            assert!(own > usize::MIN);
            let again = Trust::open().await.unwrap();
            assert_eq!(*trust, *again);
        })
    }
}
