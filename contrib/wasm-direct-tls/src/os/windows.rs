//! The external items of Windows that `Trust` must use.

use core::ffi::c_void;

// 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import
// 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: Windows keeps the trusted root certification authorities in the
// registry, one value per certificate
// (`SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\<thumbprint>`
// of the machine and of the user), inside the hive file
// `C:\Windows\System32\config\SOFTWARE` that the kernel holds (an open of it
// answers "being used by another process" in DataPond-VM); no certificate
// bundle file stands on the machine (zero `.pem` and `.crt` files under
// `C:\Windows\System32` there). wasm-direct-core offers no registry or
// certificate store work: its builtins are clock, epipe, fs, fs_stream,
// pipe, process, process_pipe, socket, socket_stream, stdio and time. The
// process builtins reach the store through a start of `certutil -store
// -silent ROOT` (85.2 ms for each start in DataPond-VM, 20 starts, a text
// dump in place of the encodings) or of `powershell` writing each encoding
// in base64 (779 ms for each, 5 starts), against 14.9 ms for an in-process
// read of the same store there through .NET (20 reads, 23 certificates), so
// the in-process calls of crypt32 take the work.
#[link(name = "crypt32")]
unsafe extern "system" {
    /// Opens the system store named `protocol`, UTF-16 with its NUL, under
    /// the provider `provider`, and answers its handle, or null when it
    /// stays closed (CertOpenSystemStoreW of wincrypt.h).
    pub(crate) unsafe fn CertOpenSystemStoreW(
        provider: usize,
        protocol: *const u16,
    ) -> *mut c_void;

    /// Answers the certificate of `store` after `previous`, the first one
    /// for a null `previous`, and frees `previous`; null after the last
    /// (CertEnumCertificatesInStore of wincrypt.h).
    pub(crate) unsafe fn CertEnumCertificatesInStore(
        store: *mut c_void,
        previous: *const CertContext,
    ) -> *const CertContext;

    /// Closes `store` under `flags` (CertCloseStore of wincrypt.h).
    pub(crate) unsafe fn CertCloseStore(store: *mut c_void, flags: u32) -> i32;
}

/// One certificate of a store (`CERT_CONTEXT` of wincrypt.h).
#[repr(C)]
pub(crate) struct CertContext {
    /// The encoding type of the certificate.
    pub(crate) encoding: u32,
    /// The encoded certificate.
    pub(crate) encoded: *const u8,
    /// The bytes of the encoded certificate.
    pub(crate) length: u32,
    /// The decoded fields of the certificate.
    pub(crate) info: *const c_void,
    /// The store of the certificate.
    pub(crate) store: *mut c_void,
}
