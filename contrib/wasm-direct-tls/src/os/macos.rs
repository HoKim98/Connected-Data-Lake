//! The macOS trust store and its Core Foundation objects.

use core::ffi::c_void;

// Security exposes the system trust anchors as an array of certificates.
// File operations cannot enumerate that store, and a PEM file only reflects
// the certificates present when that file was generated.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    pub(crate) fn SecTrustCopyAnchorCertificates(
        anchors: *mut *const c_void,
    ) -> i32;
    pub(crate) fn SecCertificateCopyData(
        certificate: *const c_void,
    ) -> *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub(crate) fn CFArrayGetCount(array: *const c_void) -> isize;
    pub(crate) fn CFArrayGetValueAtIndex(
        array: *const c_void,
        index: isize,
    ) -> *const c_void;
    pub(crate) fn CFDataGetLength(data: *const c_void) -> isize;
    pub(crate) fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
    pub(crate) fn CFRelease(object: *const c_void);
}
