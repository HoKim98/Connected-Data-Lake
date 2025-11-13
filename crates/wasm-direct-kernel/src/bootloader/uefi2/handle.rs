use core::ffi::c_void;

/// The allocated handle for the UEFI image.
///
pub(super) struct EfiHandle(*mut c_void);
