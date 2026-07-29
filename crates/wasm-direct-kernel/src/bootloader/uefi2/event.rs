use core::ffi::c_void;

/// EFI event pointer.
///
#[repr(transparent)]
pub(super) struct EfiEvent(*mut c_void);
