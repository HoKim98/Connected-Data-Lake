use core::mem;

/// # Safety
///
/// The lifetime must be handled carefully.
#[inline]
pub(super) unsafe fn erase_lifetime_ref<'a, T: ?Sized>(x: &T) -> &'a T {
    unsafe { mem::transmute::<&T, &'a T>(x) }
}

/// # Safety
///
/// The lifetime must be handled carefully.
#[inline]
pub(super) unsafe fn erase_lifetime_mut<'a, T: ?Sized>(x: &mut T) -> &'a mut T {
    unsafe { mem::transmute::<&mut T, &'a mut T>(x) }
}
