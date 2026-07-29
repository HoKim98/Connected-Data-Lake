pub mod buf;
mod cq;
mod lower;
mod sq;
mod upper;

use core::{mem, pin::Pin};

pub use self::{cq::*, lower::*, sq::*, upper::*};

/// # Safety
///
/// The inner data's lifetime must be tracked by manual.
#[inline]
const unsafe fn erase_lifetime_ref<'a, T>(value: &T) -> Pin<&'a T>
where
    T: ?Sized,
{
    unsafe { Pin::new_unchecked(mem::transmute::<&T, &'a T>(value)) }
}

/// # Safety
///
/// The inner data's lifetime must be tracked by manual.
#[inline]
const unsafe fn erase_lifetime_mut<'a, T>(value: &mut T) -> Pin<&'a mut T>
where
    T: ?Sized,
{
    unsafe { Pin::new_unchecked(mem::transmute::<&mut T, &'a mut T>(value)) }
}
