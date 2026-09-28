// SPDX-License-Identifier: GPL-2.0
//! Narrow Linux 6.8 allocation and exposed-address adapter.
use core::ops::{Deref, DerefMut};
use kernel::prelude::*;

pub(crate) const GFP_KERNEL: u32 = 0;

pub(crate) struct KBox<T>(Box<T>);

impl<T> KBox<T> {
    pub(crate) fn new(value: T, _flags: u32) -> core::result::Result<Self, core::alloc::AllocError> {
        Box::try_new(value).map(Self)
    }

    pub(crate) fn into_raw(this: Self) -> *mut T {
        Box::into_raw(this.0)
    }

    pub(crate) unsafe fn from_raw(raw: *mut T) -> Self {
        Self(unsafe { Box::from_raw(raw) })
    }
}

impl<T> Deref for KBox<T> {
    type Target = T;
    fn deref(&self) -> &T { &self.0 }
}

impl<T> DerefMut for KBox<T> {
    fn deref_mut(&mut self) -> &mut T { &mut self.0 }
}

pub(crate) trait Address { fn as_usize(self) -> usize; }
impl Address for u64 { fn as_usize(self) -> usize { self as usize } }
impl Address for usize { fn as_usize(self) -> usize { self } }
pub(crate) fn ptr_const<T>(address: impl Address) -> *const T { address.as_usize() as *const T }
pub(crate) fn ptr_mut<T>(address: impl Address) -> *mut T { address.as_usize() as *mut T }
