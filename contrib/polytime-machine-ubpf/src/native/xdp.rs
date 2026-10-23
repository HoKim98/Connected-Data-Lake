//! Linear XDP frame geometry and synchronous packet adjustment helpers.

use super::NativeHelper;
use core::{ffi::c_void, ptr};
use std::string::String;

/// Allocation dimensions supplied by the target's frame owner.
#[derive(Clone, Copy, Debug)]
pub struct XdpLayout {
    pub headroom: usize,
    pub frame_bytes: usize,
    pub frame_prefix_bytes: usize,
    pub reserved_tail_bytes: usize,
    pub metadata_limit: usize,
}

/// A view of the live UAPI fields and their disjoint packet allocation.
#[derive(Clone, Copy)]
pub struct XdpBuffer {
    context: *mut u8,
    lower: usize,
    upper: usize,
    metadata_limit: usize,
}

impl XdpBuffer {
    /// # Safety
    /// Context names 24 initialized, writable bytes. The initialized packet
    /// allocation extends from lower through upper and stays disjoint from
    /// context, invocation metadata, maps and code. Both allocations stay live
    /// and exclusively owned throughout every synchronous use of this view.
    /// Admitted programs access context fields according to the XDP UAPI.
    pub unsafe fn new(
        context: *mut u8,
        lower: *mut u8,
        upper: *mut u8,
        metadata_limit: usize,
    ) -> Result<Self, String> {
        let context_end = (context as usize)
            .checked_add(24)
            .ok_or("XDP context extent")?;
        let (lower, upper) = (lower as usize, upper as usize);
        if context.is_null()
            || lower > upper
            || upper > u32::MAX as usize
            || (context as usize) < upper && lower < context_end
        {
            return Err("XDP storage ownership".into());
        }
        let buffer = Self {
            context,
            lower,
            upper,
            metadata_limit,
        };
        unsafe { buffer.positions() }.ok_or("XDP initial geometry")?;
        Ok(buffer)
    }

    /// # Safety
    /// The constructor's ownership requirements hold during this access.
    pub unsafe fn positions(&self) -> Option<(usize, usize, usize)> {
        let field = |offset| unsafe {
            ptr::read_unaligned(self.context.add(offset).cast::<u32>()) as usize
        };
        let (data, end, metadata) = (field(0), field(4), field(8));
        if self.lower <= data
            && data <= end
            && end <= self.upper
            && self.lower <= metadata
            && metadata <= data.saturating_add(1)
        {
            Some((data, end, metadata))
        } else {
            None
        }
    }

    pub(super) fn context(&self) -> u64 {
        self.context as u64
    }

    unsafe fn adjust(&mut self, ordinal: u32, offset: i32) -> Result<u64, ()> {
        let (data, end, metadata) = unsafe { self.positions() }.ok_or(())?;
        let delta = offset as isize;
        let shifted = |value: usize| value.checked_add_signed(delta);
        let write = |field, value: usize| unsafe {
            ptr::write_unaligned(
                self.context.add(field).cast::<u32>(),
                value as u32,
            );
        };
        let invalid = (-libc::EINVAL as i64) as u64;
        match ordinal {
            44 => {
                let meta_length = data.saturating_sub(metadata);
                let Some(next) = shifted(data) else {
                    return Ok(invalid);
                };
                if next < self.lower + meta_length
                    || end.checked_sub(next).is_none_or(|length| length < 14)
                {
                    return Ok(invalid);
                }
                let next_metadata = shifted(metadata).ok_or(())?;
                if meta_length != 0 {
                    unsafe {
                        ptr::copy(
                            metadata as *const u8,
                            next_metadata as *mut u8,
                            meta_length,
                        );
                    }
                }
                write(0, next);
                write(8, next_metadata);
            }
            54 => {
                if metadata > data {
                    // Linux's internal ENOTSUPP differs from userspace
                    // EOPNOTSUPP.
                    return Ok((-524i64) as u64);
                }
                let Some(next) = shifted(metadata) else {
                    return Ok(invalid);
                };
                if next < self.lower || next > data {
                    return Ok(invalid);
                }
                let length = data - next;
                if length % 4 != 0 || length > self.metadata_limit {
                    return Ok((-libc::EACCES as i64) as u64);
                }
                write(8, next);
            }
            65 => {
                let Some(next) = shifted(end) else {
                    return Ok(invalid);
                };
                if next > self.upper
                    || next.checked_sub(data).is_none_or(|length| length < 14)
                {
                    return Ok(invalid);
                }
                if next > end {
                    unsafe {
                        ptr::write_bytes(end as *mut u8, 0, next - end);
                    }
                }
                write(4, next);
            }
            _ => return Err(()),
        }
        Ok(0)
    }
}

pub struct XdpContext {
    buffer: XdpBuffer,
    helper: Option<NativeHelper>,
    owner: *mut c_void,
}

impl XdpContext {
    /// # Safety
    /// Buffer retains its constructor's ownership; helper and owner meet the
    /// NativeHelper requirements throughout the invocation.
    pub unsafe fn new(
        buffer: XdpBuffer,
        helper: Option<NativeHelper>,
        owner: *mut c_void,
    ) -> Self {
        Self {
            buffer,
            helper,
            owner,
        }
    }
}

/// # Safety
/// Owner names an exclusively borrowed XdpContext with live storage.
/// Arguments contains five words and status points to writable storage.
pub unsafe extern "C" fn xdp_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    if owner.is_null() {
        unsafe {
            *status = 4;
        }
        return 0;
    }
    let owner = unsafe { &mut *owner.cast::<XdpContext>() };
    if !matches!(ordinal, 44 | 54 | 65) {
        return match owner.helper {
            Some(helper) => unsafe {
                helper(owner.owner, ordinal, arguments, status)
            },
            None => {
                unsafe {
                    *status = 4;
                }
                0
            }
        };
    }
    if unsafe { *arguments } != owner.buffer.context() {
        unsafe {
            *status = 5;
        }
        return 0;
    }
    match unsafe { owner.buffer.adjust(ordinal, *arguments.add(1) as i32) } {
        Ok(value) => value,
        Err(()) => {
            unsafe {
                *status = 5;
            }
            0
        }
    }
}

const _: NativeHelper = xdp_helper;
