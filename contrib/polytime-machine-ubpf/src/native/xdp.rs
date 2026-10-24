//! Linear XDP frame geometry and synchronous packet adjustment helpers.

use super::NativeHelper;
use core::{ffi::c_void, ptr};
use std::{string::String, vec::Vec};

pub use crate::consts::native::xdp::XDP_PULL_DATA;

pub(super) struct XdpFragment {
    pub data: usize,
    pub length: usize,
    pub capacity: usize,
}

pub(super) struct XdpFragments {
    pub entries: Vec<XdpFragment>,
}

/// Allocation dimensions supplied by the target's frame owner.
#[derive(Copy, Clone, Debug)]
pub struct XdpLayout {
    pub headroom: usize,
    pub frame_bytes: usize,
    pub frame_prefix_bytes: usize,
    pub reserved_tail_bytes: usize,
    pub metadata_limit: usize,
}

/// A view of the live UAPI fields and their disjoint packet allocation.
#[derive(Copy, Clone)]
pub struct XdpBuffer {
    context: *mut u8,
    lower: usize,
    upper: usize,
    metadata_limit: usize,
    fragments: *mut XdpFragments,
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
            fragments: ptr::null_mut(),
        };
        unsafe { buffer.positions() }.ok_or("XDP initial geometry")?;
        Ok(buffer)
    }

    pub(super) unsafe fn attach_fragments(
        &mut self,
        fragments: *mut XdpFragments,
    ) -> Result<(), String> {
        if fragments.is_null() {
            return Err("XDP fragment owner".into());
        }
        let context_end = (self.context as usize) + 24;
        let mut previous_end = self.upper;
        for fragment in unsafe { &(*fragments).entries } {
            let end = fragment
                .data
                .checked_add(fragment.capacity)
                .ok_or("XDP fragment extent")?;
            if fragment.length == 0
                || fragment.length > fragment.capacity
                || fragment.data < previous_end
                || end > u32::MAX as usize
                || (self.context as usize) < end && fragment.data < context_end
            {
                return Err("XDP fragment ownership".into());
            }
            previous_end = end;
        }
        self.fragments = fragments;
        Ok(())
    }

    /// # Safety
    /// The frame and fragment owner remain live and exclusively borrowed.
    pub unsafe fn length(&self) -> Option<usize> {
        let (data, end, _) = unsafe { self.positions() }?;
        let mut length = end - data;
        if !self.fragments.is_null() {
            for fragment in unsafe { &(*self.fragments).entries } {
                length = length.checked_add(fragment.length)?;
            }
        }
        Some(length)
    }

    pub(super) unsafe fn append_fragments(&self, output: &mut Vec<u8>) {
        if !self.fragments.is_null() {
            for fragment in unsafe { &(*self.fragments).entries } {
                output.extend_from_slice(unsafe {
                    core::slice::from_raw_parts(
                        fragment.data as *const u8,
                        fragment.length,
                    )
                });
            }
        }
    }

    pub(super) unsafe fn packet_chunks(
        &self,
    ) -> Option<impl Iterator<Item = &[u8]>> {
        let (data, end, _) = unsafe { self.positions() }?;
        let linear = unsafe {
            core::slice::from_raw_parts(data as *const u8, end - data)
        };
        let fragments: &[XdpFragment] = if self.fragments.is_null() {
            &[]
        } else {
            unsafe { &(*self.fragments).entries }
        };
        Some(core::iter::once(linear).chain(fragments.iter().map(
            |fragment| unsafe {
                core::slice::from_raw_parts(
                    fragment.data as *const u8,
                    fragment.length,
                )
            },
        )))
    }

    pub(super) unsafe fn copy_bytes(
        &self,
        offset: u32,
        external: *mut u8,
        length: u32,
        store: bool,
    ) -> Result<u64, ()> {
        if offset > u16::MAX as u32 || length > u16::MAX as u32 {
            return Ok((-libc::EFAULT as i64) as u64);
        }
        let total = unsafe { self.length() }.ok_or(())?;
        let (offset, length) = (offset as usize, length as usize);
        if offset > total || length > total - offset {
            return Ok((-libc::EINVAL as i64) as u64);
        }
        unsafe { self.copy_span(offset, external, length, store) }?;
        Ok(0)
    }

    pub(super) unsafe fn contiguous(
        &self,
        mut offset: usize,
        length: usize,
    ) -> Result<Option<*mut u8>, ()> {
        let (data, end, _) = unsafe { self.positions() }.ok_or(())?;
        let total = unsafe { self.length() }.ok_or(())?;
        if offset > u16::MAX as usize
            || length > u16::MAX as usize
            || offset > total
            || length > total - offset
        {
            return Ok(None);
        }
        let size = end - data;
        if offset < size {
            return Ok(
                (length <= size - offset).then_some((data + offset) as *mut u8)
            );
        }
        offset -= size;
        if !self.fragments.is_null() {
            for fragment in unsafe { &(*self.fragments).entries } {
                if offset < fragment.length {
                    return Ok((length <= fragment.length - offset)
                        .then_some((fragment.data + offset) as *mut u8));
                }
                offset -= fragment.length;
            }
        }
        Ok((offset <= size && length <= size - offset)
            .then_some((data + offset) as *mut u8))
    }

    pub(super) unsafe fn address(
        &self,
        address: u64,
        length: usize,
    ) -> Option<*mut u8> {
        let address = usize::try_from(address).ok()?;
        let (_, end, metadata) = unsafe { self.positions() }?;
        let contains = |start: usize, size: usize| {
            address
                .checked_sub(start)
                .is_some_and(|offset| offset <= size && length <= size - offset)
        };
        if contains(metadata, end - metadata) {
            return Some(address as *mut u8);
        }
        if !self.fragments.is_null() {
            for fragment in unsafe { &(*self.fragments).entries } {
                if contains(fragment.data, fragment.length) {
                    return Some(address as *mut u8);
                }
            }
        }
        None
    }

    pub(super) unsafe fn copy_span(
        &self,
        mut offset: usize,
        external: *mut u8,
        mut remaining: usize,
        store: bool,
    ) -> Result<(), ()> {
        let (data, end, _) = unsafe { self.positions() }.ok_or(())?;
        let total = unsafe { self.length() }.ok_or(())?;
        if offset > total || remaining > total - offset {
            return Err(());
        }
        let mut copied = 0;
        let mut copy = |address: usize, count: usize| {
            let skipped = offset.min(count);
            offset -= skipped;
            let count = (count - skipped).min(remaining);
            if count != 0 {
                unsafe {
                    let packet = (address + skipped) as *mut u8;
                    let external = external.add(copied);
                    if store {
                        ptr::copy(external, packet, count);
                    } else {
                        ptr::copy(packet, external, count);
                    }
                }
                copied += count;
                remaining -= count;
            }
        };
        copy(data, end - data);
        if !self.fragments.is_null() {
            for fragment in unsafe { &(*self.fragments).entries } {
                copy(fragment.data, fragment.length);
            }
        }
        Ok(())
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

    unsafe fn pull(&mut self, length: u32) -> Result<u64, ()> {
        let (data, end, metadata) = unsafe { self.positions() }.ok_or(())?;
        let length = length as usize;
        let linear = end - data;
        if length <= linear {
            return Ok(0);
        }
        let total = unsafe { self.length() }.ok_or(())?;
        let invalid = (-libc::EINVAL as i64) as u64;
        let start = metadata.min(data);
        let headroom = start - self.lower;
        let tailroom = self.upper - end;
        let mut needed = length - linear;
        if length > total || needed > headroom + tailroom {
            return Ok(invalid);
        }
        if self.fragments.is_null() {
            return Err(());
        }
        let shift = needed.saturating_sub(tailroom);
        if shift != 0 {
            unsafe {
                ptr::copy(
                    start as *const u8,
                    (start - shift) as *mut u8,
                    end - start,
                );
            }
        }
        let mut end = end - shift;
        let entries = unsafe { &mut (*self.fragments).entries };
        let mut consumed = 0;
        for fragment in entries.iter_mut() {
            if needed == 0 {
                break;
            }
            let count = needed.min(fragment.length);
            unsafe {
                ptr::copy_nonoverlapping(
                    fragment.data as *const u8,
                    end as *mut u8,
                    count,
                );
            }
            end += count;
            fragment.data += count;
            fragment.length -= count;
            fragment.capacity -= count;
            needed -= count;
            if fragment.length == 0 {
                consumed += 1;
            }
        }
        if needed != 0 {
            return Err(());
        }
        entries.drain(..consumed);
        for (offset, value) in
            [(0, data - shift), (4, end), (8, metadata - shift)]
        {
            unsafe {
                ptr::write_unaligned(
                    self.context.add(offset).cast::<u32>(),
                    value as u32,
                );
            }
        }
        Ok(0)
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
                if !self.fragments.is_null()
                    && !unsafe { &(*self.fragments).entries }.is_empty()
                {
                    let total = unsafe { self.length() }.ok_or(())?;
                    let entries = unsafe { &mut (*self.fragments).entries };
                    if offset >= 0 {
                        let last = entries.last_mut().ok_or(())?;
                        let count = offset as usize;
                        if count > last.capacity - last.length {
                            return Ok(invalid);
                        }
                        unsafe {
                            ptr::write_bytes(
                                (last.data + last.length) as *mut u8,
                                0,
                                count,
                            );
                        }
                        last.length += count;
                    } else {
                        let mut count = offset.unsigned_abs() as usize;
                        if total.checked_sub(count).is_none_or(|size| size < 14)
                        {
                            return Ok(invalid);
                        }
                        while count != 0 {
                            let Some(last) = entries.last_mut() else {
                                break;
                            };
                            let consumed = last.length.min(count);
                            last.length -= consumed;
                            count -= consumed;
                            if last.length == 0 {
                                entries.pop();
                            }
                        }
                        if entries.is_empty() {
                            write(4, end - count);
                        }
                    }
                    return Ok(0);
                }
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
    if !matches!(ordinal, 44 | 54 | 65 | XDP_PULL_DATA) {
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
    let outcome = if ordinal == XDP_PULL_DATA {
        unsafe { owner.buffer.pull(*arguments.add(1) as u32) }
    } else {
        unsafe { owner.buffer.adjust(ordinal, *arguments.add(1) as i32) }
    };
    match outcome {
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
