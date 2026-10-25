// SPDX-License-Identifier: GPL-2.0-or-later
//! Synchronous signal rows over writable, short-term pinned user pages.

use crate::types::{memory_span, MemoryRequest};
use core::{alloc::Layout, ffi::c_void, ptr::NonNull};
use kernel::{
    alloc::{
        allocator::KVmalloc, flags::GFP_KERNEL_ACCOUNT, Allocator, NumaNode,
    },
    bindings,
    prelude::*,
    sync::atomic::{Atomic, Relaxed},
};

struct Pages {
    entries: NonNull<*mut bindings::page>,
    layout: Layout,
    pinned: usize,
    first: usize,
    length: usize,
    dirty: bool,
}

impl Pages {
    fn pin(address: usize, length: usize) -> Result<Self> {
        let last = address.checked_add(length - 1).ok_or(EINVAL)?;
        let count = (last >> bindings::PAGE_SHIFT)
            - (address >> bindings::PAGE_SHIFT)
            + 1;
        let layout =
            Layout::array::<*mut bindings::page>(count).map_err(|_| E2BIG)?;
        let entries =
            KVmalloc::alloc(layout, GFP_KERNEL_ACCOUNT, NumaNode::NO_NODE)?
                .cast::<*mut bindings::page>();
        let mut pages = Self {
            entries,
            layout,
            pinned: 0,
            first: address & (bindings::PAGE_SIZE - 1),
            length,
            dirty: false,
        };
        // SAFETY: The allocation contains count pointer slots. GUP checks the
        // calling task's writable address range and initializes returned slots.
        let pinned = unsafe {
            bindings::pin_user_pages_fast(
                address as _,
                count as i32,
                bindings::FOLL_WRITE,
                entries.as_ptr(),
            )
        };
        if pinned < 0 {
            return Err(Error::from_errno(pinned));
        }
        pages.pinned = pinned as usize;
        if pages.pinned != count {
            return Err(EFAULT);
        }
        Ok(pages)
    }

    fn word(&self, offset: usize) -> LocalWord {
        // Every caller derives offsets from the checked row extent.
        assert!(offset <= self.length - 8 && offset & 7 == 0);
        let at = self.first + offset;
        // SAFETY: GUP retained every page in the extent. Eight-byte alignment
        // keeps this word inside one page. The scoped map remains on this task.
        unsafe {
            let page =
                self.entries.as_ptr().add(at / bindings::PAGE_SIZE).read();
            let base = bindings::kmap_local_page(page);
            LocalWord {
                base,
                word: base.cast::<u8>().add(at % bindings::PAGE_SIZE).cast(),
            }
        }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: Only the successful GUP prefix owns pins. Dirtying precedes
        // release, including an interrupted batch or a missing channel.
        unsafe {
            if self.pinned != 0 {
                bindings::unpin_user_pages_dirty_lock(
                    self.entries.as_ptr(),
                    self.pinned as _,
                    self.dirty,
                );
            }
            KVmalloc::free(self.entries.cast(), self.layout);
        }
    }
}

struct LocalWord {
    base: *mut c_void,
    word: *mut u64,
}

impl LocalWord {
    fn read(&self) -> u64 {
        // SAFETY: The writable pin and scoped mapping retain this aligned word.
        // User aliases change it at any moment; each load observes one scalar
        // snapshot.
        u64::from_le(unsafe { Atomic::from_ptr(self.word) }.load(Relaxed))
    }

    fn write(&self, value: u64) {
        // SAFETY: The original pin requested write access to this aligned word.
        unsafe { Atomic::from_ptr(self.word) }.store(value.to_le(), Relaxed);
    }
}

impl Drop for LocalWord {
    fn drop(&mut self) {
        // SAFETY: This task releases its local mapping before yielding.
        unsafe { bindings::kunmap_local(self.base) };
    }
}

pub(crate) fn execute(request: &mut MemoryRequest) -> Result {
    request.completed = 0;
    request.output = 0;
    let length = memory_span(request.count, request.stride).ok_or(EINVAL)?;
    let address = usize::try_from(request.address).map_err(|_| EINVAL)?;
    if address == 0
        || address & 7 != 0
        || request.reserved != 0
        || request.member > 2
        || request.channel > 65535
    {
        return Err(EINVAL);
    }
    let mut pages = Pages::pin(address, length)?;
    for row in 0..request.count {
        if kernel::current!().signal_pending() {
            return Err(EINTR);
        }
        let offset = row as usize * request.stride as usize;
        let mut arguments = [0; 5];
        for (index, argument) in arguments.iter_mut().enumerate() {
            *argument = pages.word(offset + index * 8).read();
        }
        // The owning program handle retains registration throughout normal
        // execution. Each row independently holds RCU while calling BPF.
        let output = super::invoke(request.channel, request.member, arguments)?;
        pages.word(offset + 40).write(output);
        pages.dirty = true;
        request.output = output;
        request.completed += 1;
        if row & 63 == 63 {
            // SAFETY: All local mappings and RCU guards have been released.
            unsafe { bindings::__cond_resched() };
        }
    }
    Ok(())
}
