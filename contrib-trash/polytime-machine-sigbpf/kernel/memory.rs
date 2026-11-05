// SPDX-License-Identifier: GPL-2.0-or-later
//! Synchronous signal rows over writable, short-term pinned user pages.

use crate::types::{MemoryRequest, RowCursor};
use core::{alloc::Layout, ffi::c_void, ptr::NonNull};
use kernel::{
    alloc::{
        allocator::KVmalloc, flags::GFP_KERNEL_ACCOUNT, Allocator, NumaNode,
    },
    bindings,
    prelude::*,
    sync::atomic::{Acquire, Atomic, Relaxed, Release},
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

    fn span(&self, offset: usize, words: usize) -> LocalSpan {
        assert!(words > 0 && offset & 7 == 0 && offset <= self.length - words * 8);
        let at = self.first + offset;
        let within = at % bindings::PAGE_SIZE;
        // SAFETY: The owned pins retain the page and each aligned word. The
        // returned span ends at this page boundary and remains on this task.
        unsafe {
            let page = self.entries.as_ptr().add(at / bindings::PAGE_SIZE).read();
            let base = bindings::kmap_local_page(page);
            LocalSpan { base, words: base.cast::<u8>().add(within).cast(),
                count: words.min((bindings::PAGE_SIZE - within) / 8) }
        }
    }

    fn read_words(&self, mut offset: usize, mut output: &mut [u64]) {
        while !output.is_empty() {
            let span = self.span(offset, output.len());
            for (index, word) in output[..span.count].iter_mut().enumerate() {
                // SAFETY: The local map retains this aligned word; user aliases
                // supply one scalar snapshot for the private input frame.
                *word = u64::from_le(unsafe { Atomic::from_ptr(span.words.add(index)) }.load(Relaxed));
            }
            offset += span.count * 8;
            output = &mut output[span.count..];
        }
    }

    fn write_words(&self, offset: usize, input: &[u64], before: &[u64],
        relative: bool) -> u16 {
        let mut changed = 0;
        for (line, (mut after, prior)) in input.chunks(8).zip(before.chunks(8)).enumerate() {
            if after != prior { changed |= 1 << line; }
            else if relative { continue; }
            let mut at = offset + line * 64;
            while !after.is_empty() {
                let span = self.span(at, after.len());
                for (index, word) in after[..span.count].iter().enumerate() {
                    // SAFETY: The writable pin and local map retain this word.
                    // Completion follows every selected output-line store.
                    let target = unsafe { Atomic::from_ptr(span.words.add(index)) };
                    let value = word.to_le();
                    if relative || target.load(Relaxed) != value { target.store(value, Relaxed); }
                }
                at += span.count * 8;
                after = &after[span.count..];
            }
        }
        changed
    }

    fn rows(
        &self,
        offset: usize,
        stride: usize,
        limit: usize,
    ) -> Option<LocalRows> {
        assert!(offset <= self.length - 48 && offset & 7 == 0);
        let at = self.first + offset;
        let within = at % bindings::PAGE_SIZE;
        if within > bindings::PAGE_SIZE - 48 {
            return None;
        }
        let count = limit.min((bindings::PAGE_SIZE - within - 48) / stride + 1);
        // SAFETY: The pin retains this page. Every row fits in the page and
        // the checked request extent. The map stays on the invoking task.
        unsafe {
            let page =
                self.entries.as_ptr().add(at / bindings::PAGE_SIZE).read();
            let base = bindings::kmap_local_page(page);
            Some(LocalRows {
                base,
                words: base.cast::<u8>().add(within).cast(),
                stride: stride / 8,
                count,
            })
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

    fn acquire(&self) -> u64 {
        // SAFETY: The pin and local map retain this aligned publication word.
        u64::from_le(unsafe { Atomic::from_ptr(self.word) }.load(Acquire))
    }

    fn release(&self, value: u64) {
        // SAFETY: The writable pin retains this aligned completion word.
        unsafe { Atomic::from_ptr(self.word) }.store(value.to_le(), Release);
    }
}

impl Drop for LocalWord {
    fn drop(&mut self) {
        // SAFETY: This task releases its local mapping before yielding.
        unsafe { bindings::kunmap_local(self.base) };
    }
}

struct LocalSpan {
    base: *mut c_void,
    words: *mut u64,
    count: usize,
}

impl Drop for LocalSpan {
    fn drop(&mut self) {
        // SAFETY: Every local map is released on its creating task before yield.
        unsafe { bindings::kunmap_local(self.base) };
    }
}

pub(crate) fn frame_stream(address: usize, channel: u32, words: usize,
    carried: usize, count: u32, stride: u32) -> Result<u64> {
    if !(1..=128).contains(&words) || carried > words || !(1..=64).contains(&count)
        || address == 0 || address & 63 != 0 || stride & 63 != 0 {
        return Err(EINVAL);
    }
    let half = words.next_multiple_of(8);
    let stride = stride as usize;
    let length = (count as usize).checked_mul(stride).and_then(|size| size.checked_add(64))
        .filter(|size| *size <= 1 << 20).ok_or(EINVAL)?;
    if stride < 128 + half * 16 * 8 { return Err(EINVAL); }
    let mut pages = Pages::pin(address, length)?;
    let operation = super::RetainedFrame::new(channel, words)?;
    let mut frame = super::abi::Frame { words: [0; 256] };
    let mut sequences = [0_u64; 64];
    for (port, sequence) in sequences[..count as usize].iter_mut().enumerate() {
        *sequence = pages.word(128 + port * stride).read();
    }
    // SAFETY: The monotonic clock is callable in this process context.
    let deadline = unsafe { bindings::ktime_get() }.saturating_add(100_000_000);
    let mut completed = 0_u64;
    let mut cycles = 0_u32;
    pages.dirty = true;
    loop {
        if pages.word(0).acquire() != 0 { break; }
        let mut progressed = false;
        for port in 0..count as usize {
            let slot = 64 + port * stride;
            let sequence = pages.word(slot).acquire();
            if sequence == sequences[port] { continue; }
            let rows = pages.word(slot + 8).read();
            let relative = pages.word(slot + 16).read() == 2;
            let mut changed = [0_u64; 2];
            let status = if (1..=8).contains(&rows) {
                for row in 0..rows as usize {
                    let input = slot + 128 + row * half * 16;
                    let copied = if row == 0 { 0 } else { carried };
                    if copied > 0 { frame.words.copy_within(words..words + carried, 0); }
                    pages.read_words(input + copied * 8, &mut frame.words[copied..words]);
                    frame.words[words..words * 2].fill(0);
                    operation.call(&mut frame);
                    // Admission retains the input half as read-only. Publish
                    // changed output lines relative to that private input.
                    let lines = pages.write_words(input + half * 8,
                        &frame.words[words..words * 2], &frame.words[..words], relative);
                    changed[row / 4] |= u64::from(lines) << ((row % 4) * 16);
                }
                completed += rows;
                0
            } else { (-EINVAL.to_errno()) as u64 };
            pages.word(slot + 72).write(status);
            pages.word(slot + 80).write(changed[0]);
            pages.word(slot + 88).write(changed[1]);
            pages.word(slot + 96).write(2);
            pages.word(slot + 64).release(sequence);
            sequences[port] = sequence;
            progressed = true;
        }
        cycles = cycles.wrapping_add(1);
        // SAFETY: All page maps and RCU guards from this cycle have finished.
        // Active batches check the deadline directly; idle polling checks it
        // at the same bounded interval as pending signals and rescheduling.
        if (progressed || cycles & 63 == 0)
            && unsafe { bindings::ktime_get() } >= deadline { break; }
        if cycles & 63 == 0 {
            if kernel::current!().signal_pending() { return Err(EINTR); }
            unsafe { bindings::__cond_resched() };
        }
        if !progressed { core::hint::spin_loop(); }
    }
    Ok(completed)
}

struct LocalRows {
    base: *mut c_void,
    words: *mut u64,
    stride: usize,
    count: usize,
}

impl LocalRows {
    fn read(&self, offset: usize) -> u64 {
        assert!(offset & 7 == 0);
        assert!(offset / 8 <= (self.count - 1) * self.stride + 5);
        // SAFETY: The scoped mapping retains this aligned word. Each load
        // observes one scalar while the command owner retains the inputs.
        u64::from_le(
            unsafe { Atomic::from_ptr(self.words.add(offset / 8)) }
                .load(Relaxed),
        )
    }

    fn write(&self, offset: usize, output: u64) {
        assert!(offset & 7 == 0);
        assert!(offset / 8 <= (self.count - 1) * self.stride + 5);
        // SAFETY: The cursor selects the sixth word of a retained row.
        unsafe { Atomic::from_ptr(self.words.add(offset / 8)) }
            .store(output.to_le(), Relaxed);
    }
}

impl Drop for LocalRows {
    fn drop(&mut self) {
        // SAFETY: This task releases the local map before its next yield.
        unsafe { bindings::kunmap_local(self.base) };
    }
}

pub(crate) fn execute(request: &mut MemoryRequest) -> Result {
    request.completed = 0;
    request.output = 0;
    let mut cursor = RowCursor::new(request.count, request.stride).ok_or(EINVAL)?;
    let address = usize::try_from(request.address).map_err(|_| EINVAL)?;
    if address == 0
        || address & 7 != 0
        || request.reserved != 0
        || request.member > 2
        || request.channel > 65535
    {
        return Err(EINVAL);
    }
    let mut pages = Pages::pin(address, cursor.length())?;
    let operation = super::Invocation::new(request.channel, request.member)?.retain()?;
    while cursor.pending() {
        let end = cursor.completed() + (cursor.count() - cursor.completed()).min(64);
        {
            let invocation = operation.scope();
            while cursor.completed() < end {
                if kernel::current!().signal_pending() {
                    return Err(EINTR);
                }
                let offset = cursor.offset();
                if let Some(rows) = pages.rows(
                    offset,
                    cursor.stride(),
                    (end - cursor.completed()) as usize,
                ) {
                    for _ in 0..rows.count {
                        if kernel::current!().signal_pending() {
                            return Err(EINTR);
                        }
                        cursor.apply(
                            |at| rows.read(at - offset),
                            |at, output| rows.write(at - offset, output),
                            |arguments| invocation.call(arguments),
                        );
                        pages.dirty = true;
                        request.output = cursor.output();
                        request.completed = cursor.completed();
                    }
                } else {
                    cursor.apply(
                        |at| pages.word(at).read(),
                        |at, output| pages.word(at).write(output),
                        |arguments| invocation.call(arguments),
                    );
                    pages.dirty = true;
                    request.output = cursor.output();
                    request.completed = cursor.completed();
                }
            }
        }
        // SAFETY: Local mappings and the bounded RCU guard are released. The
        // owned map reference keeps the selected operation live across yield.
        unsafe { bindings::__cond_resched() };
    }
    Ok(())
}
