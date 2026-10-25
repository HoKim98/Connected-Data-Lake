// SPDX-License-Identifier: MIT

use super::NativeHelper;
use core::ffi::c_void;
use std::{collections::BTreeMap, string::String, vec, vec::Vec};

pub const ALLOC: u32 = 0x8000_0500;
pub const FREE: u32 = 0x8000_0501;
pub const RESERVE: u32 = 0x8000_0502;
pub(super) const ACCESS: u32 = 0x8000_0503;
pub const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Copy)]
struct Span {
    end: u32,
    order: u64,
}

/// A sparse arena owns pages independently of its logical 32-bit addresses.
pub struct Arena {
    handle: u64,
    start: u64,
    count: u32,
    free: BTreeMap<u32, Span>,
    pages: BTreeMap<u32, Vec<u8>>,
    order: u64,
    limit: usize,
    deferred: Vec<(u64, u32)>,
    sleepable: bool,
}

impl Arena {
    /// `free_order` follows the size tree's in-order traversal. Later equal
    /// sizes are selected first, matching insertion order in Linux.
    pub fn new(
        handle: u64,
        start: u64,
        count: u32,
        free_order: &[(u32, u32)],
        pages: BTreeMap<u32, Vec<u8>>,
        limit: usize,
        sleepable: bool,
    ) -> Result<Self, String> {
        if handle == 0
            || count == 0
            || start % PAGE_SIZE != 0
            || u64::from(start as u32) + u64::from(count) * PAGE_SIZE > 1 << 32
            || start.checked_add(u64::from(count) * PAGE_SIZE).is_none()
            || pages.len() > limit / PAGE_SIZE as usize
        {
            return Err("arena dimensions".into());
        }
        let mut arena = Self {
            handle,
            start,
            count,
            free: BTreeMap::new(),
            pages,
            order: 0,
            limit,
            deferred: Vec::new(),
            sleepable,
        };
        for &(begin, end) in free_order {
            if begin >= end || end > count || arena.free.contains_key(&begin) {
                return Err("arena free range".into());
            }
            arena.insert(begin, end);
        }
        let mut end = 0;
        for (&begin, span) in &arena.free {
            if begin < end {
                return Err("overlapping arena free ranges".into());
            }
            end = span.end;
        }
        if arena.pages.iter().any(|(&index, bytes)| {
            index >= count
                || bytes.len() != PAGE_SIZE as usize
                || arena.available(index, index + 1)
        }) {
            return Err("arena resident page extent".into());
        }
        Ok(arena)
    }

    pub fn handle(&self) -> u64 {
        self.handle
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn pages(&self) -> &BTreeMap<u32, Vec<u8>> {
        &self.pages
    }

    pub fn free_ranges(&self) -> Vec<(u32, u32)> {
        self.free
            .iter()
            .map(|(&begin, span)| (begin, span.end))
            .collect()
    }

    fn insert(&mut self, begin: u32, end: u32) {
        self.order += 1;
        self.free.insert(
            begin,
            Span {
                end,
                order: self.order,
            },
        );
    }

    fn available(&self, begin: u32, end: u32) -> bool {
        self.free
            .range(..=begin)
            .next_back()
            .is_some_and(|(_, span)| span.end >= end)
    }

    fn clear(&mut self, begin: u32, end: u32) {
        let ranges = self
            .free
            .range(..end)
            .filter(|(_, span)| span.end > begin)
            .map(|(&base, span)| (base, span.end))
            .collect::<Vec<_>>();
        for (base, last) in ranges {
            self.free.remove(&base);
            if base < begin {
                self.insert(base, begin);
            }
            if last > end {
                self.insert(end, last);
            }
        }
    }

    fn release(&mut self, mut begin: u32, mut end: u32) {
        if self.available(begin, end) {
            return;
        }
        self.clear(begin, end);
        if let Some((&base, span)) = self.free.range(..begin).next_back() {
            if span.end == begin {
                self.free.remove(&base);
                begin = base;
            }
        }
        if let Some(span) = self.free.remove(&end) {
            end = span.end;
        }
        self.insert(begin, end);
    }

    fn index(&self, address: u64) -> u32 {
        (address as u32).wrapping_sub(self.start as u32) / PAGE_SIZE as u32
    }

    pub fn allocate(
        &mut self,
        address: u64,
        count: u32,
        flags: u64,
    ) -> Result<u64, String> {
        if count == 0
            || count > self.count
            || flags != 0
            || address % PAGE_SIZE != 0
        {
            return Ok(0);
        }
        let begin = if address != 0 {
            let begin = self.index(address);
            if begin > self.count - count
                || !self.available(begin, begin + count)
            {
                return Ok(0);
            }
            begin
        } else {
            let Some((&begin, _)) = self
                .free
                .iter()
                .filter(|(begin, span)| span.end - **begin >= count)
                .min_by_key(|(begin, span)| {
                    (span.end - **begin, core::cmp::Reverse(span.order))
                })
            else {
                return Ok(0);
            };
            begin
        };
        if self
            .pages
            .len()
            .checked_add(count as usize)
            .is_none_or(|n| n > self.limit / PAGE_SIZE as usize)
        {
            return Err("arena resident storage budget".into());
        }
        self.clear(begin, begin + count);
        for index in begin..begin + count {
            self.pages.insert(index, vec![0; PAGE_SIZE as usize]);
        }
        Ok(self.start + u64::from(begin) * PAGE_SIZE)
    }

    pub fn reserve(&mut self, address: u64, count: u32) -> i32 {
        if count == 0 || address % PAGE_SIZE != 0 {
            return 0;
        }
        let begin = self.index(address);
        let Some(end) =
            begin.checked_add(count).filter(|&end| end <= self.count)
        else {
            return -22;
        };
        if !self.available(begin, end) {
            return -16;
        }
        self.clear(begin, end);
        0
    }

    fn free_now(&mut self, address: u64, count: u32) {
        let low = u64::from(address as u32) & !(PAGE_SIZE - 1);
        let start = u64::from(self.start as u32);
        let end = (low + u64::from(count) * PAGE_SIZE)
            .min(start + u64::from(self.count) * PAGE_SIZE);
        if low < start || low >= end {
            return;
        }
        let begin = ((low - start) / PAGE_SIZE) as u32;
        let end = ((end - start) / PAGE_SIZE) as u32;
        for index in begin..end {
            self.pages.remove(&index);
        }
        self.release(begin, end);
    }

    pub fn free(&mut self, address: u64, count: u32) {
        if address == 0 || count == 0 {
            return;
        }
        if self.sleepable {
            self.free_now(address, count);
        } else {
            self.deferred.push((address, count));
        }
    }

    pub fn drain(&mut self) {
        for (address, count) in core::mem::take(&mut self.deferred) {
            self.free_now(address, count);
        }
    }

    fn offset(
        &self,
        base: u64,
        displacement: i16,
        width: usize,
    ) -> Option<u64> {
        let address = i64::from(base as u32) + i64::from(displacement);
        let offset = u64::try_from(address)
            .ok()?
            .checked_sub(u64::from(self.start as u32))?;
        let end = offset.checked_add(width as u64)?;
        if end > u64::from(self.count) * PAGE_SIZE {
            return None;
        }
        for index in offset / PAGE_SIZE..=(end - 1) / PAGE_SIZE {
            if !self.pages.contains_key(&(index as u32)) {
                return None;
            }
        }
        Some(offset)
    }

    fn read(&self, offset: u64, width: usize) -> u64 {
        (0..width).fold(0, |value, byte| {
            let address = offset + byte as u64;
            value
                | (u64::from(
                    self.pages[&((address / PAGE_SIZE) as u32)]
                        [(address % PAGE_SIZE) as usize],
                ) << (byte * 8))
        })
    }

    fn write(&mut self, offset: u64, width: usize, value: u64) {
        for byte in 0..width {
            let address = offset + byte as u64;
            self.pages.get_mut(&((address / PAGE_SIZE) as u32)).unwrap()
                [(address % PAGE_SIZE) as usize] = (value >> (byte * 8)) as u8;
        }
    }

    fn access(&mut self, args: &[u64]) -> Result<u64, String> {
        let opcode = args[1] as u8;
        let displacement = (args[1] >> 16) as i16;
        let operation = (args[1] >> 32) as u32;
        let width = match opcode & 0x18 {
            0 => 4,
            8 => 2,
            16 => 1,
            _ => 8,
        };
        let class = opcode & 7;
        let atomic = class == 3 && opcode & 0xe0 == 0xc0;
        let Some(offset) = self.offset(args[0], displacement, width) else {
            return Ok(0);
        };
        let old = self.read(offset, width);
        let mask = u64::MAX >> (64 - width * 8);
        if class == 1 {
            return Ok(old);
        }
        let value = if atomic {
            match operation {
                0x00 | 0x01 => old.wrapping_add(args[2]),
                0x40 | 0x41 => old | args[2],
                0x50 | 0x51 => old & args[2],
                0xa0 | 0xa1 => old ^ args[2],
                0xe1 | 0x110 => args[2],
                0xf1 => {
                    if old == args[3] & mask {
                        args[2]
                    } else {
                        old
                    }
                }
                0x100 => return Ok(old),
                _ => return Err("arena atomic operation".into()),
            }
        } else if matches!(class, 2 | 3) {
            args[2]
        } else {
            return Err("arena memory operation".into());
        };
        self.write(offset, width, value);
        Ok(old)
    }
}

pub struct ArenaContext<'a> {
    pub arena: Option<&'a mut Arena>,
    pub helper: Option<NativeHelper>,
    pub owner: *mut c_void,
}

/// # Safety
/// The owner exclusively borrows an ArenaContext for this synchronous call.
/// Arguments and status point to the invocation's initialized call cells.
pub unsafe extern "C" fn arena_helper(
    owner: *mut c_void,
    ordinal: u32,
    arguments: *const u64,
    status: *mut u32,
) -> u64 {
    let context = unsafe { &mut *owner.cast::<ArenaContext<'_>>() };
    if !(ALLOC..=ACCESS).contains(&ordinal) {
        if let Some(helper) = context.helper {
            return unsafe {
                helper(context.owner, ordinal, arguments, status)
            };
        }
        unsafe {
            *status = 4;
        }
        return 0;
    }
    let Some(arena) = &mut context.arena else {
        unsafe {
            *status = 4;
        }
        return 0;
    };
    let args = unsafe { core::slice::from_raw_parts(arguments, 5) };
    if ordinal != ACCESS && args[0] != arena.handle {
        unsafe {
            *status = 5;
        }
        return 0;
    }
    let result = match ordinal {
        ALLOC => arena.allocate(args[1], args[2] as u32, args[4]),
        FREE => {
            arena.free(args[1], args[2] as u32);
            Ok(0)
        }
        RESERVE => Ok(arena.reserve(args[1], args[2] as u32) as i64 as u64),
        ACCESS => arena.access(args),
        _ => unreachable!(),
    };
    match result {
        Ok(value) => value,
        Err(_) => {
            unsafe {
                *status = 5;
            }
            0
        }
    }
}
