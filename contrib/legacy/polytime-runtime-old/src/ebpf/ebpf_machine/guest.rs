use polyasm::ByteOrder;

use crate::{
    ebpf::ebpf_machine::model::Machine,
    error::{Error, ErrorKind, Result},
};

impl<'code, 'context> Machine<'code, 'context> {
    pub(super) fn guest_load(
        &mut self,
        address: u64,
        width: usize,
        order: ByteOrder,
        pc: usize,
    ) -> Result<u64> {
        if self.static_guest_memory {
            // SAFETY: `Machine::verified` is reachable only from a cache entry
            // tied to the exact fixed mapping and a compiler-issued
            // `StaticMemoryUpper` proof. The private code buffer is the output
            // of `UserEbpfEmitter` for that same proved graph.
            return Ok(unsafe {
                self.read_static_guest(address, width, order)
            });
        }
        self.guest_guard_checks = self.guest_guard_checks.saturating_add(1);
        let range = guest_range(
            address,
            width,
            self.context.memory.len(),
            self.block,
            pc,
        )?;
        Ok(read_guest_bytes(
            &self.context.memory.as_slice()[range],
            order,
        ))
    }

    pub(super) fn guest_store(
        &mut self,
        address: u64,
        width: usize,
        value: u64,
        order: ByteOrder,
        pc: usize,
    ) -> Result<()> {
        if self.static_guest_memory {
            // SAFETY: See `guest_load`; both helpers share the same immutable
            // cached program and exact fixed-memory proof identity.
            unsafe { self.write_static_guest(address, width, value, order) };
            return Ok(());
        }
        self.guest_guard_checks = self.guest_guard_checks.saturating_add(1);
        let range = guest_range(
            address,
            width,
            self.context.memory.len(),
            self.block,
            pc,
        )?;
        let (bytes, start) = guest_bytes(value, width, order);
        self.context.memory.as_mut_slice()[range]
            .copy_from_slice(&bytes[start..start + width]);
        Ok(())
    }

    unsafe fn read_static_guest(
        &self,
        address: u64,
        width: usize,
        order: ByteOrder,
    ) -> u64 {
        let start = address as usize;
        let source =
            unsafe { self.context.memory.as_slice().as_ptr().add(start) };
        let mut bytes = [0_u8; 8];
        unsafe {
            ::core::ptr::copy_nonoverlapping(source, bytes.as_mut_ptr(), width)
        };
        match order {
            ByteOrder::Little => u64::from_le_bytes(bytes),
            ByteOrder::Big => {
                bytes.rotate_right(8 - width);
                u64::from_be_bytes(bytes)
            }
        }
    }

    unsafe fn write_static_guest(
        &mut self,
        address: u64,
        width: usize,
        value: u64,
        order: ByteOrder,
    ) {
        let start = address as usize;
        let destination = unsafe {
            self.context.memory.as_mut_slice().as_mut_ptr().add(start)
        };
        let (bytes, start) = guest_bytes(value, width, order);
        unsafe {
            ::core::ptr::copy_nonoverlapping(
                bytes.as_ptr().add(start),
                destination,
                width,
            )
        };
    }
}

fn read_guest_bytes(bytes: &[u8], order: ByteOrder) -> u64 {
    let mut value = [0_u8; 8];
    match order {
        ByteOrder::Little => {
            value[..bytes.len()].copy_from_slice(bytes);
            u64::from_le_bytes(value)
        }
        ByteOrder::Big => {
            value[8 - bytes.len()..].copy_from_slice(bytes);
            u64::from_be_bytes(value)
        }
    }
}

fn guest_bytes(value: u64, width: usize, order: ByteOrder) -> ([u8; 8], usize) {
    match order {
        ByteOrder::Little => (value.to_le_bytes(), 0),
        ByteOrder::Big => (value.to_be_bytes(), 8 - width),
    }
}

fn guest_range(
    address: u64,
    width: usize,
    memory_len: usize,
    block: u32,
    pc: usize,
) -> Result<::core::ops::Range<usize>> {
    let start = usize::try_from(address).map_err(|_| {
        Error::new(ErrorKind::MemoryOutOfBounds, block, pc as u32)
    })?;
    let end = start
        .checked_add(width)
        .filter(|&end| end <= memory_len)
        .ok_or_else(|| {
            Error::new(ErrorKind::MemoryOutOfBounds, block, pc as u32)
        })?;
    Ok(start..end)
}
