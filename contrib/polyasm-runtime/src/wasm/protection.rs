use core::slice;

use crate::{
    error::{Error, ErrorKind, Result},
    memory::GuestMemory,
};

use crate::wasm::model::MemoryGuard;

/// Wasm memory-protection policy used while compiling a PolyASM module.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum WasmMemoryProtection {
    /// Elides a guard only after `Always<StaticMemory, Wasm32>` verification.
    #[default]
    Automatic,
    /// Retains a bounds guard for every Wasm load and store.
    Guarded,
}

/// Deterministic work observed during one internal Wasm invocation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct WasmExecutionProfile {
    checked_range_calls: u64,
    elided_memory_guards: u64,
    instructions: u64,
}

/// Bounds-check paths retained or elided in one runtime plan.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct WasmProtectionPlan {
    elided: u64,
    guarded: u64,
}

impl WasmProtectionPlan {
    /// Returns memory operations emitted without a runtime guard.
    #[inline]
    pub const fn elided_memory_guards(&self) -> u64 {
        self.elided
    }

    pub(super) fn record(&mut self, guard: MemoryGuard) {
        match guard {
            MemoryGuard::Elided => self.elided = self.elided.saturating_add(1),
            MemoryGuard::Guarded => {
                self.guarded = self.guarded.saturating_add(1)
            }
        }
    }

    /// Returns memory operations that retain the runtime bounds-check path.
    #[inline]
    pub const fn retained_memory_guards(&self) -> u64 {
        self.guarded
    }
}

pub(super) struct WasmExecutionState<'state> {
    fuel: &'state mut u64,
    profile: &'state mut WasmExecutionProfile,
}

impl<'state> WasmExecutionState<'state> {
    #[inline]
    pub const fn new(
        fuel: &'state mut u64,
        profile: &'state mut WasmExecutionProfile,
    ) -> Self {
        Self { fuel, profile }
    }

    #[inline]
    pub fn into_parts(
        self,
    ) -> (&'state mut u64, &'state mut WasmExecutionProfile) {
        (self.fuel, self.profile)
    }
}

impl WasmExecutionProfile {
    /// Returns invocations of the retained bounds-range implementation.
    #[inline]
    pub const fn checked_range_calls(&self) -> u64 {
        self.checked_range_calls
    }

    /// Returns accesses whose safety followed from `Always<StaticMemory>`.
    #[inline]
    pub const fn elided_memory_guards(&self) -> u64 {
        self.elided_memory_guards
    }

    /// Returns accesses that executed a runtime bounds guard.
    #[inline]
    pub const fn guarded_memory_accesses(&self) -> u64 {
        self.checked_range_calls
    }

    #[inline]
    pub(super) fn instruction(&mut self) {
        self.instructions = self.instructions.saturating_add(1);
    }

    /// Returns decoded Wasm instructions executed by the runtime.
    #[inline]
    pub const fn instructions(&self) -> u64 {
        self.instructions
    }

    /// Returns deterministic cost-model ticks including memory guards.
    ///
    /// These are not CPU cycles or wall-clock measurements. One decoded
    /// instruction costs one model tick and a checked range adds three model
    /// ticks for the two additions and comparison.
    #[inline]
    pub const fn runtime_ticks(&self) -> u64 {
        self.instructions
            .saturating_add(self.checked_range_calls.saturating_mul(3))
    }
}

#[inline(always)]
pub(super) fn read_guarded<'memory>(
    memory: &'memory impl GuestMemory,
    address: u32,
    offset: u32,
    length: usize,
    profile: &mut WasmExecutionProfile,
    function: u32,
) -> Result<&'memory [u8]> {
    let range = checked_range(
        address,
        offset,
        length,
        memory.len(),
        function,
        profile,
    )?;
    Ok(&memory.as_slice()[range])
}

#[inline(always)]
pub(super) unsafe fn read_elided<'memory>(
    memory: &'memory impl GuestMemory,
    address: u32,
    offset: u32,
    length: usize,
    profile: &mut WasmExecutionProfile,
) -> &'memory [u8] {
    profile.elided_memory_guards =
        profile.elided_memory_guards.saturating_add(1);
    let start = (address as usize).wrapping_add(offset as usize);
    // SAFETY: The caller must hold compiler-produced
    // `Always<StaticMemory, Wasm32>` evidence for this exact instruction.
    unsafe {
        slice::from_raw_parts(memory.as_slice().as_ptr().add(start), length)
    }
}

#[inline(always)]
pub(super) fn write_guarded<'memory>(
    memory: &'memory mut impl GuestMemory,
    address: u32,
    offset: u32,
    length: usize,
    profile: &mut WasmExecutionProfile,
    function: u32,
) -> Result<&'memory mut [u8]> {
    let range = checked_range(
        address,
        offset,
        length,
        memory.len(),
        function,
        profile,
    )?;
    Ok(&mut memory.as_mut_slice()[range])
}

#[inline(always)]
pub(super) unsafe fn write_elided<'memory>(
    memory: &'memory mut impl GuestMemory,
    address: u32,
    offset: u32,
    length: usize,
    profile: &mut WasmExecutionProfile,
) -> &'memory mut [u8] {
    profile.elided_memory_guards =
        profile.elided_memory_guards.saturating_add(1);
    let start = (address as usize).wrapping_add(offset as usize);
    // SAFETY: The caller must hold compiler-produced proof for this exact
    // instruction. Exclusive guest-memory access prevents writer aliasing.
    unsafe {
        slice::from_raw_parts_mut(
            memory.as_mut_slice().as_mut_ptr().add(start),
            length,
        )
    }
}

fn checked_range(
    address: u32,
    offset: u32,
    length: usize,
    memory_len: usize,
    function: u32,
    profile: &mut WasmExecutionProfile,
) -> Result<::core::ops::Range<usize>> {
    profile.checked_range_calls = profile.checked_range_calls.saturating_add(1);
    let start = (address as usize)
        .checked_add(offset as usize)
        .ok_or_else(|| error(function))?;
    let end = start
        .checked_add(length)
        .filter(|&end| end <= memory_len)
        .ok_or_else(|| error(function))?;
    Ok(start..end)
}

#[inline]
const fn error(function: u32) -> Error {
    Error::new(ErrorKind::MemoryOutOfBounds, function, 0)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use crate::LinearMemory;

    use super::*;

    #[test]
    fn guarded_access_rejects_an_invalid_range() {
        let memory = LinearMemory::new(1).unwrap();
        let mut profile = WasmExecutionProfile::default();
        assert_eq!(
            read_guarded(&memory, u32::MAX, 1, 8, &mut profile, 0,)
                .unwrap_err()
                .kind(),
            ErrorKind::MemoryOutOfBounds
        );
        assert_eq!(profile.guarded_memory_accesses(), 1);
        assert_eq!(profile.checked_range_calls(), 1);
        assert_eq!(profile.elided_memory_guards(), 0);
    }

    #[test]
    fn proven_access_records_the_elided_bounds_check_path() {
        let mut memory = LinearMemory::new(1).unwrap();
        let mut profile = WasmExecutionProfile::default();
        // SAFETY: The literal ranges are within this fixed test memory.
        unsafe { write_elided(&mut memory, 8, 0, 4, &mut profile) }
            .copy_from_slice(&42_u32.to_le_bytes());
        assert_eq!(
            // SAFETY: The literal ranges are within this fixed test memory.
            unsafe { read_elided(&memory, 8, 0, 4, &mut profile) },
            &42_u32.to_le_bytes()
        );
        assert_eq!(profile.guarded_memory_accesses(), 0);
        assert_eq!(profile.checked_range_calls(), 0);
        assert_eq!(profile.elided_memory_guards(), 2);
    }
}
