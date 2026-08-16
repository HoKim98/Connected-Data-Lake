use core::slice;

use crate::{
    error::{Error, ErrorKind, Result},
    memory::GuestMemory,
};

use super::model::MemoryGuard;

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

    /// Returns memory operations that retain the runtime bounds-check path.
    #[inline]
    pub const fn retained_memory_guards(&self) -> u64 {
        self.guarded
    }

    pub(super) fn record(&mut self, guard: MemoryGuard) {
        match guard {
            MemoryGuard::Elided => self.elided = self.elided.saturating_add(1),
            MemoryGuard::Guarded => {
                self.guarded = self.guarded.saturating_add(1)
            }
        }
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

    pub(super) fn instruction(&mut self) {
        self.instructions = self.instructions.saturating_add(1);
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
) -> Result<core::ops::Range<usize>> {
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

const fn error(function: u32) -> Error {
    Error::new(ErrorKind::MemoryOutOfBounds, function, 0)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::LinearMemory;
    use crate::wasm::affinity::pin_current_thread;
    use alloc::vec::Vec;
    use std::{
        hint::black_box,
        time::{Duration, Instant},
    };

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

    #[test]
    fn wall_clock_observes_the_elided_guard_speedup() {
        const ITERATIONS: u32 = 1_000_000;
        const SAMPLES: usize = 21;

        let _affinity = pin_current_thread();
        let memory = LinearMemory::new(1).unwrap();
        for sample in 0..4 {
            let _ = measure_reads(&memory, ITERATIONS / 10, sample % 2 == 0);
        }
        let mut elided = Vec::with_capacity(SAMPLES);
        let mut guarded = Vec::with_capacity(SAMPLES);
        for sample in 0..SAMPLES {
            if sample.is_multiple_of(2) {
                elided.push(measure_reads(&memory, ITERATIONS, true));
                guarded.push(measure_reads(&memory, ITERATIONS, false));
            } else {
                guarded.push(measure_reads(&memory, ITERATIONS, false));
                elided.push(measure_reads(&memory, ITERATIONS, true));
            }
        }
        let elided_median = median(&elided);
        let guarded_median = median(&guarded);
        let elided_noise = spread(&elided, elided_median);
        let guarded_noise = spread(&guarded, guarded_median);
        let paired_delta_ns = guarded
            .iter()
            .zip(&elided)
            .map(|(guarded, elided)| signed_delta_ns(*elided, *guarded))
            .collect::<Vec<_>>();
        let paired_savings = guarded
            .iter()
            .zip(&elided)
            .map(|(guarded, elided)| relative_saving_ppm(*elided, *guarded))
            .collect::<Vec<_>>();
        let winning_pairs = guarded
            .iter()
            .zip(&elided)
            .filter(|(guarded, elided)| guarded > elided)
            .count();
        let [saving_lower_quartile, saving_median, saving_upper_quartile] =
            quartiles_i128(&paired_savings);
        let saving_noise = saving_upper_quartile
            .saturating_sub(saving_median)
            .max(saving_median.saturating_sub(saving_lower_quartile));
        let elided_ns = raw_ns(&elided);
        let guarded_ns = raw_ns(&guarded);
        std::eprintln!(
            "guard microbenchmark raw nanoseconds: elided={elided_ns:?}, guarded={guarded_ns:?}, paired_delta_ns={paired_delta_ns:?}, paired_saving_ppm={paired_savings:?}, elided_median_ns={}, guarded_median_ns={}, elided_noise_ns={}, guarded_noise_ns={}, paired_saving_q1_ppm={saving_lower_quartile}, paired_saving_median_ppm={saving_median}, paired_saving_q3_ppm={saving_upper_quartile}, paired_saving_noise_ppm={saving_noise}, winning_pairs={winning_pairs}/{SAMPLES}",
            elided_median.as_nanos(),
            guarded_median.as_nanos(),
            elided_noise.as_nanos(),
            guarded_noise.as_nanos(),
        );
        assert!(
            winning_pairs * 4 > SAMPLES * 3,
            "guard elision did not win a strict three-quarter supermajority",
        );
        assert!(
            saving_lower_quartile > 0,
            "the paired relative-saving lower quartile was not positive",
        );
        assert!(
            saving_noise < saving_median,
            "the median paired relative saving did not exceed paired sample noise",
        );
    }

    fn measure_reads(
        memory: &LinearMemory,
        iterations: u32,
        elided: bool,
    ) -> Duration {
        let mut profile = WasmExecutionProfile::default();
        let started = Instant::now();
        for index in 0..iterations {
            let address = black_box(8 + (index & 1_023));
            let bytes = if elided {
                // SAFETY: Every generated address plus four bytes is within
                // the fixed one-page test memory.
                unsafe { read_elided(memory, address, 0, 4, &mut profile) }
            } else {
                read_guarded(memory, address, 0, 4, &mut profile, 0).unwrap()
            };
            black_box(bytes[0]);
        }
        let elapsed = started.elapsed();
        if elided {
            assert_eq!(profile.elided_memory_guards(), u64::from(iterations));
            assert_eq!(profile.checked_range_calls(), 0);
        } else {
            assert_eq!(
                profile.guarded_memory_accesses(),
                u64::from(iterations)
            );
            assert_eq!(profile.checked_range_calls(), u64::from(iterations));
        }
        elapsed
    }

    fn median(samples: &[Duration]) -> Duration {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    }

    fn quartiles_i128(samples: &[i128]) -> [i128; 3] {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        [
            sorted[sorted.len() / 4],
            sorted[sorted.len() / 2],
            sorted[sorted.len() * 3 / 4],
        ]
    }

    fn raw_ns(samples: &[Duration]) -> Vec<u128> {
        samples.iter().map(Duration::as_nanos).collect()
    }

    fn relative_saving_ppm(elided: Duration, guarded: Duration) -> i128 {
        const PARTS_PER_MILLION: i128 = 1_000_000;

        assert!(
            !elided.is_zero() && !guarded.is_zero(),
            "the benchmark clock did not resolve every paired duration",
        );
        let scale = i128::try_from(elided.max(guarded).as_nanos()).unwrap();
        signed_delta_ns(elided, guarded)
            .checked_mul(PARTS_PER_MILLION)
            .unwrap()
            / scale
    }

    fn signed_delta_ns(elided: Duration, guarded: Duration) -> i128 {
        i128::try_from(guarded.as_nanos())
            .unwrap()
            .checked_sub(i128::try_from(elided.as_nanos()).unwrap())
            .unwrap()
    }

    fn spread(samples: &[Duration], median: Duration) -> Duration {
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let low = sorted[sorted.len() / 4];
        let high = sorted[sorted.len() * 3 / 4];
        high.saturating_sub(median).max(median.saturating_sub(low))
    }
}
