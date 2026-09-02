//! One mixed PolyASM guest whose every offload tier is proved in source.
//!
//! A `_only` suffix names the single accelerator lane a function is proved
//! for; a proved portable Wasm fallback stays available for every eBPF and
//! Verilog region here. No device is selected by configuration: each lane is
//! established by an `Always` obligation the compiler discharges, exactly as
//! `Send` and `Sync` are discharged for a thread boundary.

#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};

use polyasm::property::{
    EBPF, LinuxSafe, RuntimeCallable, StaticClock, StaticMemory, TickSample,
    Verilog, Wasm, XDP, arch, bind_static_clock, invoke_runtime_faster,
    invoke_static_faster_exact, invoke_static_faster_on,
    invoke_static_faster_proven, require_always, require_not_always,
    require_statement,
};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

static mut USER_SPACE_VALUE: u32 = 7;
static mut RUNTIME_LEFT_CALLS: u32 = 0;
static mut RUNTIME_LEFT_TICKS: u64 = 1;
static mut RUNTIME_RIGHT_CALLS: u32 = 0;
static mut RUNTIME_RIGHT_TICKS: u64 = 1;

/// Returns the raw-pointer load that eBPF and XDP admit.
///
/// The address never leaves the frame, so the region stays statically
/// memory-safe without a runtime bound check.
#[inline(never)]
pub extern "C" fn ebpf_only() -> i8 {
    // SAFETY: `b` below addresses the live frame local `a`, which outlives
    // the read and is already aligned for `i32`.
    let a = 42;
    let b = &a as *const i32;
    let c = unsafe { *b };
    c as i8
}

/// Returns the [`ebpf_only`] result widened to the tier word.
#[inline(never)]
fn ebpf_only_u32() -> u32 {
    let value = ebpf_only();
    if value == 42_i8 { 42_u32 } else { 0_u32 }
}

/// Returns a closed integer sum that every tier-1 target admits.
#[inline(never)]
pub fn ebpf_compatible() -> u32 {
    13_u32 + 17_u32
}

/// Returns the mutable guest static only user-space eBPF may read.
#[inline(never)]
pub fn ebpf_user_only() -> u32 {
    // SAFETY: the guest is single-threaded and the static is an initialized
    // aligned `u32`, so the volatile read races with nothing.
    unsafe { ptr::read_volatile(&raw const USER_SPACE_VALUE) }
}

/// Returns the hardware integer division only Verilog admits.
#[inline(never)]
pub fn verilog_only(lhs: u32, rhs: u32) -> u32 {
    let _ebpf_statement = require_statement::<EBPF, arch::Ebpf, _>(lhs ^ rhs);
    let _wasm_statement = require_statement::<Wasm, arch::Wasm32, _>(lhs & rhs);
    let hardware = require_statement::<Verilog, arch::Fpga, _>({
        let mixed = lhs | rhs;
        mixed ^ 0x74_u32
    }) & 0xff_u32;
    // A dynamic numerator and non-zero immediate divisor keep a real hardware
    // integer-division instruction in this independently offloaded function.
    // Verilog admits that closed operation; the portable eBPF subset does not.
    hardware ^ (lhs / 31_u32)
}

/// Returns a constant every tier-1 target admits.
#[inline(never)]
pub fn universal() -> u32 {
    19_u32
}

/// Returns the constant carried by the registered generic region.
#[inline(never)]
pub fn generic_registered() -> u32 {
    59_u32
}

/// Returns the faster side of the exactly clocked function pair.
#[inline(never)]
fn static_fast() -> u32 {
    31_u32
}

/// Returns the slower side of the exactly clocked function pair.
#[inline(never)]
fn static_slow() -> u32 {
    37_u32
}

/// Returns the faster side of the pair ranked on the compiled board.
#[inline(never)]
fn static_current_fast() -> u32 {
    61_u32
}

/// Returns the slower side of the pair ranked on the compiled board.
#[inline(never)]
fn static_current_slow() -> u32 {
    67_u32
}

/// Returns the faster side of the Linux-safe clocked function pair.
#[inline(never)]
fn static_safe_fast() -> u32 {
    89_u32
}

/// Returns the slower side of the Linux-safe clocked function pair.
#[inline(never)]
fn static_safe_slow() -> u32 {
    97_u32
}

/// Returns the left constant and counts one observed runtime call.
#[inline(never)]
fn runtime_function_left() -> u32 {
    // SAFETY: the guest is single-threaded, so this counter is observed and
    // advanced without a concurrent writer.
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
    // SAFETY: the counter is an initialized aligned `u32` owned by this guest
    // alone, and `calls` was just read from it.
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_LEFT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    71_u32
}

/// Returns the right constant and counts one observed runtime call.
#[inline(never)]
fn runtime_function_right() -> u32 {
    // SAFETY: the guest is single-threaded, so this counter is observed and
    // advanced without a concurrent writer.
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) };
    // SAFETY: the counter is an initialized aligned `u32` owned by this guest
    // alone, and `calls` was just read from it.
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_RIGHT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    73_u32
}

/// Returns the left closure constant and counts one observed call.
#[inline(never)]
fn runtime_closure_left() -> u32 {
    // SAFETY: the guest is single-threaded, so this counter is observed and
    // advanced without a concurrent writer.
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
    // SAFETY: the counter is an initialized aligned `u32` owned by this guest
    // alone, and `calls` was just read from it.
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_LEFT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    79_u32
}

/// Returns the right closure constant and counts one observed call.
#[inline(never)]
fn runtime_closure_right() -> u32 {
    // SAFETY: the guest is single-threaded, so this counter is observed and
    // advanced without a concurrent writer.
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) };
    // SAFETY: the counter is an initialized aligned `u32` owned by this guest
    // alone, and `calls` was just read from it.
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_RIGHT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    83_u32
}

/// Returns the captured left value and counts one observed call.
#[inline(never)]
fn runtime_capturing_closure_left(value: u32) -> u32 {
    // SAFETY: the guest is single-threaded, so this counter is observed and
    // advanced without a concurrent writer.
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
    // SAFETY: the counter is an initialized aligned `u32` owned by this guest
    // alone, and `calls` was just read from it.
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_LEFT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    value
}

/// Returns the captured right value and counts one observed call.
#[inline(never)]
fn runtime_capturing_closure_right(value: u32) -> u32 {
    // SAFETY: the guest is single-threaded, so this counter is observed and
    // advanced without a concurrent writer.
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) };
    // SAFETY: the counter is an initialized aligned `u32` owned by this guest
    // alone, and `calls` was just read from it.
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_RIGHT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    value
}

/// Clears the call counters and arms the two runtime tick samples.
#[inline(never)]
fn reset_runtime_observation(left_ticks: u64, right_ticks: u64) {
    // SAFETY: every counter is an initialized aligned static owned by this
    // single-threaded guest, so the four volatile writes race with nothing.
    unsafe {
        ptr::write_volatile(&raw mut RUNTIME_LEFT_CALLS, 0_u32);
        ptr::write_volatile(&raw mut RUNTIME_LEFT_TICKS, left_ticks);
        ptr::write_volatile(&raw mut RUNTIME_RIGHT_CALLS, 0_u32);
        ptr::write_volatile(&raw mut RUNTIME_RIGHT_TICKS, right_ticks);
    }
}

/// Returns the armed tick sample pair, or [`None`] if either is invalid.
#[inline(never)]
fn runtime_samples() -> Option<(TickSample, TickSample)> {
    // SAFETY: both tick statics are initialized aligned `u64` values armed by
    // `reset_runtime_observation` before any sample is taken.
    let left_ticks =
        unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_TICKS) };
    // SAFETY: as above, for the right side of the same armed pair.
    let right_ticks =
        unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_TICKS) };
    let Some(left) = TickSample::new(left_ticks, 100_000_000_u64) else {
        return None;
    };
    let Some(right) = TickSample::new(right_ticks, 100_000_000_u64) else {
        return None;
    };
    Some((left, right))
}

/// Returns the encoded outcome of one runtime comparison.
///
/// The encoding pins both the selected value and the exact call counts, so
/// a comparison that ran the losing side cannot report success.
#[inline(never)]
fn runtime_result(selected: Option<u32>) -> u32 {
    // SAFETY: both counters are initialized aligned `u32` values cleared by
    // `reset_runtime_observation` before the compared call ran.
    let left_calls =
        unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
    // SAFETY: as above, for the right side of the same cleared pair.
    let right_calls =
        unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) };
    match (selected, left_calls, right_calls) {
        (Some(71_u32), 1_u32, 0_u32) => 0xf001_0071_u32,
        (Some(73_u32), 0_u32, 1_u32) => 0xf002_0073_u32,
        (Some(79_u32), 1_u32, 0_u32) => 0xc001_0079_u32,
        (Some(83_u32), 0_u32, 1_u32) => 0xc002_0083_u32,
        (Some(101_u32), 1_u32, 0_u32) => 0xca01_0065_u32,
        (Some(103_u32), 0_u32, 1_u32) => 0xca02_0067_u32,
        _ => 0xbad0_0003_u32,
    }
}

/// Returns the runtime tick comparison of two named functions.
#[inline(never)]
pub fn runtime_function_choice(left_ticks: u64, right_ticks: u64) -> u32 {
    reset_runtime_observation(left_ticks, right_ticks);
    let Some((left_sample, right_sample)) = runtime_samples() else {
        return 0xbad0_0001_u32;
    };
    let selected = invoke_runtime_faster(
        RuntimeCallable::new(runtime_function_left, left_sample),
        RuntimeCallable::new(runtime_function_right, right_sample),
    );
    runtime_result(selected)
}

/// Returns the runtime tick comparison of two non-capturing closures.
#[inline(never)]
pub fn runtime_closure_choice(left_ticks: u64, right_ticks: u64) -> u32 {
    reset_runtime_observation(left_ticks, right_ticks);
    let Some((left_sample, right_sample)) = runtime_samples() else {
        return 0xbad0_0002_u32;
    };
    let selected = invoke_runtime_faster(
        RuntimeCallable::new(|| runtime_closure_left(), left_sample),
        RuntimeCallable::new(|| runtime_closure_right(), right_sample),
    );
    runtime_result(selected)
}

/// Returns the runtime tick comparison of two capturing closures.
#[inline(never)]
pub fn runtime_capturing_closure_choice(
    left_ticks: u64,
    right_ticks: u64,
) -> u32 {
    reset_runtime_observation(left_ticks, right_ticks);
    let Some((left_sample, right_sample)) = runtime_samples() else {
        return 0xbad0_0005_u32;
    };
    let left_value = 101_u32;
    let right_value = 103_u32;
    let selected = invoke_runtime_faster(
        RuntimeCallable::new(
            move || runtime_capturing_closure_left(left_value),
            left_sample,
        ),
        RuntimeCallable::new(
            move || runtime_capturing_closure_right(right_value),
            right_sample,
        ),
    );
    runtime_result(selected)
}

/// Returns the result of the faster of two exactly clocked functions.
///
/// Both cycle counts are named, so the slower side is dropped before
/// codegen rather than ranked at run time.
#[inline(never)]
pub fn static_function_choice() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::IntelAgilexAt300Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(static_fast, static_slow)
}

/// Returns the result of the faster of two clock-bound functions.
#[inline(never)]
pub fn static_proven_function_choice() -> u32 {
    let fast =
        bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(static_fast);
    let slow =
        bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 2>(static_slow);
    invoke_static_faster_proven(fast, slow)
}

/// Returns the result of the faster of two exactly clocked closures.
#[inline(never)]
pub fn static_closure_choice() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::IntelAgilexAt300Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(|| 41_u32, || 43_u32)
}

/// Returns the faster of two functions on the architecture compiled for.
///
/// The named-board forms above rank two registered clock tables. This one
/// ranks the same pair on `arch::Current`, which owns no cycle literal:
/// PolyASM invents no clock for it and selects only when one normalized
/// timing profile dominates the other on every component.
#[inline(never)]
pub fn static_current_function_choice() -> u32 {
    invoke_static_faster_on::<_, _, arch::Current, _>(
        static_current_fast,
        static_current_slow,
    )
}

/// Returns the faster of two closures ranked on two registered boards.
#[inline(never)]
pub fn static_current_closure_choice() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::XilinxAlveoU250At250Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(|| 47_u32, || 53_u32)
}

/// Returns the faster of two exactly clocked Linux-safe functions.
#[inline(never)]
pub fn static_safe_function_choice() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::IntelAgilexAt300Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(static_safe_fast, static_safe_slow)
}

/// Returns the float sum only Wasm admits.
#[inline(never)]
pub fn wasm_only() -> f32 {
    1.25_f32 + 2.5_f32
}

/// Returns the [`wasm_only`] bit pattern as explicitly ordered bytes.
///
/// An ordinary method call carries effects the analyzer cannot decide before
/// MIR normalization, so `to_bits` leaves every positive lane deferred and
/// `Always<Wasm, Wasm32>` unprovable here. An explicitly ordered byte
/// conversion is the one the analyzer admits, and LANG rule 27 requires
/// naming that order anyway, so the bit pattern is read as little-endian
/// bytes.
#[inline(never)]
fn wasm_only_bits() -> u32 {
    u32::from_le_bytes(wasm_only().to_le_bytes())
}

/// Returns `state` or-ed with the exact difference of one tier result.
///
/// A tier result is accepted only when it is bit-exact, so the entry answers
/// zero if and only if every tier returned its own real value, and a wrong
/// result cannot cancel another one out.
#[inline(never)]
fn tier_difference(state: u32, value: u32, expected: u32) -> u32 {
    state | (value ^ expected)
}

/// Returns a record read through a pointer into fixed guest memory.
#[inline(never)]
pub fn fixed_pointer_filter() -> u32 {
    let record = 0x4552_524f_u32;
    let pointer = &record as *const u32;
    // SAFETY: `pointer` addresses the live frame local `record`, so the load
    // stays inside this guest's fixed memory and needs no bound check.
    unsafe { *pointer }
}

/// Returns the total of two fixed-size chunks.
#[inline(never)]
pub fn fixed_chunk_sum() -> u32 {
    256_u32 + 256_u32
}

/// Proves every lane of every region in this guest at compile time.
///
/// Each row is a positive or a negative obligation. A negative row is real
/// evidence of rejection, never the mere absence of a positive proof.
///
/// A losing static-clock side is deliberately absent: LANG rule 17 compiles
/// only the winner, and an obligation on the loser would lower it again.
fn verify_offload_matrix() {
    require_always::<StaticMemory, arch::Polyasm, _>(ebpf_only);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_only);
    require_always::<XDP, arch::Xdp, _>(ebpf_only);
    require_always::<LinuxSafe, arch::Ebpf, _>(ebpf_only);
    require_not_always::<Verilog, arch::Fpga, _>(ebpf_only);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_only);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_only_u32);
    require_always::<XDP, arch::Xdp, _>(ebpf_only_u32);
    require_not_always::<Verilog, arch::Fpga, _>(ebpf_only_u32);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_only_u32);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_compatible);
    require_always::<XDP, arch::Xdp, _>(ebpf_compatible);
    require_always::<LinuxSafe, arch::Ebpf, _>(ebpf_compatible);
    require_always::<Verilog, arch::Fpga, _>(ebpf_compatible);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_compatible);
    require_always::<StaticMemory, arch::Polyasm, _>(ebpf_user_only);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_user_only);
    require_not_always::<XDP, arch::Xdp, _>(ebpf_user_only);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(ebpf_user_only);
    require_not_always::<Verilog, arch::Fpga, _>(ebpf_user_only);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_user_only);
    require_always::<Verilog, arch::Fpga, _>(verilog_only);
    require_not_always::<EBPF, arch::Ebpf, _>(verilog_only);
    require_not_always::<XDP, arch::Xdp, _>(verilog_only);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(verilog_only);
    require_always::<Wasm, arch::Wasm32, _>(verilog_only);
    require_always::<Wasm, arch::Wasm32, _>(wasm_only);
    require_not_always::<EBPF, arch::Ebpf, _>(wasm_only);
    require_not_always::<XDP, arch::Xdp, _>(wasm_only);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(wasm_only);
    require_not_always::<Verilog, arch::Fpga, _>(wasm_only);
    require_not_always::<EBPF, arch::Ebpf, _>(wasm_only_bits);
    require_not_always::<XDP, arch::Xdp, _>(wasm_only_bits);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(wasm_only_bits);
    require_not_always::<Verilog, arch::Fpga, _>(wasm_only_bits);
    require_always::<Wasm, arch::Wasm32, _>(wasm_only_bits);
    require_always::<EBPF, arch::Ebpf, _>(universal);
    require_always::<XDP, arch::Xdp, _>(universal);
    require_always::<LinuxSafe, arch::Ebpf, _>(universal);
    require_always::<Verilog, arch::Fpga, _>(universal);
    require_always::<Wasm, arch::Wasm32, _>(universal);
    require_always::<StaticMemory, arch::Polyasm, _>(fixed_pointer_filter);
    require_always::<EBPF, arch::Ebpf, _>(fixed_pointer_filter);
    require_always::<XDP, arch::Xdp, _>(fixed_pointer_filter);
    require_not_always::<Verilog, arch::Fpga, _>(fixed_pointer_filter);
    require_always::<Wasm, arch::Wasm32, _>(fixed_pointer_filter);
    require_always::<EBPF, arch::Ebpf, _>(fixed_chunk_sum);
    require_always::<XDP, arch::Xdp, _>(fixed_chunk_sum);
    require_always::<Verilog, arch::Fpga, _>(fixed_chunk_sum);
    require_always::<Wasm, arch::Wasm32, _>(fixed_chunk_sum);
    require_always::<EBPF, arch::Ebpf, _>(generic_registered);
    require_always::<XDP, arch::Xdp, _>(generic_registered);
    require_always::<Verilog, arch::Fpga, _>(generic_registered);
    require_always::<Wasm, arch::Wasm32, _>(generic_registered);
    require_not_always::<EBPF, arch::Ebpf, _>(tier_difference);
    require_not_always::<XDP, arch::Xdp, _>(tier_difference);
    require_always::<Verilog, arch::Fpga, _>(tier_difference);
    require_always::<Wasm, arch::Wasm32, _>(tier_difference);
    require_always::<EBPF, arch::Ebpf, _>(static_fast);
    require_always::<XDP, arch::Xdp, _>(static_fast);
    require_always::<Verilog, arch::Fpga, _>(static_fast);
    require_always::<Wasm, arch::Wasm32, _>(static_fast);
    require_always::<StaticClock, arch::Current, _>(static_current_fast);
    require_always::<EBPF, arch::Ebpf, _>(static_current_fast);
    require_always::<XDP, arch::Xdp, _>(static_current_fast);
    require_always::<Verilog, arch::Fpga, _>(static_current_fast);
    require_always::<Wasm, arch::Wasm32, _>(static_current_fast);
    require_always::<EBPF, arch::Ebpf, _>(static_safe_fast);
    require_always::<XDP, arch::Xdp, _>(static_safe_fast);
    require_always::<Verilog, arch::Fpga, _>(static_safe_fast);
    require_always::<Wasm, arch::Wasm32, _>(static_safe_fast);
    require_always::<EBPF, arch::Ebpf, _>(static_function_choice);
    require_always::<XDP, arch::Xdp, _>(static_function_choice);
    require_always::<Verilog, arch::Fpga, _>(static_function_choice);
    require_always::<Wasm, arch::Wasm32, _>(static_function_choice);
    require_always::<EBPF, arch::Ebpf, _>(static_proven_function_choice);
    require_always::<XDP, arch::Xdp, _>(static_proven_function_choice);
    require_always::<Verilog, arch::Fpga, _>(static_proven_function_choice);
    require_always::<Wasm, arch::Wasm32, _>(static_proven_function_choice);
    require_always::<EBPF, arch::Ebpf, _>(static_closure_choice);
    require_always::<XDP, arch::Xdp, _>(static_closure_choice);
    require_always::<Verilog, arch::Fpga, _>(static_closure_choice);
    require_always::<Wasm, arch::Wasm32, _>(static_closure_choice);
    require_always::<EBPF, arch::Ebpf, _>(static_current_function_choice);
    require_always::<XDP, arch::Xdp, _>(static_current_function_choice);
    require_always::<Verilog, arch::Fpga, _>(static_current_function_choice);
    require_always::<Wasm, arch::Wasm32, _>(static_current_function_choice);
    require_always::<EBPF, arch::Ebpf, _>(static_current_closure_choice);
    require_always::<XDP, arch::Xdp, _>(static_current_closure_choice);
    require_always::<Verilog, arch::Fpga, _>(static_current_closure_choice);
    require_always::<Wasm, arch::Wasm32, _>(static_current_closure_choice);
    require_always::<EBPF, arch::Ebpf, _>(static_safe_function_choice);
    require_always::<XDP, arch::Xdp, _>(static_safe_function_choice);
    require_always::<Verilog, arch::Fpga, _>(static_safe_function_choice);
    require_always::<Wasm, arch::Wasm32, _>(static_safe_function_choice);
    require_not_always::<XDP, arch::Xdp, _>(runtime_function_left);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_function_left);
    require_not_always::<XDP, arch::Xdp, _>(runtime_function_right);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_function_right);
    require_not_always::<XDP, arch::Xdp, _>(runtime_closure_left);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_closure_left);
    require_not_always::<XDP, arch::Xdp, _>(runtime_closure_right);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_closure_right);
    require_not_always::<EBPF, arch::Ebpf, _>(runtime_capturing_closure_left);
    require_not_always::<XDP, arch::Xdp, _>(runtime_capturing_closure_left);
    require_not_always::<Verilog, arch::Fpga, _>(
        runtime_capturing_closure_left,
    );
    require_not_always::<EBPF, arch::Ebpf, _>(runtime_capturing_closure_right);
    require_not_always::<XDP, arch::Xdp, _>(runtime_capturing_closure_right);
    require_not_always::<Verilog, arch::Fpga, _>(
        runtime_capturing_closure_right,
    );
    require_not_always::<EBPF, arch::Ebpf, _>(reset_runtime_observation);
    require_not_always::<XDP, arch::Xdp, _>(reset_runtime_observation);
    require_not_always::<Verilog, arch::Fpga, _>(reset_runtime_observation);
    require_not_always::<XDP, arch::Xdp, _>(runtime_samples);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_samples);
    require_not_always::<EBPF, arch::Ebpf, _>(runtime_result);
    require_not_always::<XDP, arch::Xdp, _>(runtime_result);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_result);
    require_not_always::<EBPF, arch::Ebpf, _>(runtime_function_choice);
    require_not_always::<XDP, arch::Xdp, _>(runtime_function_choice);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_function_choice);
    require_not_always::<EBPF, arch::Ebpf, _>(runtime_closure_choice);
    require_not_always::<XDP, arch::Xdp, _>(runtime_closure_choice);
    require_not_always::<Verilog, arch::Fpga, _>(runtime_closure_choice);
    require_not_always::<EBPF, arch::Ebpf, _>(runtime_capturing_closure_choice);
    require_not_always::<XDP, arch::Xdp, _>(runtime_capturing_closure_choice);
    require_not_always::<Verilog, arch::Fpga, _>(
        runtime_capturing_closure_choice,
    );
    require_always::<Wasm, arch::Wasm32, _>(panic);
    require_not_always::<EBPF, arch::Ebpf, _>(panic);
    require_not_always::<XDP, arch::Xdp, _>(panic);
    require_not_always::<Verilog, arch::Fpga, _>(panic);
    require_not_always::<EBPF, arch::Ebpf, _>(polyasm_entry);
    require_not_always::<XDP, arch::Xdp, _>(polyasm_entry);
    require_not_always::<Verilog, arch::Fpga, _>(polyasm_entry);
    // The entry calls this surface, and a closure literal has no pre-typeck
    // hardware proof, so every positive lane of a body reaching one stays
    // deferred. A deferred lane stays unclaimed: the negative rows above are
    // the entry's own decision, and absence of proof is not a disproof.
    // Every closure literal is a separate compiler item, so each closure is
    // bound once and reused. A closure carries its environment by reference,
    // which the normalized graph reads as a pointer, so `Fpga` is the one
    // lane a closure body leaves unclaimed.
    let closed = || 23_u32;
    let floating = || 2.5_f32;
    require_always::<EBPF, arch::Ebpf, _>(closed);
    require_always::<XDP, arch::Xdp, _>(closed);
    require_always::<Wasm, arch::Wasm32, _>(closed);
    require_not_always::<EBPF, arch::Ebpf, _>(floating);
    require_not_always::<XDP, arch::Xdp, _>(floating);
    require_not_always::<Verilog, arch::Fpga, _>(floating);
    require_always::<Wasm, arch::Wasm32, _>(floating);
}

/// Halts the guest, which owns no unwinder and no host to report to.
#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

/// Returns zero when every offload tier answered its own exact value.
#[inline(never)]
pub fn polyasm_entry() -> u32 {
    verify_offload_matrix();
    let kernel = ebpf_only_u32();
    let user = ebpf_compatible();
    let user_space = ebpf_user_only();
    let fpga = verilog_only(kernel, user);
    let portable = universal();
    let selected = static_function_choice();
    let closure_selected = static_closure_choice();
    let current_selected = static_current_function_choice();
    let current_closure_selected = static_current_closure_choice();
    let safe_selected = static_safe_function_choice();
    let floating = wasm_only_bits();
    let pointer = fixed_pointer_filter();
    let chunk = fixed_chunk_sum();
    let generic = generic_registered();
    let difference = tier_difference(0_u32, kernel, 42_u32);
    let difference = tier_difference(difference, user, 30_u32);
    let difference = tier_difference(difference, user_space, 7_u32);
    let difference = tier_difference(difference, fpga, 75_u32);
    let difference = tier_difference(difference, portable, 19_u32);
    let difference = tier_difference(difference, selected, 31_u32);
    let difference = tier_difference(difference, closure_selected, 41_u32);
    let difference = tier_difference(difference, current_selected, 61_u32);
    let difference =
        tier_difference(difference, current_closure_selected, 47_u32);
    let difference = tier_difference(difference, safe_selected, 89_u32);
    // `wasm_only_bits` returns the exact `3.75_f32` bit pattern.
    let difference = tier_difference(difference, floating, 0x4070_0000_u32);
    let difference = tier_difference(difference, pointer, 0x4552_524f_u32);
    let difference = tier_difference(difference, chunk, 512_u32);
    tier_difference(difference, generic, 59_u32)
}
