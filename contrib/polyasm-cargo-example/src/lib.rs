#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};
use polyasm::property::{
    EBPF, LinuxSafe, RuntimeCallable, StaticClock, StaticMemory, TickSample,
    Verilog, Wasm, arch, bind_static_clock, invoke_runtime_faster,
    invoke_static_faster_exact, invoke_static_faster_proven, require_always,
    require_not_always, require_statement,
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

// `only` names the accelerator lane. A proved portable Wasm fallback remains
// available for every eBPF or Verilog region in this mixed guest.
#[inline(never)]
pub extern "C" fn ebpf_only() -> i8 {
    let a = 42;
    let b = &a as *const i32;
    let c = unsafe { *b };
    c as i8
}

#[inline(never)]
fn ebpf_only_u32() -> u32 {
    let value = ebpf_only();
    if value == 42_i8 { 42_u32 } else { 0_u32 }
}

#[inline(never)]
pub fn ebpf_compatible() -> u32 {
    13_u32 + 17_u32
}

#[inline(never)]
pub fn ebpf_user_only() -> u32 {
    unsafe { ptr::read_volatile(&raw const USER_SPACE_VALUE) }
}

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

#[inline(never)]
pub fn universal() -> u32 {
    19_u32
}

#[inline(never)]
pub fn generic_registered() -> u32 {
    59_u32
}

#[inline(never)]
pub fn static_fast() -> u32 {
    31_u32
}

#[inline(never)]
pub fn static_slow() -> u32 {
    37_u32
}

#[inline(never)]
pub fn static_current_fast() -> u32 {
    61_u32
}

#[inline(never)]
pub fn static_current_slow() -> u32 {
    67_u32
}

#[inline(never)]
pub fn static_safe_fast() -> u32 {
    89_u32
}

#[inline(never)]
pub fn static_safe_slow() -> u32 {
    97_u32
}

#[inline(never)]
fn runtime_function_left() -> u32 {
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_LEFT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    71_u32
}

#[inline(never)]
fn runtime_function_right() -> u32 {
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) };
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_RIGHT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    73_u32
}

#[inline(never)]
fn runtime_closure_left() -> u32 {
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_LEFT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    79_u32
}

#[inline(never)]
fn runtime_closure_right() -> u32 {
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) };
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_RIGHT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    83_u32
}

#[inline(never)]
fn runtime_capturing_closure_left(value: u32) -> u32 {
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_LEFT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    value
}

#[inline(never)]
fn runtime_capturing_closure_right(value: u32) -> u32 {
    let calls = unsafe { ptr::read_volatile(&raw const RUNTIME_RIGHT_CALLS) };
    unsafe {
        ptr::write_volatile(
            &raw mut RUNTIME_RIGHT_CALLS,
            calls.wrapping_add(1_u32),
        )
    };
    value
}

#[inline(never)]
fn reset_runtime_observation(left_ticks: u64, right_ticks: u64) {
    unsafe {
        ptr::write_volatile(&raw mut RUNTIME_LEFT_CALLS, 0_u32);
        ptr::write_volatile(&raw mut RUNTIME_LEFT_TICKS, left_ticks);
        ptr::write_volatile(&raw mut RUNTIME_RIGHT_CALLS, 0_u32);
        ptr::write_volatile(&raw mut RUNTIME_RIGHT_TICKS, right_ticks);
    }
}

#[inline(never)]
fn runtime_samples() -> Option<(TickSample, TickSample)> {
    let left_ticks =
        unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_TICKS) };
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

#[inline(never)]
fn runtime_result(selected: Option<u32>) -> u32 {
    let left_calls =
        unsafe { ptr::read_volatile(&raw const RUNTIME_LEFT_CALLS) };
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

#[inline(never)]
pub fn static_proven_function_choice() -> u32 {
    let fast =
        bind_static_clock::<arch::IntelAgilexAt300Mhz, _, 2>(static_fast);
    let slow =
        bind_static_clock::<arch::XilinxZynq7000At100Mhz, _, 2>(static_slow);
    invoke_static_faster_proven(fast, slow)
}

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

#[inline(never)]
pub fn static_current_function_choice() -> u32 {
    invoke_static_faster_exact::<
        _,
        _,
        arch::XilinxAlveoU250At250Mhz,
        arch::XilinxZynq7000At100Mhz,
        _,
        2,
        2,
    >(static_current_fast, static_current_slow)
}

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

#[inline(never)]
pub fn wasm_only() -> f32 {
    1.25_f32 + 2.5_f32
}

#[inline(never)]
fn wasm_only_bits() -> u32 {
    wasm_only().to_bits()
}

#[inline(never)]
fn mix_digest(state: u32, tag: u32, value: u32) -> u32 {
    (state ^ tag ^ value).wrapping_mul(0x0100_0193_u32)
}

#[inline(never)]
pub fn fixed_pointer_filter() -> u32 {
    let record = 0x4552_524f_u32;
    let pointer = &record as *const u32;
    unsafe { *pointer }
}

#[inline(never)]
pub fn fixed_chunk_sum() -> u32 {
    256_u32 + 256_u32
}

fn verify_offload_matrix() {
    require_always::<StaticMemory, arch::Polyasm, _>(ebpf_only);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_only);
    require_always::<LinuxSafe, arch::Ebpf, _>(ebpf_only);
    require_not_always::<Verilog, arch::Fpga, _>(ebpf_only);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_only);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_compatible);
    require_always::<Verilog, arch::Fpga, _>(ebpf_compatible);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_compatible);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_user_only);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(ebpf_user_only);
    require_not_always::<Verilog, arch::Fpga, _>(ebpf_user_only);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_user_only);
    require_always::<Verilog, arch::Fpga, _>(verilog_only);
    require_not_always::<EBPF, arch::Ebpf, _>(verilog_only);
    require_always::<Wasm, arch::Wasm32, _>(verilog_only);
    require_always::<Wasm, arch::Wasm32, _>(wasm_only);
    require_not_always::<EBPF, arch::Ebpf, _>(wasm_only);
    require_not_always::<Verilog, arch::Fpga, _>(wasm_only);
    require_always::<EBPF, arch::Ebpf, _>(universal);
    require_always::<LinuxSafe, arch::Ebpf, _>(universal);
    require_always::<Verilog, arch::Fpga, _>(universal);
    require_always::<Wasm, arch::Wasm32, _>(universal);
    require_always::<StaticMemory, arch::Polyasm, _>(fixed_pointer_filter);
    require_always::<EBPF, arch::Ebpf, _>(fixed_pointer_filter);
    require_not_always::<Verilog, arch::Fpga, _>(fixed_pointer_filter);
    require_always::<Wasm, arch::Wasm32, _>(fixed_pointer_filter);
    require_always::<EBPF, arch::Ebpf, _>(fixed_chunk_sum);
    require_always::<Verilog, arch::Fpga, _>(fixed_chunk_sum);
    require_always::<Wasm, arch::Wasm32, _>(fixed_chunk_sum);
    require_always::<EBPF, arch::Ebpf, _>(generic_registered);
    require_always::<StaticClock, arch::Current, _>(static_current_fast);
    require_always::<StaticClock, arch::Current, _>(static_current_slow);
    require_always::<Wasm, arch::Wasm32, _>(static_proven_function_choice);
    require_always::<EBPF, arch::Ebpf, _>(|| 23_u32);
    require_not_always::<EBPF, arch::Ebpf, _>(|| 2.5_f32);
}

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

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
    let digest = mix_digest(0x811c_9dc5_u32, 1_u32, kernel);
    let digest = mix_digest(digest, 2_u32, user);
    let digest = mix_digest(digest, 3_u32, user_space);
    let digest = mix_digest(digest, 4_u32, fpga);
    let digest = mix_digest(digest, 5_u32, portable);
    let digest = mix_digest(digest, 6_u32, selected);
    let digest = mix_digest(digest, 7_u32, closure_selected);
    let digest = mix_digest(digest, 8_u32, current_selected);
    let digest = mix_digest(digest, 9_u32, current_closure_selected);
    let digest = mix_digest(digest, 10_u32, safe_selected);
    let digest = mix_digest(digest, 11_u32, floating);
    let digest = mix_digest(digest, 12_u32, pointer);
    let digest = mix_digest(digest, 13_u32, chunk);
    mix_digest(digest, 14_u32, generic)
}
