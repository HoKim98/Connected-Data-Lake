use std::{
    hint::black_box,
    time::{Duration, Instant},
};

use polytime_compiler::performance::affinity::{assert_pinned, pin_to_one_cpu};
use polytime_runtime::{
    GuestMemory, Limits, LinearMemory, Value, WasmArtifact,
    WasmMemoryProtection,
    polyasm::{
        ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, ByteOrder,
        Function, Instruction, Module, Opcode, ValueType,
    },
};

const DYNAMIC_ADDRESS: u32 = 16;
const INVOCATIONS: u32 = 20_000;
const PARTS_PER_MILLION: i128 = 1_000_000;
const PROVEN_PAIRS: u32 = 128;
const SAMPLE_COUNT: usize = 21;
const STATIC_ADDRESS: u32 = 8;
const STATIC_VALUE: u32 = 42;
const WARMUP_COUNT: usize = 4;
const WARMUP_INVOCATIONS: u32 = 2_000;

fn main() {
    require_release();
    let (affinity, cpu) = pin_to_one_cpu();
    let module = proven_access_workload();
    let automatic = WasmArtifact::compile(&module).unwrap();
    let guarded = WasmArtifact::compile_with_memory_protection(
        &module,
        WasmMemoryProtection::Guarded,
    )
    .unwrap();
    // One workload, one byte stream: the pair differs only in the guard
    // plan the static-memory proof installs over the decoded bytecode.
    assert_eq!(&automatic.bytes()[..8], b"\0asm\x01\0\0\0");
    assert_eq!(automatic.bytes(), guarded.bytes());
    let expected = u64::from(PROVEN_PAIRS) * 2;
    let automatic_plan = automatic.protection_plan();
    let guarded_plan = guarded.protection_plan();
    let elided = automatic_plan.elided_memory_guards();
    let retained = automatic_plan.retained_memory_guards();
    assert_eq!(elided, expected);
    assert_eq!(retained, 1);
    assert_eq!(guarded_plan.elided_memory_guards(), 0);
    assert_eq!(guarded_plan.retained_memory_guards(), expected + 1);
    for warmup in 0..WARMUP_COUNT {
        let _ = measure_pair(
            &automatic,
            &guarded,
            WARMUP_INVOCATIONS,
            !warmup.is_multiple_of(2),
        );
    }
    let mut automatic_samples = Vec::with_capacity(SAMPLE_COUNT);
    let mut guarded_samples = Vec::with_capacity(SAMPLE_COUNT);
    let mut savings = Vec::with_capacity(SAMPLE_COUNT);
    let mut winning_pairs = 0_usize;
    for sample in 0..SAMPLE_COUNT {
        let (automatic_elapsed, guarded_elapsed) = measure_pair(
            &automatic,
            &guarded,
            INVOCATIONS,
            !sample.is_multiple_of(2),
        );
        let saving = relative_saving_ppm(automatic_elapsed, guarded_elapsed);
        let ratio = ratio_ppm(automatic_elapsed, guarded_elapsed);
        if guarded_elapsed > automatic_elapsed {
            winning_pairs += 1;
        }
        println!(
            "wasm-guard-raw: cpu={cpu} sample={sample} \
             invocations={INVOCATIONS} automatic-ns={} guarded-ns={} \
             saving-ppm={saving} ratio-ppm={ratio}",
            automatic_elapsed.as_nanos(),
            guarded_elapsed.as_nanos(),
        );
        automatic_samples.push(automatic_elapsed);
        guarded_samples.push(guarded_elapsed);
        savings.push(saving);
    }
    assert_pinned(cpu);
    let automatic_median = median(&automatic_samples);
    let guarded_median = median(&guarded_samples);
    let median_ratio = ratio_ppm(automatic_median, guarded_median);
    let [saving_low, saving_median, saving_high] = quartiles(&savings);
    let saving_noise = saving_high
        .saturating_sub(saving_median)
        .max(saving_median.saturating_sub(saving_low));
    println!(
        "wasm-guard-campaign: cpu={cpu} samples={SAMPLE_COUNT} \
         warmups={WARMUP_COUNT} invocations={INVOCATIONS} \
         elided-accesses={elided} retained-accesses={retained} \
         automatic-median-ns={} guarded-median-ns={} \
         saving-q1-ppm={saving_low} saving-median-ppm={saving_median} \
         saving-q3-ppm={saving_high} median-ratio-ppm={median_ratio} \
         winning-pairs={winning_pairs}",
        automatic_median.as_nanos(),
        guarded_median.as_nanos(),
    );
    assert!(
        median_ratio > PARTS_PER_MILLION,
        "the guarded median did not exceed the elided median",
    );
    assert!(
        winning_pairs * 4 > SAMPLE_COUNT * 3,
        "guard elision did not win a strict three-quarter supermajority",
    );
    assert!(
        saving_low > 0,
        "the paired relative-saving lower quartile was not positive",
    );
    assert!(
        saving_noise < saving_median,
        "the median paired relative saving did not exceed sample noise",
    );
    drop(affinity);
}

#[cfg(debug_assertions)]
fn require_release() {
    panic!(
        "the Wasm guard-elision measurement must run with the release bench \
         profile"
    );
}

#[cfg(not(debug_assertions))]
fn require_release() {}

/// Builds the one function shape lowering accepts: a root scope plus the
/// complete statement partition `always_block_starts` publishes.
fn explicit_function(
    name: &str,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
) -> Function {
    let mut function = Function::new(name, params, result, registers, code);
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        ALWAYS_CAPABILITY_MASK,
    ));
    let starts = ::polytime_runtime::polyasm::always_block_starts(&function)
        .expect("block starts must be representable");
    for (block, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let body_end = end
            - u32::from(
                end.checked_sub(1)
                    .and_then(|pc| function.code().get(pc as usize))
                    .is_some_and(|instruction| {
                        matches!(
                            instruction.opcode,
                            Opcode::Branch
                                | Opcode::BranchIf
                                | Opcode::PortableFallback
                                | Opcode::Return
                                | Opcode::Trap
                        )
                    }),
            );
        for pc in start..body_end {
            function.push_always_scope(AlwaysScope::new(
                AlwaysScopeKind::Statement,
                block as u32,
                pc - start,
                ALWAYS_CAPABILITY_MASK,
            ));
        }
    }
    function
}

fn measure_invocations(artifact: &WasmArtifact, invocations: u32) -> Duration {
    let mut memory = seeded_memory();
    let started = Instant::now();
    for _ in 0..invocations {
        let output = artifact
            .invoke_entry(
                black_box(&[Value::u64(u64::from(DYNAMIC_ADDRESS))]),
                black_box(&mut memory),
                Limits::default(),
            )
            .unwrap();
        assert_eq!(black_box(output.as_slice()), [Value::u32(STATIC_VALUE)]);
    }
    started.elapsed()
}

fn measure_pair(
    automatic: &WasmArtifact,
    guarded: &WasmArtifact,
    invocations: u32,
    reversed: bool,
) -> (Duration, Duration) {
    if reversed {
        let guarded = measure_invocations(guarded, invocations);
        (measure_invocations(automatic, invocations), guarded)
    } else {
        let automatic = measure_invocations(automatic, invocations);
        (automatic, measure_invocations(guarded, invocations))
    }
}

fn median(samples: &[Duration]) -> Duration {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn proven_access_workload() -> Module {
    let address = i64::from(STATIC_ADDRESS);
    let mut code = vec![Instruction::constant(ValueType::U64, 1, address)];
    for _ in 0..PROVEN_PAIRS {
        code.push(Instruction::load(
            ByteOrder::Little,
            ValueType::U32,
            2,
            1,
            0,
        ));
        code.push(Instruction::store(
            ByteOrder::Little,
            ValueType::U32,
            1,
            2,
            0,
        ));
    }
    // The one address the analyzer cannot bound keeps a guard in both
    // artifacts, so the pair differs only in the proven accesses.
    code.push(Instruction::load(
        ByteOrder::Little,
        ValueType::U32,
        3,
        0,
        0,
    ));
    code.push(Instruction::return_(ValueType::U32, 2));
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "proven_pairs_and_one_dynamic_load",
        vec![ValueType::U64],
        Some(ValueType::U32),
        vec![
            ValueType::U64,
            ValueType::U64,
            ValueType::U32,
            ValueType::U32,
        ],
        code,
    ));
    module
}

fn quartiles(samples: &[i128]) -> [i128; 3] {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    [
        sorted[sorted.len() / 4],
        sorted[sorted.len() / 2],
        sorted[sorted.len() * 3 / 4],
    ]
}

/// Returns the guarded run divided by the elided run, in parts per million.
fn ratio_ppm(automatic: Duration, guarded: Duration) -> i128 {
    assert!(
        !automatic.is_zero(),
        "the benchmark clock did not resolve the elided duration",
    );
    i128::try_from(guarded.as_nanos())
        .unwrap()
        .checked_mul(PARTS_PER_MILLION)
        .unwrap()
        / i128::try_from(automatic.as_nanos()).unwrap()
}

fn relative_saving_ppm(automatic: Duration, guarded: Duration) -> i128 {
    assert!(
        !automatic.is_zero() && !guarded.is_zero(),
        "the benchmark clock did not resolve one paired duration",
    );
    let scale = i128::try_from(automatic.max(guarded).as_nanos()).unwrap();
    signed_delta_ns(automatic, guarded)
        .checked_mul(PARTS_PER_MILLION)
        .unwrap()
        / scale
}

fn seeded_memory() -> LinearMemory {
    let mut memory = LinearMemory::new(1).unwrap();
    let start = STATIC_ADDRESS as usize;
    memory.as_mut_slice()[start..start + 4]
        .copy_from_slice(&STATIC_VALUE.to_le_bytes());
    memory
}

fn signed_delta_ns(automatic: Duration, guarded: Duration) -> i128 {
    i128::try_from(guarded.as_nanos())
        .unwrap()
        .checked_sub(i128::try_from(automatic.as_nanos()).unwrap())
        .unwrap()
}
