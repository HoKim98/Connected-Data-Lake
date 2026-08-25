use std::ffi::{CStr, c_char, c_void};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use wamr_sys::{
    NativeSymbol, wasm_exec_env_t, wasm_func_get_param_count,
    wasm_func_get_param_types, wasm_func_get_result_count,
    wasm_func_get_result_types, wasm_function_inst_t, wasm_module_inst_t,
    wasm_module_t, wasm_runtime_call_wasm, wasm_runtime_deinstantiate,
    wasm_runtime_destroy, wasm_runtime_get_exception,
    wasm_runtime_get_exec_env_singleton, wasm_runtime_get_function_attachment,
    wasm_runtime_init, wasm_runtime_instantiate, wasm_runtime_load,
    wasm_runtime_lookup_function, wasm_runtime_register_natives,
    wasm_runtime_unload,
};

mod adverse;
mod stream;

use adverse::{GuestCase, encode_guest};

type AppResult<T> = Result<T, String>;

const DEFAULT_STACK_BYTES: u32 = 64 * 1024;
const DEFAULT_HEAP_BYTES: u32 = 64 * 1024;
const ERROR_BUFFER_BYTES: usize = 512;
const WAMR_I64_KIND: u8 = 1;

#[derive(Debug, PartialEq, Eq)]
struct InvokeArgs {
    guest: PathBuf,
    scalar: [u64; 8],
    stack_bytes: u32,
    heap_bytes: u32,
}

#[derive(Debug, PartialEq, Eq)]
struct MatrixArgs {
    invoke: InvokeArgs,
    case: Option<String>,
}

struct Invocation {
    expected: [u64; 8],
    calls: AtomicU64,
    mismatch: AtomicU64,
    callback_result: AtomicU64,
}

enum InvocationMode {
    Verify,
    Stream(stream::ConsumerArgs),
}

struct RuntimeGuard {
    _symbol: Box<NativeSymbol>,
}

impl Drop for RuntimeGuard {
    fn drop(&mut self) {
        unsafe { wasm_runtime_destroy() };
    }
}

struct ModuleGuard {
    module: wasm_module_t,
    _bytes: Vec<u8>,
}

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        unsafe { wasm_runtime_unload(self.module) };
    }
}

struct InstanceGuard {
    instance: wasm_module_inst_t,
}

#[derive(Debug, PartialEq, Eq)]
struct Activation {
    callbacks: u64,
    completion: u64,
    stream_outcome: Option<stream::Outcome>,
}

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        unsafe { wasm_runtime_deinstantiate(self.instance) };
    }
}

fn completion_for(fields: &[u64; 8]) -> u64 {
    let mut value = 0xcbf2_9ce4_8422_2325u64;
    for field in fields {
        for byte in field.to_le_bytes() {
            value ^= u64::from(byte);
            value = value.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    value
}

unsafe extern "C" fn submit_from_guest(
    exec_env: wasm_exec_env_t,
    capability: u64,
    offset: u64,
    size: u64,
    chunk_size: u64,
    ring_capacity: u64,
    pool_min_chunks: u64,
    timeout_ms: u64,
    fold_kind: u64,
) -> u64 {
    let attachment = unsafe { wasm_runtime_get_function_attachment(exec_env) };
    if attachment.is_null() {
        return 0;
    }
    let invocation = unsafe { &*attachment.cast::<Invocation>() };
    let observed = [
        capability,
        offset,
        size,
        chunk_size,
        ring_capacity,
        pool_min_chunks,
        timeout_ms,
        fold_kind,
    ];
    if invocation.calls.fetch_add(1, Ordering::AcqRel) != 0
        || observed != invocation.expected
    {
        invocation.mismatch.store(1, Ordering::Release);
        return 0;
    }
    let result = completion_for(&observed);
    invocation.callback_result.store(result, Ordering::Release);
    result
}

fn usage() -> &'static str {
    "Usage:\n\
     epipe-wamr-runner invoke --guest PATH --capability U64 --offset U64 \
       --size U64 --chunk-size U64 --ring-capacity U64 \
       --pool-min-chunks U64 --timeout-ms U64 --fold-kind U64 \
       [--stack-bytes U32] [--heap-bytes U32]\n\
     epipe-wamr-runner capability-matrix [--case NAME] --guest PATH \
       --capability U64 --offset U64 --size U64 --chunk-size U64 \
       --ring-capacity U64 --pool-min-chunks U64 --timeout-ms U64 \
       --fold-kind U64 [--stack-bytes U32] [--heap-bytes U32]\n\
     epipe-wamr-runner produce --path PATH --input PATH --capability U64 \
       [--offset U64] --size U64 --chunk-size U64 --ring-capacity U64 \
       --pool-min-chunks U64 --timeout-ms U64 --fold fnv|crc32c\n\
     epipe-wamr-runner host-consume --path PATH --capability U64 \
       [--offset U64] --size U64 --chunk-size U64 --ring-capacity U64 \
       --pool-min-chunks U64 --timeout-ms U64 --fold fnv|crc32c\n\
     epipe-wamr-runner guest-consume --guest PATH --path PATH \
       --capability U64 [--offset U64] --size U64 --chunk-size U64 \
       --ring-capacity U64 --pool-min-chunks U64 --timeout-ms U64 \
       --fold fnv|crc32c"
}

fn take_value(
    iterator: &mut impl Iterator<Item = String>,
    option: &str,
) -> AppResult<String> {
    iterator
        .next()
        .ok_or_else(|| format!("{option} requires a value"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, option: &str) -> AppResult<()> {
    if slot.replace(value).is_some() {
        Err(format!("{option} was supplied more than once"))
    } else {
        Ok(())
    }
}

fn parse_u64(text: &str, option: &str) -> AppResult<u64> {
    if text.is_empty()
        || text.starts_with('+')
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(format!("{option} requires a canonical decimal u64"));
    }
    text.parse()
        .map_err(|_| format!("{option} does not fit u64"))
}

fn parse_u32(text: &str, option: &str) -> AppResult<u32> {
    u32::try_from(parse_u64(text, option)?)
        .map_err(|_| format!("{option} does not fit u32"))
}

fn parse_invoke(
    mut iterator: impl Iterator<Item = String>,
) -> AppResult<InvokeArgs> {
    let mut guest = None;
    let mut fields: [Option<u64>; 8] = [None; 8];
    let mut stack_bytes = None;
    let mut heap_bytes = None;
    while let Some(option) = iterator.next() {
        let value = take_value(&mut iterator, &option)?;
        match option.as_str() {
            "--guest" => set_once(&mut guest, PathBuf::from(value), &option)?,
            "--capability" => {
                set_once(&mut fields[0], parse_u64(&value, &option)?, &option)?
            }
            "--offset" => {
                set_once(&mut fields[1], parse_u64(&value, &option)?, &option)?
            }
            "--size" => {
                set_once(&mut fields[2], parse_u64(&value, &option)?, &option)?
            }
            "--chunk-size" => {
                set_once(&mut fields[3], parse_u64(&value, &option)?, &option)?
            }
            "--ring-capacity" => {
                set_once(&mut fields[4], parse_u64(&value, &option)?, &option)?
            }
            "--pool-min-chunks" => {
                set_once(&mut fields[5], parse_u64(&value, &option)?, &option)?
            }
            "--timeout-ms" => {
                set_once(&mut fields[6], parse_u64(&value, &option)?, &option)?
            }
            "--fold-kind" => {
                set_once(&mut fields[7], parse_u64(&value, &option)?, &option)?
            }
            "--stack-bytes" => set_once(
                &mut stack_bytes,
                parse_u32(&value, &option)?,
                &option,
            )?,
            "--heap-bytes" => {
                set_once(&mut heap_bytes, parse_u32(&value, &option)?, &option)?
            }
            _ => return Err(format!("unknown option {option}")),
        }
    }
    let guest = guest.ok_or("--guest is required")?;
    let scalar = [
        fields[0].ok_or("--capability is required")?,
        fields[1].ok_or("--offset is required")?,
        fields[2].ok_or("--size is required")?,
        fields[3].ok_or("--chunk-size is required")?,
        fields[4].ok_or("--ring-capacity is required")?,
        fields[5].ok_or("--pool-min-chunks is required")?,
        fields[6].ok_or("--timeout-ms is required")?,
        fields[7].ok_or("--fold-kind is required")?,
    ];
    for (name, value) in [
        ("capability", scalar[0]),
        ("size", scalar[2]),
        ("chunk-size", scalar[3]),
        ("ring-capacity", scalar[4]),
        ("pool-min-chunks", scalar[5]),
        ("timeout-ms", scalar[6]),
        ("fold-kind", scalar[7]),
    ] {
        if value == 0 {
            return Err(format!("--{name} must be nonzero"));
        }
    }
    let stack_bytes = stack_bytes.unwrap_or(DEFAULT_STACK_BYTES);
    let heap_bytes = heap_bytes.unwrap_or(DEFAULT_HEAP_BYTES);
    if stack_bytes == 0 || heap_bytes == 0 {
        return Err("stack and heap sizes must be nonzero".to_owned());
    }
    Ok(InvokeArgs {
        guest,
        scalar,
        stack_bytes,
        heap_bytes,
    })
}

fn parse_matrix(
    iterator: impl Iterator<Item = String>,
) -> AppResult<MatrixArgs> {
    let mut iterator = iterator;
    let mut invoke = Vec::new();
    let mut case = None;
    while let Some(option) = iterator.next() {
        let value = take_value(&mut iterator, &option)?;
        if option == "--case" {
            set_once(&mut case, value, &option)?;
        } else {
            invoke.push(option);
            invoke.push(value);
        }
    }
    Ok(MatrixArgs {
        invoke: parse_invoke(invoke.into_iter())?,
        case,
    })
}

fn error_text(buffer: &[c_char]) -> String {
    let bytes = buffer
        .iter()
        .copied()
        .map(|byte| byte as u8)
        .take_while(|byte| *byte != 0)
        .collect::<Vec<_>>();
    if bytes.is_empty() {
        return "WAMR supplied no diagnostic".to_owned();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn pack_cells(fields: &[u64; 8]) -> [u32; 16] {
    let mut cells = [0u32; 16];
    for (index, value) in fields.iter().enumerate() {
        let bytes = value.to_ne_bytes();
        cells[index * 2] = u32::from_ne_bytes(bytes[..4].try_into().unwrap());
        cells[index * 2 + 1] =
            u32::from_ne_bytes(bytes[4..].try_into().unwrap());
    }
    cells
}

fn unpack_result(cells: &[u32]) -> u64 {
    assert!(cells.len() >= 2);
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&cells[0].to_ne_bytes());
    bytes[4..].copy_from_slice(&cells[1].to_ne_bytes());
    u64::from_ne_bytes(bytes)
}

fn pack_result(value: u64) -> [u32; 2] {
    let bytes = value.to_ne_bytes();
    [
        u32::from_ne_bytes(bytes[..4].try_into().unwrap()),
        u32::from_ne_bytes(bytes[4..].try_into().unwrap()),
    ]
}

fn call_wasm_checked(
    instance: wasm_module_inst_t,
    exec_env: wasm_exec_env_t,
    function: wasm_function_inst_t,
    cells: &mut [u32],
) -> AppResult<()> {
    if unsafe {
        wasm_runtime_call_wasm(
            exec_env,
            function,
            cells.len() as u32,
            cells.as_mut_ptr(),
        )
    } {
        return Ok(());
    }
    let exception = unsafe { wasm_runtime_get_exception(instance) };
    let message = if exception.is_null() {
        "WAMR call failed without an exception".to_owned()
    } else {
        unsafe { CStr::from_ptr(exception) }
            .to_string_lossy()
            .into_owned()
    };
    Err(message)
}

fn require_i64_signature(
    function: wasm_function_inst_t,
    instance: wasm_module_inst_t,
    parameter_count: usize,
    export: &str,
) -> AppResult<()> {
    let expected_parameters = u32::try_from(parameter_count)
        .map_err(|_| "signature parameter count exceeds u32")?;
    let observed_parameters =
        unsafe { wasm_func_get_param_count(function, instance) };
    let observed_results =
        unsafe { wasm_func_get_result_count(function, instance) };
    if observed_parameters != expected_parameters || observed_results != 1 {
        return Err(format!(
            "guest export {export} must have {parameter_count} i64 parameters and one i64 result"
        ));
    }
    let mut parameter_types = vec![0u8; parameter_count];
    let mut result_type = [0u8; 1];
    unsafe {
        wasm_func_get_param_types(
            function,
            instance,
            parameter_types.as_mut_ptr(),
        );
        wasm_func_get_result_types(
            function,
            instance,
            result_type.as_mut_ptr(),
        );
    }
    if parameter_types.iter().any(|kind| *kind != WAMR_I64_KIND)
        || result_type[0] != WAMR_I64_KIND
    {
        return Err(format!(
            "guest export {export} must have {parameter_count} i64 parameters and one i64 result"
        ));
    }
    Ok(())
}

fn activate_mode(
    mut bytes: Vec<u8>,
    scalar: [u64; 8],
    stack_bytes: u32,
    heap_bytes: u32,
    mode: InvocationMode,
) -> AppResult<Activation> {
    let invocation = Invocation {
        expected: scalar,
        calls: AtomicU64::new(0),
        mismatch: AtomicU64::new(0),
        callback_result: AtomicU64::new(0),
    };
    let symbol = Box::new(NativeSymbol {
        symbol: c"submit".as_ptr(),
        func_ptr: submit_from_guest as *const () as *mut c_void,
        signature: c"(IIIIIIII)I".as_ptr(),
        attachment: ptr::from_ref(&invocation).cast_mut().cast::<c_void>(),
    });
    if !unsafe { wasm_runtime_init() } {
        return Err("WAMR initialization failed".to_owned());
    }
    let mut runtime = RuntimeGuard { _symbol: symbol };
    if !unsafe {
        wasm_runtime_register_natives(
            c"epipe_host".as_ptr(),
            ptr::from_mut(runtime._symbol.as_mut()),
            1,
        )
    } {
        return Err("WAMR native registration failed".to_owned());
    }

    let byte_count = u32::try_from(bytes.len())
        .map_err(|_| "guest module exceeds the WAMR u32 input bound")?;
    let mut error = [0 as c_char; ERROR_BUFFER_BYTES];
    let module = unsafe {
        wasm_runtime_load(
            bytes.as_mut_ptr(),
            byte_count,
            error.as_mut_ptr(),
            error.len() as u32,
        )
    };
    if module.is_null() {
        return Err(format!("WAMR load failed: {}", error_text(&error)));
    }
    let _module = ModuleGuard {
        module,
        _bytes: bytes,
    };

    error.fill(0);
    let instance = unsafe {
        wasm_runtime_instantiate(
            module,
            stack_bytes,
            heap_bytes,
            error.as_mut_ptr(),
            error.len() as u32,
        )
    };
    if instance.is_null() {
        return Err(format!(
            "WAMR instantiation failed: {}",
            error_text(&error)
        ));
    }
    let _instance = InstanceGuard { instance };
    let function =
        unsafe { wasm_runtime_lookup_function(instance, c"consume".as_ptr()) };
    if function.is_null() {
        return Err("guest does not export consume".to_owned());
    }
    require_i64_signature(function, instance, 8, "consume")?;
    let exec_env = unsafe { wasm_runtime_get_exec_env_singleton(instance) };
    if exec_env.is_null() {
        return Err("WAMR did not provide an execution environment".to_owned());
    }
    let mut cells = pack_cells(&scalar);
    call_wasm_checked(instance, exec_env, function, &mut cells)?;
    let observed_result = unpack_result(&cells);
    let calls = invocation.calls.load(Ordering::Acquire);
    let mismatch = invocation.mismatch.load(Ordering::Acquire);
    let expected_result = invocation.callback_result.load(Ordering::Acquire);
    if calls != 1 || mismatch != 0 || observed_result != expected_result {
        return Err(format!(
            "scalar activation mismatch: calls={calls}, mismatch={mismatch}, expected={expected_result}, observed={observed_result}"
        ));
    }
    let stream_outcome = match mode {
        InvocationMode::Verify => None,
        InvocationMode::Stream(args) => {
            let completion = unsafe {
                wasm_runtime_lookup_function(instance, c"complete".as_ptr())
            };
            if completion.is_null() {
                return Err("guest does not export complete".to_owned());
            }
            require_i64_signature(completion, instance, 1, "complete")?;
            let outcome = stream::consume(&args).map_err(|error| {
                format!("guest stream effect failed: {error}")
            })?;
            let mut completion_cells = pack_result(outcome.fold);
            call_wasm_checked(
                instance,
                exec_env,
                completion,
                &mut completion_cells,
            )?;
            let relayed = unpack_result(&completion_cells);
            if relayed != outcome.fold {
                return Err(format!(
                    "guest completion mismatch: expected={}, observed={relayed}",
                    outcome.fold
                ));
            }
            Some(outcome)
        }
    };
    Ok(Activation {
        callbacks: calls,
        completion: stream_outcome
            .map_or(observed_result, |outcome| outcome.fold),
        stream_outcome,
    })
}

fn activate_bytes(
    bytes: Vec<u8>,
    scalar: [u64; 8],
    stack_bytes: u32,
    heap_bytes: u32,
) -> AppResult<Activation> {
    activate_mode(
        bytes,
        scalar,
        stack_bytes,
        heap_bytes,
        InvocationMode::Verify,
    )
}

#[derive(Clone, Copy)]
struct MatrixSpec {
    name: &'static str,
    guest: GuestCase,
    reason: &'static str,
    stage: &'static str,
    expected_error: &'static str,
}

fn matrix_specs() -> Vec<MatrixSpec> {
    const FIELDS: [(&str, &str); 8] = [
        ("mutate-capability", "capability"),
        ("mutate-offset", "offset"),
        ("mutate-region", "region"),
        ("mutate-chunk", "chunk"),
        ("mutate-capacity", "capacity"),
        ("mutate-minimum-credit", "minimum_credit"),
        ("mutate-timeout", "timeout"),
        ("mutate-fold", "fold"),
    ];
    let mut specs = FIELDS
        .into_iter()
        .enumerate()
        .map(|(index, (name, stage))| MatrixSpec {
            name,
            guest: GuestCase::Mutate(index),
            reason: "request_vector_mismatch",
            stage,
            expected_error: "calls=1, mismatch=1",
        })
        .collect::<Vec<_>>();
    specs.extend([
        MatrixSpec {
            name: "missing-request",
            guest: GuestCase::NoCallback,
            reason: "request_missing",
            stage: "request_count",
            expected_error: "calls=0",
        },
        MatrixSpec {
            name: "repeated-request",
            guest: GuestCase::DoubleCallback,
            reason: "request_repeated",
            stage: "request_count",
            expected_error: "calls=2, mismatch=1",
        },
        MatrixSpec {
            name: "nonordinary-return",
            guest: GuestCase::TrapAfterCallback,
            reason: "guest_trap",
            stage: "ordinary_return",
            expected_error: "unreachable",
        },
        MatrixSpec {
            name: "missing-entry",
            guest: GuestCase::MissingExport,
            reason: "request_entry_missing",
            stage: "module_shape",
            expected_error: "does not export consume",
        },
        MatrixSpec {
            name: "malformed-module",
            guest: GuestCase::Malformed,
            reason: "malformed_module",
            stage: "module_load",
            expected_error: "WAMR load failed",
        },
    ]);
    specs
}

fn capability_matrix(args: MatrixArgs) -> AppResult<()> {
    let positive = fs::read(&args.invoke.guest).map_err(|error| {
        format!("cannot read {}: {error}", args.invoke.guest.display())
    })?;
    let specs = matrix_specs();
    if let Some(selected) = &args.case
        && !specs.iter().any(|spec| spec.name == selected)
    {
        return Err(format!("unknown matrix case {selected}"));
    }
    let mut scheduled = 0usize;
    for spec in specs.iter().filter(|spec| {
        args.case.as_deref().is_none_or(|name| name == spec.name)
    }) {
        let adverse = encode_guest(spec.guest)?;
        let error = match activate_bytes(
            adverse,
            args.invoke.scalar,
            args.invoke.stack_bytes,
            args.invoke.heap_bytes,
        ) {
            Ok(activation) => {
                return Err(format!(
                    "matrix case {} unexpectedly succeeded: callbacks={}, completion={}",
                    spec.name, activation.callbacks, activation.completion
                ));
            }
            Err(error) => error,
        };
        if !error.contains(spec.expected_error) {
            return Err(format!(
                "matrix case {} expected {:?}, observed {:?}",
                spec.name, spec.expected_error, error
            ));
        }
        println!(
            "REQUEST_VECTOR_REJECTION v=1 case={} reason={} stage={} oracle=expected_fragment_matched terminal=denied",
            spec.name, spec.reason, spec.stage
        );
        let recovery = activate_bytes(
            positive.clone(),
            args.invoke.scalar,
            args.invoke.stack_bytes,
            args.invoke.heap_bytes,
        )?;
        println!(
            "REQUEST_VECTOR_RECOVERY v=1 case={} actual_wasm_guest=1 callbacks={} token={} terminal=success",
            spec.name, recovery.callbacks, recovery.completion
        );
        scheduled = scheduled
            .checked_add(1)
            .ok_or("matrix case count overflows")?;
    }
    println!(
        "REQUEST_VECTOR_SUMMARY v=1 scheduled={scheduled} denied={scheduled} recovered={scheduled} terminal=success"
    );
    Ok(())
}

fn invoke(args: InvokeArgs) -> AppResult<()> {
    let bytes = fs::read(&args.guest).map_err(|error| {
        format!("cannot read {}: {error}", args.guest.display())
    })?;
    let activation =
        activate_bytes(bytes, args.scalar, args.stack_bytes, args.heap_bytes)?;
    println!(
        "actual_wasm_guest=1 scalar_fields=8 callbacks={} completion={}",
        activation.callbacks, activation.completion
    );
    Ok(())
}

fn produce(args: stream::ProducerArgs) -> AppResult<()> {
    let outcome = stream::produce(&args)?;
    stream::emit_terminal("producer", "host", &args.common, outcome);
    Ok(())
}

fn host_consume(args: stream::ConsumerArgs) -> AppResult<()> {
    let outcome = stream::consume(&args)?;
    stream::emit_terminal("consumer", "host", &args.common, outcome);
    Ok(())
}

fn guest_consume(mut args: stream::ConsumerArgs) -> AppResult<()> {
    let guest = args
        .guest
        .take()
        .ok_or("guest-consume requires a guest module")?;
    let bytes = fs::read(&guest)
        .map_err(|error| format!("cannot read {}: {error}", guest.display()))?;
    let scalar = stream::scalar(&args);
    let common = args.common.clone();
    let activation = activate_mode(
        bytes,
        scalar,
        DEFAULT_STACK_BYTES,
        DEFAULT_HEAP_BYTES,
        InvocationMode::Stream(args),
    )?;
    let outcome = activation
        .stream_outcome
        .ok_or("guest activation did not return a stream outcome")?;
    stream::emit_terminal("consumer", "guest", &common, outcome);
    println!(
        "actual_wasm_guest=1 scalar_fields=8 callbacks={} completion={}",
        activation.callbacks, activation.completion
    );
    Ok(())
}

fn run() -> AppResult<()> {
    let mut iterator = ::std::env::args().skip(1);
    let command = iterator.next().ok_or_else(|| usage().to_owned())?;
    match command.as_str() {
        "invoke" => invoke(parse_invoke(iterator)?),
        "capability-matrix" => capability_matrix(parse_matrix(iterator)?),
        "produce" => produce(stream::parse_producer(iterator)?),
        "host-consume" => {
            host_consume(stream::parse_consumer(iterator, false)?)
        }
        "guest-consume" => {
            guest_consume(stream::parse_consumer(iterator, true)?)
        }
        "--help" | "-h" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        _ => Err(format!("unknown command {command}\n{}", usage())),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("epipe-wamr-runner: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::FileExt;
    use std::time::Duration;

    fn memfd(name: &CStr) -> File {
        let descriptor =
            unsafe { ::libc::memfd_create(name.as_ptr(), ::libc::MFD_CLOEXEC) };
        assert!(
            descriptor >= 0,
            "memfd_create failed: {}",
            ::std::io::Error::last_os_error()
        );
        unsafe { File::from_raw_fd(descriptor) }
    }

    fn descriptor_path(file: &File) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
    }

    fn snapshot(file: &File, common: &stream::Common) -> Vec<u8> {
        let mut bytes = vec![0; usize::try_from(common.region_bytes).unwrap()];
        file.read_exact_at(&mut bytes, common.offset).unwrap();
        bytes
    }

    fn activate_case(
        case: GuestCase,
        scalar: [u64; 8],
    ) -> AppResult<Activation> {
        activate_bytes(
            encode_guest(case)?,
            scalar,
            DEFAULT_STACK_BYTES,
            DEFAULT_HEAP_BYTES,
        )
    }

    #[test]
    fn scalar_cells_round_trip() {
        let fields = [1, 2, 3, 4, u32::MAX as u64 + 1, 6, u64::MAX, 8];
        let cells = pack_cells(&fields);
        for (index, expected) in fields.into_iter().enumerate() {
            let mut bytes = [0u8; 8];
            bytes[..4].copy_from_slice(&cells[index * 2].to_ne_bytes());
            bytes[4..].copy_from_slice(&cells[index * 2 + 1].to_ne_bytes());
            let observed = u64::from_ne_bytes(bytes);
            assert_eq!(observed, expected);
        }
        assert_eq!(unpack_result(&cells), fields[0]);
    }

    #[test]
    fn canonical_scalar_parser_rejects_ambiguous_forms() {
        for text in ["", "+1", "01", "-1", "1x"] {
            assert!(parse_u64(text, "--value").is_err());
        }
        assert_eq!(parse_u64("0", "--value"), Ok(0));
        assert_eq!(parse_u64("18446744073709551615", "--value"), Ok(u64::MAX));
    }

    #[test]
    fn actual_wamr_positive_and_adverse_matrix() {
        let scalar = [
            1,
            0,
            u64::MAX,
            0x0000_0001_ffff_ffff,
            0xffff_ffff_0000_0001,
            1 << 63,
            (1 << 63) - 1,
            2,
        ];
        let expected = completion_for(&scalar);
        assert_eq!(expected, 15_815_471_165_441_995_230);
        assert_ne!(expected & (1 << 63), 0);
        let forward = encode_guest(GuestCase::Forward).unwrap();
        assert_eq!(forward.len(), 116);
        assert_eq!(
            activate_case(GuestCase::Forward, scalar),
            Ok(Activation {
                callbacks: 1,
                completion: expected,
                stream_outcome: None,
            })
        );

        let mut adverse = vec![
            (GuestCase::NoCallback, "calls=0"),
            (GuestCase::DoubleCallback, "calls=2, mismatch=1"),
            (GuestCase::TrapAfterCallback, "unreachable"),
            (GuestCase::MissingExport, "does not export consume"),
            (GuestCase::Malformed, "WAMR load failed"),
        ];
        adverse
            .extend((0..8).map(|index| {
                (GuestCase::Mutate(index), "calls=1, mismatch=1")
            }));
        for (case, expected_error) in adverse {
            let error = activate_case(case, scalar).unwrap_err();
            assert!(
                error.contains(expected_error),
                "expected {expected_error:?} in {error:?}"
            );
            assert_eq!(
                activate_case(GuestCase::Forward, scalar),
                Ok(Activation {
                    callbacks: 1,
                    completion: expected,
                    stream_outcome: None,
                })
            );
        }
        assert_rejection_has_no_stream_effect(
            GuestCase::DoubleCallback,
            "calls=2, mismatch=1",
            stream::Fold::Fnv,
        );
        assert_rejection_has_no_stream_effect(
            GuestCase::TrapAfterCallback,
            "unreachable",
            stream::Fold::Crc32c,
        );
        assert_rejection_has_no_stream_effect(
            GuestCase::Forward,
            "does not export complete",
            stream::Fold::Fnv,
        );
    }

    #[test]
    fn matrix_specifications_are_complete_and_unique() {
        let specs = matrix_specs();
        assert_eq!(specs.len(), 13);
        let mut names = specs.iter().map(|spec| spec.name).collect::<Vec<_>>();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), specs.len());
        for index in 0..8 {
            assert!(
                specs
                    .iter()
                    .any(|spec| spec.guest == GuestCase::Mutate(index))
            );
        }
    }

    fn assert_rejection_has_no_stream_effect(
        case: GuestCase,
        expected_error: &str,
        fold: stream::Fold,
    ) {
        let region = memfd(c"epipe-admission-region");
        let offset = 192;
        let region_bytes = 1_048_573;
        region.set_len(offset + region_bytes).unwrap();
        let mut input = memfd(c"epipe-admission-input");
        let payload = (0usize..23 * 1009 + 19)
            .map(|index| (index.wrapping_mul(131) as u8) ^ 0xa5)
            .collect::<Vec<_>>();
        input.write_all(&payload).unwrap();
        input.seek(SeekFrom::Start(0)).unwrap();
        let common = stream::Common {
            path: descriptor_path(&region),
            offset,
            region_bytes,
            chunk_bytes: 1009,
            slots: 17,
            minimum_slots: 3,
            timeout: Duration::from_secs(2),
            fold,
        };
        let producer = stream::ProducerArgs {
            common: common.clone(),
            input: descriptor_path(&input),
            capability: 0x8000_0000_0000_0233,
        };
        let correct = stream::ConsumerArgs {
            common: common.clone(),
            capability: producer.capability,
            guest: None,
        };
        let mut wrong = correct.clone();
        wrong.capability ^= 1;
        let scalar = stream::scalar(&correct);
        ::std::thread::scope(|scope| {
            let producer_thread = scope.spawn(|| stream::produce(&producer));
            assert!(
                stream::consume(&wrong)
                    .unwrap_err()
                    .contains("capability/run-tag mismatch")
            );
            let before = snapshot(&region, &common);
            let error = activate_mode(
                encode_guest(case).unwrap(),
                scalar,
                DEFAULT_STACK_BYTES,
                DEFAULT_HEAP_BYTES,
                InvocationMode::Stream(correct.clone()),
            )
            .unwrap_err();
            assert!(
                error.contains(expected_error),
                "expected {expected_error:?} in {error:?}"
            );
            assert_eq!(snapshot(&region, &common), before);
            let consumed = stream::consume(&correct).unwrap();
            let produced = producer_thread.join().unwrap().unwrap();
            assert_eq!(produced.bytes, payload.len() as u64);
            assert_eq!(produced.bytes, consumed.bytes);
            assert_eq!(produced.fold, consumed.fold);
            assert_eq!(produced.run_tag, consumed.run_tag);
        });
    }
}
