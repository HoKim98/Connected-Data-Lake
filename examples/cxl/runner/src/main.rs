#![feature(const_trait_impl)]

//! `cxl-guest-runner` — the host that runs a wasm-direct guest and lets it
//! share part of its CXL-backed memory with a guest in another VM, zero-copy.
//!
//! This binary runs **inside each guest VM**. In the demo topology the VM's
//! entire RAM is carved from the CXL plane, so the runner's memory — and hence
//! the guest's linear-memory **arena** — is physically CXL. The shared CXL
//! partition reaches the VM as a CXL Type-3 device, a `/dev/daxN.N` character
//! device.
//!
//! Flow:
//!   1. allocate the guest's arena (its CXL-backed linear memory);
//!   2. open the shared CXL device (`/dev/daxN.N`, or a file for a local
//!      check);
//!   3. load the `wasm-direct-example-cxl-guest` wasm-direct guest module
//!      (native `.so`);
//!   4. call its `share_window` export, passing the arena and a `share` upcall.
//!
//! The guest dynamically picks a sub-region of its arena and calls the upcall;
//! the host then `MAP_FIXED`-remaps exactly that window onto the shared CXL
//! device. Two VMs doing this map their windows onto the **same physical CXL
//! pages** — the dynamically-requested window alone is shared, the rest of
//! each guest's CXL arena stays private. Run `init` once, then `echo` and
//! `ping`; omitted arguments run all three over a fresh backing file, `echo`
//! in a child process of this runner.

use core::{
    ffi::c_void,
    sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering},
};
use std::{
    fs::{self, File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::fs::FileTypeExt,
    },
    process,
};

use clap::{Args, Parser, Subcommand};
use wasm_direct_core::{
    RuntimeBuilder,
    buf::BufMut,
    default::TryDefault,
    dylib::{
        handle::GuestWorkHandleExt,
        native::NativeWorkModule,
        wasmtime::{WasmWorkTemplate, WasmtimeEngineBuilder},
    },
    epipe::{
        EPipeCommand, EPipeInterpreter, EPipeSize, SeqParser,
        builtins::NoopBuilder,
    },
    error::{bail, error},
    mmap::Mmap,
    page::PAGE_SIZE,
    path::PathBuf,
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    result::Result,
};
// ePipe elements that bridge a pipeline to the shared CXL region (a real
// ePipe slab pool in CXL + an idle child work owning the mmap), zero-copy
// by index.
use wasm_direct_example_cxl::{
    consts::{
        CXL_ALIGN, DEFAULT_POOL_MIN_CHUNKS, DEFAULT_RING_CAPACITY,
        DEFAULT_TIMEOUT_MS, DEMO_COUNT, DEMO_PAYLOAD, DEMO_SIZE, GUEST_EXPORT,
        GUEST_LIBRARY, GUEST_MANIFEST, ROLE_ECHO, ROLE_INIT, ROLE_PING,
    },
    epipe_cxl::{
        CxlfilesrcBuilder, CxlsrcBuilder, EPipeTerminalRole, FoldKind,
        RegionsrcBuilder, clear_epipe_rejection, clear_epipe_success_terminal,
        clear_region_capabilities, region_extent, register_region_capability,
        take_epipe_rejection, take_epipe_success_terminal,
    },
};

// ---- share-upcall context (one shared region per process) ------------------
// A bare `extern "C" fn` captures zero state, so the remap parameters live in
// these process globals, set once before the guest is invoked.
static SHARE_FD: AtomicI32 = AtomicI32::new(-1);
static SHARE_ARENA_BASE: AtomicUsize = AtomicUsize::new(0);
static SHARE_ARENA_LEN: AtomicUsize = AtomicUsize::new(0);
static SHARE_SHARED_LEN: AtomicU64 = AtomicU64::new(0);
/// Byte offset within the shared CXL device/medium to map the window onto.
/// 0 for a `/dev/dax` device; the plane's `SHARED_OFF` when targeting the raw
/// CXL plane file directly.
static SHARE_SHARED_OFF: AtomicU64 = AtomicU64::new(0);

/// The upcall the guest invokes. Remaps `arena[window_off .. +window_len)` onto
/// the shared CXL device (offset 0) with `MAP_SHARED | MAP_FIXED`, so the
/// window physically becomes the shared CXL pages. Returns the window pointer,
/// 0 on err.
extern "C" fn host_share(window_off: u64, window_len: u64) -> u64 {
    let arena_base = SHARE_ARENA_BASE.load(Ordering::Relaxed);
    let arena_len = SHARE_ARENA_LEN.load(Ordering::Relaxed);
    let shared_len = SHARE_SHARED_LEN.load(Ordering::Relaxed).to_usize();
    let fd = SHARE_FD.load(Ordering::Relaxed);

    let len = window_len.to_usize();
    let off = window_off.to_usize();
    if fd < 0 || len == 0 || len > shared_len {
        return 0;
    }
    match off.checked_add(len) {
        Some(end) if end <= arena_len => {}
        _ => return 0,
    }

    let shared_off = SHARE_SHARED_OFF.load(Ordering::Relaxed).to_i64();
    let target =
        ::core::ptr::with_exposed_provenance_mut::<c_void>(arena_base + off);
    // Overlay this window of the (already CXL-backed) arena with the shared CXL
    // device. MAP_FIXED atomically replaces just this sub-range's backing.
    match Mmap::with_capacity(len)
        .addr(target)
        .fd(fd)
        .offset(shared_off)
        .shared()
        .build()
    {
        Ok(mapping) => {
            ::core::mem::forget(mapping); // keep the overlay for the process life
            target.expose_provenance().to_u64()
        }
        Err(_) => 0,
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "cxl-guest-runner",
    about = "Run a wasm-direct guest that shares CXL memory zero-copy; \
             omitted arguments run init, echo and ping over a fresh file"
)]
struct Cli {
    /// The subcommand to run; its absence runs the default demo.
    #[command(subcommand)]
    cmd: Option<Command>,

    /// Cargo program that builds the guest of the default demo.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: ::std::path::PathBuf,

    /// Cargo target directory of the default demo; a relative path resolves
    /// against the repository root.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: ::std::path::PathBuf,

    /// Directory of the default demo's backing file; `examples` under the
    /// Cargo target directory when unset.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<::std::path::PathBuf>,

    /// The eDMA kind, the log level and the export of the runtime.
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// The settings the default demo takes from the command line.
struct Demo {
    cargo: ::std::path::PathBuf,
    target_dir: ::std::path::PathBuf,
    data_root: Option<::std::path::PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Format the shared CXL window (run once before echo/ping). Slots take
    /// their size from `--payload`, so `--size` alone bounds the
    /// request-response payload.
    Init(InitArgs),
    /// Responder guest: echo every request through the shared CXL window.
    Echo(CommonArgs),
    /// Requester guest: send `--count` round-trips and check them zero-copy.
    Ping(PingArgs),
    /// ePipe producer: `cxlfilesrc path=<input> cxl=<cxl>` — stream a file into
    /// a real ePipe slab pool laid out in the shared CXL region, handed off by
    /// index (the only payload copy is the file -> CXL ingest).
    Produce(ProduceArgs),
    /// ePipe consumer: `cxlsrc cxl=<cxl> ! noop` — pop buffer indices from the
    /// shared CXL pool, emit the chunks in place (zero copy), and check the
    /// FNV checksum against the producer's, zero-copy across processes.
    Consume(ConsumeArgs),
    /// Run the same capability-bound `regionsrc` graph directly from the host.
    /// This is the byte-identical control for isolating WebAssembly command
    /// activation from the common payload path.
    HostConsume(HostConsumeArgs),
    /// Run the shared-region ePipe consumer under the control of an actual
    /// WebAssembly guest. The guest receives a numeric region capability in
    /// place of a host pathname, and the host-carried data path keeps
    /// payloads outside guest linear memory.
    GuestConsume(GuestConsumeArgs),
    /// Run a dynamic ePipe command in the capability-restricted WebAssembly
    /// guest runtime. It also serves the fail-closed probes: unknown elements,
    /// capabilities, and out-of-grant geometry.
    GuestPipe(GuestPipeArgs),
    /// Evaluate a dynamic command in the same capability-restricted host
    /// interpreter, with zero WebAssembly modules loaded. This producer-free
    /// path serves typed fail-closed admission diagnostics alone; the
    /// positive scalar-guest path remains `guest-consume`.
    HostDiagnostic(HostDiagnosticArgs),
    /// Compile a wasm32 guest once with the runner's exact Wasmtime engine
    /// configuration. Timed experiments load the resulting trusted artifact so
    /// every arm begins from ahead-of-time native code.
    CompileGuest(CompileGuestArgs),
    /// Run a raw ePipe pipeline string (cxlfilesrc/cxlsrc elements registered).
    Pipe {
        #[arg(long)]
        cmd: String,
    },
}

#[derive(Debug, Args)]
struct EpipeArgs {
    /// Shared CXL device (e.g. /dev/dax0.0) — or a file/plane for a local
    /// check. A `@<byte-offset>` suffix on an existing device/file is folded
    /// into `--offset` (e.g. /dev/dax0.0@33554432).
    #[arg(long)]
    path: String,
    /// Byte offset into the shared CXL device/medium (plane's SHARED_OFF, or
    /// 0).
    #[arg(long, default_value_t = 0)]
    offset: u64,
    /// Size of the shared CXL region (handoff header + slab pool, e.g. 64M).
    #[arg(long, default_value = "64M")]
    size: String,
    /// Slab chunk size in bytes (must match between producer and consumer).
    #[arg(long, default_value_t = 65536)]
    chunk_size: u64,
    /// Descriptor-ring entries. The in-region control geometry is derived
    /// from this value and checked by both endpoints.
    #[arg(long, default_value_t = DEFAULT_RING_CAPACITY)]
    ring_capacity: u64,
    /// Minimum number of data slots required after laying out control state.
    #[arg(long, default_value_t = DEFAULT_POOL_MIN_CHUNKS)]
    pool_min_chunks: u64,
    /// Wall-clock bound for peer and capacity waits.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_MS)]
    timeout_ms: u64,
    /// Integrity fold: `fnv` (byte-wise software) or `crc32c` (hardware
    /// CRC32). Producer and consumer must agree; defaults to `fnv`.
    #[arg(long, default_value = "fnv")]
    fold: String,
}

#[derive(Debug, Args)]
struct ProduceArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
    /// File to stream into the shared CXL region.
    #[arg(long)]
    input: String,
}

#[derive(Debug, Args)]
struct ConsumeArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
}

#[derive(Debug, Args)]
struct HostConsumeArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
    /// Numeric region capability granted to this host-owned graph.
    #[arg(long, default_value_t = 0)]
    capability: u64,
}

#[derive(Debug, Args)]
struct WasmEPipeArgs {
    /// WebAssembly guest module exporting `epipe/run`.
    #[arg(long)]
    guest: String,
    /// Trusted Wasmtime artifact produced by `compile-guest`. Supplying this
    /// option is explicit; the loading semantics follow the option alone,
    /// whatever the file extension.
    #[arg(long)]
    guest_aot: Option<String>,
    /// Numeric region capability granted to this guest invocation.
    #[arg(long, default_value_t = 0)]
    capability: u64,
    /// Wasmtime engine parameters, including the guest memory reservation.
    #[command(flatten)]
    wasmtime: WasmtimeEngineBuilder,
    /// Host admission budgets for guest-originated ePipe metadata.
    #[command(flatten)]
    resources: EPipeResourceArgs,
}

#[derive(Debug, Args)]
struct CompileGuestArgs {
    /// Input wasm32 module.
    #[arg(long)]
    guest: String,
    /// Destination for the Wasmtime precompiled module.
    #[arg(long)]
    output: String,
    /// Wasmtime engine parameters used for both compilation and execution.
    #[command(flatten)]
    wasmtime: WasmtimeEngineBuilder,
}

/// The admission budget flags the campaign command lines pass. The
/// guest-facing interpreter derives every budget from the graph it admits, so
/// these flags parse and stay informational.
#[derive(Debug, Default, Args)]
struct EPipeResourceArgs {
    #[arg(long)]
    max_command_bytes: Option<usize>,
    #[arg(long)]
    max_parsed_nodes: Option<usize>,
    #[arg(long)]
    max_graph_nodes: Option<usize>,
    #[arg(long)]
    max_graph_edges: Option<usize>,
    #[arg(long)]
    max_buffer_pools: Option<usize>,
    #[arg(long)]
    max_queue_entries: Option<usize>,
    #[arg(long)]
    max_queue_allocation_bytes: Option<usize>,
}

#[derive(Debug, Args)]
struct GuestConsumeArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
    #[command(flatten)]
    wasm: WasmEPipeArgs,
}

#[derive(Debug, Args)]
struct GuestPipeArgs {
    /// Shared-region device or file granted to the guest command.
    #[arg(long)]
    path: String,
    /// Byte offset at which the granted region begins.
    #[arg(long, default_value_t = 0)]
    offset: u64,
    /// Extent of the granted region.
    #[arg(long, default_value = "64M")]
    size: String,
    /// Dynamic ePipe command evaluated by the WebAssembly guest.
    #[arg(long)]
    cmd: String,
    /// Host policy ceiling for waits requested by the dynamic graph.
    #[arg(long)]
    max_wait_ms: u64,
    #[command(flatten)]
    wasm: WasmEPipeArgs,
}

#[derive(Debug, Args)]
struct HostDiagnosticArgs {
    /// Shared-region file granted to the diagnostic command.
    #[arg(long)]
    path: String,
    /// Byte offset at which the granted region begins.
    #[arg(long, default_value_t = 0)]
    offset: u64,
    /// Extent of the granted region.
    #[arg(long, default_value = "64M")]
    size: String,
    /// Dynamic ePipe command evaluated by the restricted host interpreter.
    #[arg(long)]
    cmd: String,
    /// Numeric region capability installed for this isolated invocation.
    #[arg(long, default_value_t = 0)]
    capability: u64,
    /// Host policy ceiling for waits requested by the dynamic graph.
    #[arg(long)]
    max_wait_ms: u64,
    #[command(flatten)]
    resources: EPipeResourceArgs,
}

#[derive(Debug, Args)]
struct CommonArgs {
    /// Shared CXL device (e.g. /dev/dax0.0) — or a file for a local check. A
    /// `@<byte-offset>` suffix on an existing device/file is folded into
    /// `--offset` (e.g. /dev/dax0.0@33554432).
    #[arg(long)]
    path: String,
    /// Size of the dynamically-shared window (e.g. 8M).
    #[arg(long, default_value = "8M")]
    size: String,
    /// Byte offset into the shared CXL device/medium (use the plane's
    /// SHARED_OFF to target the real CXL plane partition; 0 for a /dev/dax
    /// device).
    #[arg(long, default_value_t = 0)]
    offset: u64,
    /// Path to the built guest module (.so).
    #[arg(
        long,
        default_value = "target/release/libwasm_direct_example_cxl_guest.so"
    )]
    guest: String,
    /// Logical node id (informational).
    #[arg(long, default_value_t = 0)]
    node: u32,
}

#[derive(Debug, Args)]
struct PingArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[arg(long, default_value_t = 1000)]
    count: u64,
    #[arg(long, default_value_t = 256)]
    payload: u64,
}

#[derive(Debug, Args)]
struct InitArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Largest round-trip payload the region must hold; slots are sized to fit
    /// it, so `--size` alone bounds it. Must be >= the ping payload used
    /// against this region.
    #[arg(long, default_value_t = 256)]
    payload: u64,
}

fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        bail!(InvalidInput, "empty size");
    }
    let split = s
        .char_indices()
        .find(|(_, c)| !c.is_ascii_digit() && *c != '.')
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    let (num, suffix) = s.split_at(split);
    let num: f64 = num
        .parse()
        .map_err(|_| error!(InvalidInput, "invalid size number in {s:?}"))?;
    let mult: f64 = match suffix.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        other => bail!(InvalidInput, "unknown size suffix {other:?}"),
    };
    let bytes = num * mult;
    if !bytes.is_finite() || bytes < 1.0 || bytes >= u64::MAX.to_f64_rounded() {
        bail!(
            InvalidInput,
            "size {s:?} is outside the supported byte range"
        );
    }
    if bytes.fract() != 0.0 {
        bail!(InvalidInput, "size {s:?} resolves to a fractional byte");
    }
    // SAFETY: `bytes` is a whole number in `1..2^64`, the range `u64` holds.
    Ok(unsafe { bytes.to_int_unchecked::<u64>() })
}

/// Returns the mapping extent the shared-region elements use. The grant keeps
/// that same normalized size, so a guest's authority covers exactly the bytes
/// its pipeline requests.
fn normalized_region_extent(size: &str) -> Result<usize> {
    match usize::try_from(parse_size(size)?) {
        Ok(bytes) => region_extent(bytes),
        Err(_) => {
            bail!(InvalidInput, "region size exceeds this platform's width")
        }
    }
}

/// Allocates the guest's CXL-backed arena (anonymous; in a real VM this is VM
/// RAM, which is carved from the CXL plane). Leaked for the process lifetime.
fn alloc_arena(arena_len: usize) -> Result<*mut u8> {
    // Over-allocate and align the base to 2 MiB so the guest's 2 MiB-aligned
    // window lands MAP_FIXED on a /dev/dax device, which takes mmap addresses
    // at its alignment (default 2 MiB).
    let mut arena = Mmap::anonymous()
        .capacity(arena_len + CXL_ALIGN)
        .private()
        .build()?;
    let raw = arena.as_mut_ptr().expose_provenance();
    ::core::mem::forget(arena);
    Ok(::core::ptr::with_exposed_provenance_mut::<u8>(
        (raw + CXL_ALIGN - 1) & !(CXL_ALIGN - 1),
    ))
}

/// Opens the shared CXL device (or backing file) and returns its fd.
fn open_shared(path: &str, shared_len: usize, format: bool) -> Result<i32> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if format {
        opts.create(true);
    }
    let file = opts.open(path)?;
    // A real /dev/dax keeps its fixed size; a regular backing file (the
    // local-check case) grows to the shared length.
    if format && !file.metadata()?.file_type().is_char_device() {
        let cur = file.metadata()?.len();
        if cur < shared_len.to_u64() {
            file.set_len(shared_len.to_u64())?;
        }
    }
    Ok(file.into_raw_fd())
}

/// Splits a `--path` of the form `<path>@<byte-offset>` into its parts, so one
/// shared device hosts many disjoint regions with one `--path` per call site.
/// A literal path that exists is always taken verbatim (names containing `@`
/// stay addressable); otherwise a trailing `@<u64>` whose base path exists
/// folds into the mapping offset.
fn resolve_path_offset(path: &str, offset: u64) -> Result<(String, u64)> {
    if !::std::path::Path::new(path).exists()
        && let Some((base, suffix)) = path.rsplit_once('@')
        && let Ok(extra) = suffix.parse::<u64>()
        && ::std::path::Path::new(base).exists()
    {
        let combined = match offset.checked_add(extra) {
            Some(combined) => combined,
            None => bail!(InvalidInput, "path suffix + offset overflows"),
        };
        return Ok((base.to_string(), combined));
    }
    Ok((path.to_string(), offset))
}

async fn run_guest(
    guest: &str,
    arena_base: *mut u8,
    arena_len: u64,
    shared_len: u64,
    role: u64,
    count: u64,
    payload: u64,
) -> Result<u32> {
    let guest_path: PathBuf = guest.try_into()?;
    // SAFETY: trusted, freshly-built guest module invoked with the matching
    // ABI.
    let module = unsafe { NativeWorkModule::new(&guest_path)? };
    let template = unsafe { module.get("env".into(), GUEST_EXPORT.into())? };
    let mut pool = template.create_pool();

    let mut instance =
        pool.instantiate()?
            .typed::<(u64, u64, u64, u64, u64, u64, u64), u32>()?;
    let instance = &mut instance;
    let upcall: extern "C" fn(u64, u64) -> u64 = host_share;
    #[expect(
        clippy::as_conversions,
        reason = "a function pointer answers its address through a pointer \
                  cast alone"
    )]
    let upcall = upcall as *const ();
    instance(
        arena_base.expose_provenance().to_u64(),
        arena_len,
        upcall.expose_provenance().to_u64(),
        shared_len,
        role,
        count,
        payload,
    )
    .await
}

/// Loads the guest's `epipe/<name>` export, from the trusted AOT artifact when
/// the command line names one.
fn guest_epipe_export(
    wasm: &WasmEPipeArgs,
    name: &str,
) -> Result<WasmWorkTemplate<u32>> {
    let engine = wasm.wasmtime.build()?;
    let module = match wasm.guest_aot.as_deref() {
        // SAFETY: the command line names the AOT artifact explicitly, and
        // `compile-guest` writes it from the guest with this same engine
        // builder, so the artifact is a trusted deployment input rather than
        // data the guest selects.
        Some(artifact) => unsafe { engine.load_precompiled::<u32>(artifact)? },
        None => engine.load::<u32>(&wasm.guest)?,
    };
    module.get("epipe".into(), name.into())
}

/// Executes a dynamic ePipe command from an actual wasm32 guest. The command
/// is copied once into guest linear memory as control metadata; payloads stay
/// in the host-carried ePipe pools selected by the command's region
/// capability.
async fn run_wasm_epipe(wasm: &WasmEPipeArgs, command: &str) -> Result<()> {
    if command.is_empty() {
        bail!(InvalidInput, "ePipe command is empty");
    }
    let command_len = match u32::try_from(command.len()) {
        Ok(len) => len,
        Err(_) => bail!(InvalidInput, "ePipe command exceeds wasm32 memory"),
    };

    let template = guest_epipe_export(wasm, "run")?;
    let mut work = template.instantiate()?.typed::<(u32, u32), ()>()?;
    let (command_ptr, command_host) = work.alloc_raw(command_len, 1)?;
    // SAFETY: `alloc_raw` returned a guest allocation of `command_len` bytes;
    // both the guest instance and `command` remain alive through the call.
    unsafe {
        ::core::ptr::copy_nonoverlapping(
            command.as_ptr(),
            command_host.cast::<u8>(),
            command.len(),
        )
    };
    work(command_ptr, command_len).await
}

/// Invokes the guest-owned consumer policy. Unlike `run_wasm_epipe`, this ABI
/// carries only scalar authority and geometry; the wasm32 guest constructs the
/// `regionsrc ! noop` graph itself.
async fn run_wasm_region_consume(
    wasm: &WasmEPipeArgs,
    epipe: &EpipeArgs,
    extent: usize,
) -> Result<()> {
    let fold_kind = FoldKind::parse(&epipe.fold)?.wire();
    let template = guest_epipe_export(wasm, "consume")?;
    let mut work =
        template
            .instantiate()?
            .typed::<(u64, u64, u64, u64, u64, u64, u64, u64), ()>()?;
    work(
        wasm.capability,
        0,
        extent.to_u64(),
        epipe.chunk_size,
        epipe.ring_capacity,
        epipe.pool_min_chunks,
        epipe.timeout_ms,
        fold_kind,
    )
    .await
}

/// Installs exactly one numeric region capability for the current invocation.
/// The registry duplicates the descriptor, so the temporary descriptor closes
/// as soon as registration completes.
fn grant_guest_region(
    capability: u64,
    path: &str,
    offset: u64,
    extent: usize,
    max_wait_ms: u64,
) -> Result<()> {
    clear_region_capabilities();
    let (path, offset) = resolve_path_offset(path, offset)?;
    let raw_fd = open_shared(&path, extent, false)?;
    // SAFETY: `open_shared` transfers ownership of a freshly opened descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if metadata.file_type().is_file() {
        let end = match offset.checked_add(extent.to_u64()) {
            Some(end) => end,
            None => bail!(InvalidInput, "region offset + extent overflows"),
        };
        if end > metadata.len() {
            bail!(
                InvalidInput,
                "granted region [{offset}, {end}) exceeds backing-file length {}",
                metadata.len(),
            )
        }
    }
    register_region_capability(
        capability,
        file.as_raw_fd(),
        offset,
        extent.to_u64(),
        max_wait_ms,
    )
}

/// Runs `work` under one granted region capability and drops every grant once
/// it ends.
async fn with_region_grant(
    capability: u64,
    path: &str,
    offset: u64,
    extent: usize,
    max_wait_ms: u64,
    work: impl Future<Output = Result<()>>,
) -> Result<()> {
    grant_guest_region(capability, path, offset, extent, max_wait_ms)?;
    let result = work.await;
    clear_region_capabilities();
    result
}

/// The transport arguments every shared-region element takes.
fn transport_args(epipe: &EpipeArgs, offset: u64, size: u64) -> String {
    format!(
        "offset={offset} size={size} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={}",
        epipe.chunk_size,
        epipe.ring_capacity,
        epipe.pool_min_chunks,
        epipe.timeout_ms,
        epipe.fold,
    )
}

fn region_consume_command(
    capability: u64,
    epipe: &EpipeArgs,
    extent: usize,
) -> String {
    format!(
        "regionsrc capability={capability} {} ! noop",
        transport_args(epipe, 0, extent.to_u64()),
    )
}

/// Logs a parse error of `cmd` ahead of the run that answers it.
fn trace_parse_error(cmd: &str) {
    if let Err(parse_error) = SeqParser::new().parse(cmd) {
        ::wasm_direct_core::tracing::warn!(
            "EP_PARSE: invalid ePipe command: {parse_error}"
        );
    }
}

#[derive(Copy, Clone, Debug)]
enum TerminalOrigin {
    Guest,
    Host,
}

impl TerminalOrigin {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Guest => "guest",
            Self::Host => "host",
        }
    }
}

/// Logs the success terminal the run recorded for `role`; a `required` record
/// that is absent fails the run.
fn emit_epipe_success_terminal(
    role: EPipeTerminalRole,
    required: bool,
    origin: TerminalOrigin,
) -> Result<()> {
    if let Some(terminal) = take_epipe_success_terminal(role, required)? {
        ::wasm_direct_core::tracing::info!(
            "EPIPE_TERMINAL v=1 role={} origin={} run_tag={} observed_bytes={} fold={} fold_value={} terminal=success",
            terminal.role.as_str(),
            origin.as_str(),
            terminal.run_tag,
            terminal.observed_bytes,
            terminal.fold.as_str(),
            terminal.fold_value,
        );
    }
    Ok(())
}

async fn run_host_consume(a: &HostConsumeArgs) -> Result<()> {
    let extent = normalized_region_extent(&a.epipe.size)?;
    let command = region_consume_command(a.capability, &a.epipe, extent);
    let mut interpreter = EPipeInterpreter::<EPipeSize>::try_empty()?;
    interpreter.register(RegionsrcBuilder::default());
    interpreter.register(NoopBuilder::default());
    with_region_grant(
        a.capability,
        &a.epipe.path,
        a.epipe.offset,
        extent,
        a.epipe.timeout_ms,
        async { interpreter.eval(&command)?.await },
    )
    .await?;
    emit_epipe_success_terminal(
        EPipeTerminalRole::Consumer,
        true,
        TerminalOrigin::Host,
    )?;
    ::wasm_direct_core::tracing::info!(
        "[epipe] host-consume: capability {} completed with in-place shared-slab checks.",
        a.capability,
    );
    Ok(())
}

/// Runs the shared-slab consumer from an actual WebAssembly guest. Only scalar
/// authority and geometry cross into guest memory; the guest constructs the
/// graph while `regionsrc` adopts payload buffers in the host data plane.
async fn run_guest_consume(a: &GuestConsumeArgs) -> Result<()> {
    let extent = normalized_region_extent(&a.epipe.size)?;
    with_region_grant(
        a.wasm.capability,
        &a.epipe.path,
        a.epipe.offset,
        extent,
        a.epipe.timeout_ms,
        run_wasm_region_consume(&a.wasm, &a.epipe, extent),
    )
    .await?;
    emit_epipe_success_terminal(
        EPipeTerminalRole::Consumer,
        true,
        TerminalOrigin::Guest,
    )?;
    ::wasm_direct_core::tracing::info!(
        "[epipe] guest-consume: actual wasm32 guest completed capability {} with in-place shared-slab checks.",
        a.wasm.capability,
    );
    Ok(())
}

/// Evaluates caller-supplied guest graph text against the same restricted
/// interpreter `guest-consume` uses. This path serves both positive
/// compositions and fail-closed capability/element probes.
async fn run_guest_pipe(a: &GuestPipeArgs) -> Result<()> {
    trace_parse_error(&a.cmd);
    let extent = normalized_region_extent(&a.size)?;
    with_region_grant(
        a.wasm.capability,
        &a.path,
        a.offset,
        extent,
        a.max_wait_ms,
        run_wasm_epipe(&a.wasm, &a.cmd),
    )
    .await?;
    emit_epipe_success_terminal(
        EPipeTerminalRole::Consumer,
        false,
        TerminalOrigin::Guest,
    )
}

/// Runs one producer-free admission probe in a host-owned interpreter whose
/// builders, capability grant, and resource policy are identical to the
/// guest-facing path. This path loads zero WebAssembly modules and AOT
/// artifacts, so a rejection record originates in the runner-owned parser,
/// policy, graph builder, capability registry, or backing mapper alone.
async fn run_host_diagnostic(a: &HostDiagnosticArgs) -> Result<()> {
    trace_parse_error(&a.cmd);
    let extent = normalized_region_extent(&a.size)?;
    with_region_grant(
        a.capability,
        &a.path,
        a.offset,
        extent,
        a.max_wait_ms,
        EPipeCommand::new().eval(&a.cmd),
    )
    .await
}

/// Builds an interpreter with the CXL elements registered and runs `cmd`.
async fn run_pipeline(cmd: &str) -> Result<()> {
    let mut rt = EPipeInterpreter::<usize>::try_default()?;
    rt.register(CxlfilesrcBuilder::default());
    rt.register(CxlsrcBuilder::default());
    ::wasm_direct_core::tracing::info!("[epipe] {cmd}");
    let result = match rt.eval(cmd) {
        Ok(work) => work.await,
        Err(error) => Err(error),
    };
    clear_region_capabilities();
    result
}

/// ePipe producer: stream a file into the shared CXL slab pool, by index. The
/// single `cxlfilesrc` element both sources the file and publishes into CXL —
/// the only payload copy is the file -> CXL-chunk ingest; the process boundary
/// carries zero copies.
async fn run_produce(a: &ProduceArgs) -> Result<()> {
    let size = parse_size(&a.epipe.size)?;
    // The trailing `! noop` is the scheduling terminus: the ePipe runtime
    // schedules a source element through its downstream sink node, so a source
    // runs with a sink after it. `cxlfilesrc` publishes into CXL by index and
    // answers `Consumed`, so `noop` receives zero buffers.
    let (cxl_path, cxl_off) =
        resolve_path_offset(&a.epipe.path, a.epipe.offset)?;
    let cmd = format!(
        "cxlfilesrc path='{}' cxl='{cxl_path}' {} ! noop",
        a.input,
        transport_args(&a.epipe, cxl_off, size),
    );
    run_pipeline(&cmd).await?;
    emit_epipe_success_terminal(
        EPipeTerminalRole::Producer,
        true,
        TerminalOrigin::Host,
    )?;
    ::wasm_direct_core::tracing::info!(
        "[epipe] produce: streamed {} into shared CXL pool {} (zero-copy by index).",
        a.input,
        cxl_path,
    );
    Ok(())
}

/// ePipe consumer: pop buffer indices from the shared CXL pool and emit the CXL
/// chunks downstream in place (zero copy). `cxlsrc` folds the FNV checksum over
/// the bytes it reads from the shared slots and compares it against the one the
/// producer stored, returning an error on any mismatch.
async fn run_consume(a: &ConsumeArgs) -> Result<()> {
    let size = parse_size(&a.epipe.size)?;
    let (cxl_path, cxl_off) =
        resolve_path_offset(&a.epipe.path, a.epipe.offset)?;
    let cmd = format!(
        "cxlsrc cxl='{cxl_path}' {} ! noop",
        transport_args(&a.epipe, cxl_off, size),
    );
    run_pipeline(&cmd).await?;
    emit_epipe_success_terminal(
        EPipeTerminalRole::Consumer,
        true,
        TerminalOrigin::Host,
    )?;
    // The consumer reads the slab chunks in place by position-independent
    // index and checks the end-to-end checksum. The zero-boundary-copy
    // property holds for a live shared mapping (intra-node or real CXL), and
    // the line claims exactly that scope.
    ::wasm_direct_core::tracing::info!(
        "[epipe] consume: checked the shared CXL stream by in-place slab-index \
         reads (checksum OK) — 0 boundary copies for a live shared mapping \
         (intra-node).",
    );
    Ok(())
}

/// Runs the guest's `share_window` export in `role` over the
/// dynamically-shared window.
async fn run_role(
    common: &CommonArgs,
    role: u64,
    count: u64,
    payload: u64,
) -> Result<()> {
    // The shared window; the guest's CXL arena is 4x larger so the window is a
    // proper sub-region with private margins on both sides.
    let shared_len = parse_size(&common.size)?
        .to_usize()
        .next_power_of_two()
        .max(PAGE_SIZE * 16);
    let arena_len = shared_len * 4;

    let arena_base = alloc_arena(arena_len)?;
    let (shared_path, shared_off) =
        resolve_path_offset(&common.path, common.offset)?;
    let fd = open_shared(&shared_path, shared_len, role == ROLE_INIT)?;

    // Publish the share-upcall context.
    SHARE_FD.store(fd, Ordering::Relaxed);
    SHARE_ARENA_BASE.store(arena_base.expose_provenance(), Ordering::Relaxed);
    SHARE_ARENA_LEN.store(arena_len, Ordering::Relaxed);
    SHARE_SHARED_LEN.store(shared_len.to_u64(), Ordering::Relaxed);
    SHARE_SHARED_OFF.store(shared_off, Ordering::Relaxed);

    let role_name = match role {
        ROLE_INIT => "init",
        ROLE_PING => "ping",
        _ => "echo",
    };
    ::wasm_direct_core::tracing::info!(
        "[runner] node {} role {role_name}: CXL arena {arena_len}B @ {arena_base:p}; shared device {} (window {shared_len}B); guest {}",
        common.node,
        common.path,
        common.guest,
    );

    let out = run_guest(
        &common.guest,
        arena_base,
        arena_len.to_u64(),
        shared_len.to_u64(),
        role,
        count,
        payload,
    )
    .await?;

    match role {
        ROLE_INIT => {
            ::wasm_direct_core::tracing::info!(
                "[runner] init: guest formatted the shared CXL window."
            )
        }
        ROLE_PING => ::wasm_direct_core::tracing::info!(
            "[runner] ping: guest checked {out} zero-copy round-trips over CXL."
        ),
        _ => ::wasm_direct_core::tracing::info!(
            "[runner] echo: guest echoed {out} messages in place over CXL."
        ),
    }
    Ok(())
}

fn main() {
    clear_epipe_rejection();
    clear_epipe_success_terminal();
    if let Err(error) = try_main() {
        if let Some(rejection) = take_epipe_rejection() {
            ::wasm_direct_core::tracing::warn!(
                "EPIPE_REJECTION v=1 kind={:?} reason={} stage={}",
                error.kind(),
                rejection.reason(),
                rejection.stage(),
            );
        }
        // Preserve the runner's established terminal diagnostic as well as the
        // machine-readable record above it.
        ::wasm_direct_core::tracing::warn!("Error: {error:?}");
        ::std::process::exit(1);
    }
}

/// Builds the guest, formats the shared window of a fresh backing file, and
/// runs `echo` in a child process of this runner against `ping` in this one.
async fn run_demo(demo: Demo) -> Result<()> {
    let target = wasm_direct_example_base::target(&demo.target_dir);
    wasm_direct_example_base::build(&demo.cargo, &target, GUEST_MANIFEST, &[])?;
    let root = demo.data_root.unwrap_or_else(|| target.join("examples"));
    fs::create_dir_all(&root)?;
    let backing = root.join(format!("cxl-{}.region", process::id()));
    let common = CommonArgs {
        path: backing.display().to_string(),
        size: DEMO_SIZE.into(),
        offset: 0,
        guest: target
            .join("release")
            .join(GUEST_LIBRARY)
            .display()
            .to_string(),
        node: 0,
    };
    run_role(&common, ROLE_INIT, 0, DEMO_PAYLOAD).await?;
    let mut echo =
        process::Command::new(wasm_direct_example_base::current_executable()?)
            .args(["echo", "--path", &common.path, "--size", &common.size])
            .args(["--guest", &common.guest])
            .spawn()?;
    let pinged = run_role(&common, ROLE_PING, DEMO_COUNT, DEMO_PAYLOAD).await;
    if pinged.is_err() {
        echo.kill()?;
    }
    let status = echo.wait()?;
    fs::remove_file(&backing)?;
    pinged?;
    if !status.success() {
        bail!(Other, "the echo process ended with {status}")
    }
    Ok(())
}

fn try_main() -> Result<()> {
    let Cli {
        cmd,
        cargo,
        target_dir,
        data_root,
        runtime,
    } = Cli::parse();

    // The linked guest-facing interpreter is capability-only: it registers
    // `regionsrc` and `noop` alone, so a guest graph reaches host I/O through
    // granted region capabilities alone.
    let mut guest_epipe = EPipeInterpreter::<EPipeSize>::try_empty()?;
    guest_epipe.register(RegionsrcBuilder::default());
    guest_epipe.register(NoopBuilder::default());
    let runtime = runtime.build_local_with_epipe(guest_epipe)?;
    match cmd {
        Some(cmd) => runtime.block_on(run(cmd)),
        None => runtime.block_on(run_demo(Demo {
            cargo,
            target_dir,
            data_root,
        })),
    }
}

async fn run(cmd: Command) -> Result<()> {
    match &cmd {
        Command::Init(a) => run_role(&a.common, ROLE_INIT, 0, a.payload).await,
        Command::Echo(c) => run_role(c, ROLE_ECHO, 0, 0).await,
        Command::Ping(p) => {
            run_role(&p.common, ROLE_PING, p.count, p.payload).await
        }
        Command::Produce(a) => run_produce(a).await,
        Command::Consume(a) => run_consume(a).await,
        Command::HostConsume(a) => run_host_consume(a).await,
        Command::GuestConsume(a) => run_guest_consume(a).await,
        Command::GuestPipe(a) => run_guest_pipe(a).await,
        Command::HostDiagnostic(a) => run_host_diagnostic(a).await,
        Command::CompileGuest(a) => {
            let engine = a.wasmtime.build()?;
            engine.precompile_module_file(&a.guest, &a.output)?;
            ::wasm_direct_core::tracing::info!(
                "[epipe] compiled WebAssembly guest {} to trusted Wasmtime artifact {}.",
                a.guest,
                a.output
            );
            Ok(())
        }
        Command::Pipe { cmd } => run_pipeline(cmd).await,
    }
}
