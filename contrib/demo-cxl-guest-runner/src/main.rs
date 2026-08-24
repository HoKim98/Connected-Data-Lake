// The #[static_element] / #[main] macros expand to const-trait + TAIT code.
#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(type_alias_impl_trait)]

//! `cxl-guest-runner` — the host that runs a wasm-direct guest and lets it
//! share part of its CXL-backed memory with a guest in another VM, zero-copy.
//!
//! This binary runs **inside each guest VM**. In the demo topology (see
//! `env.sh`/`lib-launch.sh`) the VM's entire RAM is carved from the CXL plane,
//! so the runner's memory — and hence the guest's linear-memory **arena** — is
//! physically CXL. The shared CXL partition is exposed to the VM as a CXL
//! Type-3 device, a `/dev/daxN.N` character device.
//!
//! Flow:
//!   1. allocate the guest's arena (its CXL-backed linear memory);
//!   2. open the shared CXL device (`/dev/daxN.N`, or a file for a local
//!      check);
//!   3. load the `demo-cxl-guest` wasm-direct guest module (native `.so`);
//!   4. call its `cxl_share` export, passing the arena and a `share` upcall.
//!
//! The guest dynamically picks a sub-region of its arena and calls the upcall;
//! the host then `MAP_FIXED`-remaps exactly that window onto the shared CXL
//! device. Two VMs doing this map their windows onto the **same physical CXL
//! pages** — only the dynamically-requested window is shared, the rest of each
//! guest's CXL arena stays private. Run `init` once, then `echo` and `ping`.

use std::{
    fs::{File, OpenOptions},
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd},
        unix::fs::FileTypeExt,
    },
};

use core::{
    ffi::c_void,
    mem::size_of,
    sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering},
};

use clap::{Parser, Subcommand};
use wasm_direct_core::{
    RuntimeBuilder,
    buf::BufMut,
    default::TryDefault,
    dylib::{
        handle::GuestWorkHandleExt, native::NativeWorkModule,
        wasmtime::WasmtimeEngineBuilder,
    },
    edma::mmap::EdmaMmap,
    epipe::{
        EPipeCommand, EPipeEntry, EPipeInterpreter, EPipeRejection,
        EPipeResourcePolicy, EPipeSize, SeqParser, builtins::NoopBuilder,
        clear_epipe_rejection, record_epipe_rejection, take_epipe_rejection,
    },
    error::{bail, error},
    future::yield_now,
    mmap::Mmap,
    page::PAGE_SIZE,
    path::PathBuf,
    result::Result,
};

// ePipe elements that bridge a pipeline to the shared CXL region (a real ePipe
// slab pool in CXL + an idle child work owning the mmap), zero-copy by index.
use demo_cxl_guest_runner::epipe_cxl::{
    CxlfilesrcBuilder, CxlsrcBuilder, EPipeSuccessTerminal, EPipeTerminalRole,
    RegionsrcBuilder, clear_epipe_success_terminal, clear_region_capabilities,
    register_region_capability, take_epipe_success_terminal,
};

const ROLE_INIT: u64 = 0;
const ROLE_PING: u64 = 1;
const ROLE_ECHO: u64 = 2;

// ---- share-upcall context (one shared region per process) ------------------
// A bare `extern "C" fn` cannot capture, so the remap parameters live in these
// process-globals, set once before the guest is invoked.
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
    let shared_len = SHARE_SHARED_LEN.load(Ordering::Relaxed) as usize;
    let fd = SHARE_FD.load(Ordering::Relaxed);

    let len = window_len as usize;
    let off = window_off as usize;
    if fd < 0 || len == 0 || len > shared_len {
        return 0;
    }
    match off.checked_add(len) {
        Some(end) if end <= arena_len => {}
        _ => return 0,
    }

    let shared_off = SHARE_SHARED_OFF.load(Ordering::Relaxed) as i64;
    let target = (arena_base + off) as *mut c_void;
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
            core::mem::forget(mapping); // keep the overlay for the process life
            target as u64
        }
        Err(_) => 0,
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "cxl-guest-runner",
    about = "Run a wasm-direct guest that shares CXL memory zero-copy"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Format the shared CXL window (run once before echo/ping). Slots are
    /// sized to `--payload`, so the request-response transport has no fixed
    /// payload cap.
    Init(InitArgs),
    /// Responder guest: echo every request through the shared CXL window.
    Echo(CommonArgs),
    /// Requester guest: send `--count` round-trips and verify them zero-copy.
    Ping(PingArgs),
    /// ePipe producer: `cxlfilesrc path=<input> cxl=<cxl>` — stream a file into
    /// a real ePipe slab pool laid out in the shared CXL region, handed off by
    /// index (the only payload copy is the file -> CXL ingest).
    Produce(ProduceArgs),
    /// ePipe consumer: `cxlsrc cxl=<cxl> ! noop` — pop buffer indices from the
    /// shared CXL pool, emit the chunks in place (zero copy), and verify the
    /// FNV checksum against the producer's, zero-copy across processes.
    Consume(ConsumeArgs),
    /// Run the same capability-bound `regionsrc` graph directly from the host.
    /// This is the byte-identical control for isolating WebAssembly command
    /// activation from the common payload path.
    HostConsume(HostConsumeArgs),
    /// Run the shared-region ePipe consumer under the control of an actual
    /// WebAssembly guest. The guest receives a numeric region capability, not
    /// a host pathname, and the host-carried data path keeps payloads outside
    /// guest linear memory.
    GuestConsume(GuestConsumeArgs),
    /// Run a dynamic ePipe command in the capability-restricted WebAssembly
    /// guest runtime. This is also the negative-test entry point for unknown
    /// elements, capabilities, and out-of-grant geometry.
    GuestPipe(GuestPipeArgs),
    /// Evaluate a dynamic command in the same capability-restricted host
    /// interpreter without loading a WebAssembly module. This producer-free
    /// path exists solely for typed fail-closed admission diagnostics; the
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
    /// Verify the eDMA mmap lifecycle: park an `EdmaMmap` (idle child work) and
    /// prove that dropping its `WorkId`-owning handle is what triggers
    /// `munmap`.
    AbortUnmap,
}

#[derive(Debug, Parser)]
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
    /// from this value and validated by both endpoints.
    #[arg(long, default_value_t = 1024)]
    ring_capacity: u64,
    /// Minimum number of data slots required after laying out control state.
    #[arg(long, default_value_t = 8)]
    pool_min_chunks: u64,
    /// Wall-clock bound for peer and capacity waits.
    #[arg(long, default_value_t = 10_000)]
    timeout_ms: u64,
    /// Integrity fold: `fnv` (byte-wise software) or `crc32c` (hardware
    /// CRC32). Producer and consumer must agree; defaults to `fnv`.
    #[arg(long, default_value = "fnv")]
    fold: String,
}

#[derive(Debug, Parser)]
struct ProduceArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
    /// File to stream into the shared CXL region.
    #[arg(long)]
    input: String,
}

#[derive(Debug, Parser)]
struct ConsumeArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
}

#[derive(Debug, Parser)]
struct HostConsumeArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
    /// Numeric region capability granted to this host-owned graph.
    #[arg(long, default_value_t = 0)]
    capability: u64,
}

#[derive(Debug, Parser)]
struct WasmEPipeArgs {
    /// WebAssembly guest module exporting `epipe/run`.
    #[arg(long)]
    guest: String,
    /// Trusted Wasmtime artifact produced by `compile-guest`. Supplying this
    /// option is explicit; a file extension never changes loading semantics.
    #[arg(long)]
    guest_aot: Option<String>,
    /// Numeric region capability granted to this guest invocation.
    #[arg(long, default_value_t = 0)]
    capability: u64,
    /// Wasmtime engine parameters, including the guest memory reservation.
    #[command(flatten)]
    wasmtime: WasmtimeEngineBuilder,
    /// Host admission budgets for guest-originated ePipe metadata. Omitted
    /// fields are derived from the graph admitted for this invocation.
    #[command(flatten)]
    resources: EPipeResourceArgs,
}

#[derive(Debug, Parser)]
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

#[derive(Debug, Parser, Default)]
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

#[derive(Debug, Parser)]
struct GuestConsumeArgs {
    #[command(flatten)]
    epipe: EpipeArgs,
    #[command(flatten)]
    wasm: WasmEPipeArgs,
}

#[derive(Debug, Parser)]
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

#[derive(Debug, Parser)]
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

#[derive(Debug, Parser)]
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
    #[arg(long, default_value = "target/release/libdemo_cxl_guest.so")]
    guest: String,
    /// Logical node id (informational).
    #[arg(long, default_value_t = 0)]
    node: u32,
}

#[derive(Debug, Parser)]
struct PingArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[arg(long, default_value_t = 1000)]
    count: u64,
    #[arg(long, default_value_t = 256)]
    payload: u64,
}

#[derive(Debug, Parser)]
struct InitArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Largest round-trip payload the region must hold; slots are sized to fit
    /// it (no fixed cap). Must be >= the ping payload used against this
    /// region.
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
    if !bytes.is_finite() || bytes < 1.0 || bytes > u64::MAX as f64 {
        bail!(
            InvalidInput,
            "size {s:?} is outside the supported byte range"
        );
    }
    if bytes.fract() != 0.0 {
        bail!(InvalidInput, "size {s:?} does not resolve to a whole byte");
    }
    Ok(bytes as u64)
}

/// Returns the mapping extent used by the shared-region elements. Keeping the
/// grant at the same normalized size prevents a guest from gaining authority
/// over bytes that its pipeline did not request.
fn normalized_region_extent(size: &str) -> Result<usize> {
    let bytes = match usize::try_from(parse_size(size)?) {
        Ok(bytes) => bytes,
        Err(_) => bail!(InvalidInput, "region size does not fit this platform"),
    };
    match bytes.checked_next_power_of_two() {
        Some(bytes) => Ok(bytes.max(PAGE_SIZE)),
        None => bail!(InvalidInput, "region size is too large to map"),
    }
}

/// Allocates the guest's CXL-backed arena (anonymous; in a real VM this is VM
/// RAM, which is carved from the CXL plane). Leaked for the process lifetime.
fn alloc_arena(arena_len: usize) -> Result<*mut u8> {
    // Over-allocate and align the base to 2 MiB so the guest's 2 MiB-aligned
    // window can be MAP_FIXED'd onto a /dev/dax device (which requires the mmap
    // address to match its alignment, default 2 MiB).
    const ALIGN: usize = 2 * 1024 * 1024;
    let mut arena = Mmap::anonymous()
        .capacity(arena_len + ALIGN)
        .private()
        .build()?;
    let raw = arena.as_mut_ptr() as usize;
    core::mem::forget(arena);
    Ok(((raw + ALIGN - 1) & !(ALIGN - 1)) as *mut u8)
}

/// Opens the shared CXL device (or backing file) and returns its fd.
fn open_shared(path: &str, shared_len: usize, format: bool) -> Result<i32> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true);
    if format {
        opts.create(true);
    }
    let file = opts.open(path)?;
    // A real /dev/dax has a fixed size and must not be truncated; only size a
    // regular backing file (the local-check case).
    if format && !file.metadata()?.file_type().is_char_device() {
        let cur = file.metadata()?.len();
        if cur < shared_len as u64 {
            file.set_len(shared_len as u64)?;
        }
    }
    Ok(file.into_raw_fd())
}

/// Splits a `--path` of the form `<path>@<byte-offset>` into its parts, so one
/// shared device can host many disjoint regions without a separate `--offset`
/// at every call site. A literal path that exists is always taken verbatim
/// (names containing `@` stay addressable); otherwise a trailing `@<u64>`
/// whose base path exists is folded into the mapping offset.
fn resolve_path_offset(path: &str, offset: u64) -> Result<(String, u64)> {
    if !std::path::Path::new(path).exists()
        && let Some((base, suffix)) = path.rsplit_once('@')
        && let Ok(extra) = suffix.parse::<u64>()
        && std::path::Path::new(base).exists()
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
    let template = unsafe { module.get("env".into(), "cxl-share".into())? };
    let mut pool = template.create_pool();

    let mut instance = pool
        .instantiate()
        .typed::<(u64, u64, u64, u64, u64, u64, u64), u32>()?;
    let instance = &mut instance;
    instance(
        arena_base as u64,
        arena_len,
        host_share as *const () as usize as u64,
        shared_len,
        role,
        count,
        payload,
    )
    .await
}

/// Executes a dynamic ePipe command from an actual wasm32 guest. The command
/// is copied once into guest linear memory as control metadata; payloads stay
/// in the host-carried ePipe pools selected by the command's region
/// capability.
async fn run_wasm_epipe(
    guest: &str,
    guest_aot: Option<&str>,
    engine: &WasmtimeEngineBuilder,
    command: &str,
) -> Result<()> {
    if command.is_empty() {
        bail!(InvalidInput, "ePipe command is empty");
    }
    let command_len = match u32::try_from(command.len()) {
        Ok(len) => len,
        Err(_) => bail!(InvalidInput, "ePipe command exceeds wasm32 memory"),
    };

    let engine = engine.build()?;
    let module = match guest_aot {
        // SAFETY: the CLI requires an explicit AOT path. Experiment scripts
        // create it from the hashed `guest` with this same engine builder and
        // record both artifacts before timed execution.
        Some(artifact) => unsafe { engine.load_precompiled::<u32>(artifact)? },
        None => engine.load::<u32>(guest)?,
    };
    let template = module.get("epipe".into(), "run".into())?;
    let mut work = template.instantiate()?.typed::<(u32, u32), ()>()?;
    let (command_ptr, command_host) = work.alloc_raw(command_len, 1)?;
    // SAFETY: `alloc_raw` returned a guest allocation of `command_len` bytes;
    // both the guest instance and `command` remain alive through the call.
    unsafe {
        core::ptr::copy_nonoverlapping(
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
    guest: &str,
    guest_aot: Option<&str>,
    engine: &WasmtimeEngineBuilder,
    capability: u64,
    epipe: &EpipeArgs,
    extent: usize,
) -> Result<()> {
    let fold_kind = match epipe.fold.trim().to_ascii_lowercase().as_str() {
        "fnv" | "fnv1a" => 1,
        "crc32c" | "crc" => 2,
        other => bail!(InvalidInput, "unknown fold {other:?}"),
    };
    let extent = match u64::try_from(extent) {
        Ok(extent) => extent,
        Err(_) => bail!(InvalidInput, "region extent exceeds the guest ABI"),
    };
    let engine = engine.build()?;
    let module = match guest_aot {
        // SAFETY: see `run_wasm_epipe`; the artifact is an explicit trusted
        // deployment input rather than data selected by the guest.
        Some(artifact) => unsafe { engine.load_precompiled::<u32>(artifact)? },
        None => engine.load::<u32>(guest)?,
    };
    let template = module.get("epipe".into(), "consume".into())?;
    let mut work =
        template
            .instantiate()?
            .typed::<(u64, u64, u64, u64, u64, u64, u64, u64), ()>()?;
    work(
        capability,
        0,
        extent,
        epipe.chunk_size,
        epipe.ring_capacity,
        epipe.pool_min_chunks,
        epipe.timeout_ms,
        fold_kind,
    )
    .await
}

/// Installs exactly one numeric region capability for the current invocation.
/// The registry duplicates the descriptor, so the temporary descriptor can be
/// closed as soon as registration completes.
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
        let extent = match u64::try_from(extent) {
            Ok(extent) => extent,
            Err(_) => {
                bail!(InvalidInput, "region extent does not fit the file API")
            }
        };
        let end = match offset.checked_add(extent) {
            Some(end) => end,
            None => bail!(InvalidInput, "region offset + extent overflows"),
        };
        if end > metadata.len() {
            record_epipe_rejection(EPipeRejection::BackingMapRejected);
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
        extent as u64,
        max_wait_ms,
    )
}

fn region_consume_command(
    capability: u64,
    epipe: &EpipeArgs,
    extent: usize,
) -> String {
    format!(
        "regionsrc capability={} offset=0 size={} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
        capability,
        extent,
        epipe.chunk_size,
        epipe.ring_capacity,
        epipe.pool_min_chunks,
        epipe.timeout_ms,
        epipe.fold,
    )
}

fn guest_region_consume_command(
    capability: u64,
    epipe: &EpipeArgs,
    extent: usize,
) -> Result<String> {
    let fold = match epipe.fold.trim().to_ascii_lowercase().as_str() {
        "fnv" | "fnv1a" => "fnv",
        "crc32c" | "crc" => "crc32c",
        other => bail!(InvalidInput, "unknown fold {other:?}"),
    };
    Ok(format!(
        "regionsrc capability={} offset=0 size={} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
        capability,
        extent,
        epipe.chunk_size,
        epipe.ring_capacity,
        epipe.pool_min_chunks,
        epipe.timeout_ms,
        fold,
    ))
}

impl EPipeResourceArgs {
    fn apply(&self, mut policy: EPipeResourcePolicy) -> EPipeResourcePolicy {
        if let Some(value) = self.max_command_bytes {
            policy = policy.with_max_command_bytes(value);
        }
        if let Some(value) = self.max_parsed_nodes {
            policy = policy.with_max_parsed_nodes(value);
        }
        if let Some(value) = self.max_graph_nodes {
            policy = policy.with_max_graph_nodes(value);
        }
        if let Some(value) = self.max_graph_edges {
            policy = policy.with_max_graph_edges(value);
        }
        if let Some(value) = self.max_buffer_pools {
            policy = policy.with_max_buffer_pools(value);
        }
        if let Some(value) = self.max_queue_entries {
            policy = policy.with_max_queue_entries(value);
        }
        if let Some(value) = self.max_queue_allocation_bytes {
            policy = policy.with_max_queue_allocation_bytes(value);
        }
        policy
    }
}

/// Derives a least-authority metadata budget from the graph this runner asks
/// its fixed wasm32 guest to materialize. Every field remains independently
/// overridable at invocation time for other admitted policies.
fn guest_epipe_resource_policy(cli: &Cli) -> Result<EPipeResourcePolicy> {
    let (command, overrides) = match &cli.cmd {
        Command::GuestConsume(args) => {
            let extent = normalized_region_extent(&args.epipe.size)?;
            (
                guest_region_consume_command(
                    args.wasm.capability,
                    &args.epipe,
                    extent,
                )?,
                &args.wasm.resources,
            )
        }
        Command::GuestPipe(args) => (args.cmd.clone(), &args.wasm.resources),
        Command::HostDiagnostic(args) => (args.cmd.clone(), &args.resources),
        _ => return Ok(EPipeResourcePolicy::compatibility()),
    };

    command_resource_policy(&command, overrides)
}

fn command_resource_policy(
    command: &str,
    overrides: &EPipeResourceArgs,
) -> Result<EPipeResourcePolicy> {
    // Invalid syntax must reach the guest/host parser boundary so it can be
    // reported as a typed parse error. For that case, command length is a
    // conservative upper bound on the number of parser tokens/nodes.
    let parsed_nodes = match SeqParser::new().parse(command) {
        Ok(plans) => plans.len(),
        Err(_) => command.len().max(1),
    };
    let graph_nodes = parsed_nodes.max(1);
    let graph_edges = match graph_nodes.checked_mul(2) {
        Some(edges) => edges,
        None => {
            bail!(InvalidInput, "derived ePipe graph-edge budget overflows")
        }
    };
    let queue_entries = match graph_nodes
        .checked_add(1)
        .and_then(usize::checked_next_power_of_two)
    {
        Some(entries) => entries,
        None => {
            bail!(InvalidInput, "derived ePipe queue-entry budget overflows")
        }
    };
    let queue_bytes = match queue_entries
        .checked_mul(size_of::<EPipeEntry>())
        .and_then(|bytes| bytes.checked_mul(3))
    {
        Some(bytes) => bytes,
        None => {
            bail!(InvalidInput, "derived ePipe queue-byte budget overflows")
        }
    };

    let policy = EPipeResourcePolicy::compatibility()
        .with_max_command_bytes(command.len())
        .with_max_parsed_nodes(parsed_nodes)
        .with_max_graph_nodes(graph_nodes)
        .with_max_graph_edges(graph_edges)
        .with_max_buffer_pools(graph_nodes)
        .with_max_queue_entries(queue_entries)
        .with_max_queue_allocation_bytes(queue_bytes);
    Ok(overrides.apply(policy))
}

#[derive(Debug, Clone, Copy)]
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

fn emit_epipe_success_terminal(
    terminal: EPipeSuccessTerminal,
    origin: TerminalOrigin,
) {
    println!(
        "EPIPE_TERMINAL v=1 role={} origin={} run_tag={} observed_bytes={} fold={} fold_value={} terminal=success",
        terminal.role.as_str(),
        origin.as_str(),
        terminal.run_tag,
        terminal.observed_bytes,
        terminal.fold.as_str(),
        terminal.fold_value,
    );
}

async fn run_host_consume(a: &HostConsumeArgs) -> Result<()> {
    let extent = normalized_region_extent(&a.epipe.size)?;
    grant_guest_region(
        a.capability,
        &a.epipe.path,
        a.epipe.offset,
        extent,
        a.epipe.timeout_ms,
    )?;
    let command = region_consume_command(a.capability, &a.epipe, extent);
    let mut interpreter = EPipeInterpreter::<EPipeSize>::try_empty()?;
    interpreter.register(RegionsrcBuilder::default());
    interpreter.register(NoopBuilder::default());
    let result = match interpreter.eval(&command) {
        Ok(work) => work.await,
        Err(error) => Err(error),
    };
    clear_region_capabilities();
    result?;
    let terminal =
        take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)?
            .ok_or_else(|| {
                error!(InvalidData, "consumer terminal disappeared")
            })?;
    emit_epipe_success_terminal(terminal, TerminalOrigin::Host);
    println!(
        "[epipe] host-consume: capability {} completed with in-place shared-slab verification.",
        a.capability,
    );
    Ok(())
}

/// Runs the shared-slab consumer from an actual WebAssembly guest. Only scalar
/// authority and geometry cross into guest memory; the guest constructs the
/// graph while `regionsrc` adopts payload buffers in the host data plane.
async fn run_guest_consume(a: &GuestConsumeArgs) -> Result<()> {
    let extent = normalized_region_extent(&a.epipe.size)?;
    grant_guest_region(
        a.wasm.capability,
        &a.epipe.path,
        a.epipe.offset,
        extent,
        a.epipe.timeout_ms,
    )?;
    let result = run_wasm_region_consume(
        &a.wasm.guest,
        a.wasm.guest_aot.as_deref(),
        &a.wasm.wasmtime,
        a.wasm.capability,
        &a.epipe,
        extent,
    )
    .await;
    clear_region_capabilities();
    result?;
    let terminal =
        take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)?
            .ok_or_else(|| {
                error!(InvalidData, "consumer terminal disappeared")
            })?;
    emit_epipe_success_terminal(terminal, TerminalOrigin::Guest);
    println!(
        "[epipe] guest-consume: actual wasm32 guest completed capability {} with in-place shared-slab verification.",
        a.wasm.capability,
    );
    Ok(())
}

/// Evaluates caller-supplied guest graph text against the same restricted
/// interpreter used by `guest-consume`. This path supports both positive
/// composition tests and fail-closed capability/element tests.
async fn run_guest_pipe(a: &GuestPipeArgs) -> Result<()> {
    if let Err(parse_error) = SeqParser::new().parse(&a.cmd) {
        eprintln!("EP_PARSE: invalid ePipe command: {parse_error}");
    }
    let extent = normalized_region_extent(&a.size)?;
    grant_guest_region(
        a.wasm.capability,
        &a.path,
        a.offset,
        extent,
        a.max_wait_ms,
    )?;
    let result = run_wasm_epipe(
        &a.wasm.guest,
        a.wasm.guest_aot.as_deref(),
        &a.wasm.wasmtime,
        &a.cmd,
    )
    .await;
    clear_region_capabilities();
    result?;
    if let Some(terminal) =
        take_epipe_success_terminal(EPipeTerminalRole::Consumer, false)?
    {
        emit_epipe_success_terminal(terminal, TerminalOrigin::Guest);
    }
    Ok(())
}

/// Runs one producer-free admission probe in a host-owned interpreter whose
/// builders, capability grant, and resource policy are identical to the
/// guest-facing path. No WebAssembly module or AOT artifact is loaded here;
/// consequently a rejection record can only originate in the runner-owned
/// parser, policy, graph builder, capability registry, or backing mapper.
async fn run_host_diagnostic(a: &HostDiagnosticArgs) -> Result<()> {
    if let Err(parse_error) = SeqParser::new().parse(&a.cmd) {
        eprintln!("EP_PARSE: invalid ePipe command: {parse_error}");
    }
    let extent = normalized_region_extent(&a.size)?;
    grant_guest_region(a.capability, &a.path, a.offset, extent, a.max_wait_ms)?;
    let result = EPipeCommand::new()?.eval_host(&a.cmd).await;
    clear_region_capabilities();
    result
}

/// Builds an interpreter with the CXL elements registered and runs `cmd`.
async fn run_pipeline(cmd: &str) -> Result<()> {
    let mut rt = EPipeInterpreter::<usize>::try_default()?;
    rt.register(CxlfilesrcBuilder::default());
    rt.register(CxlsrcBuilder::default());
    println!("[epipe] {cmd}");
    let result = match rt.eval(cmd) {
        Ok(work) => work.await,
        Err(error) => Err(error),
    };
    clear_region_capabilities();
    result
}

/// ePipe producer: stream a file into the shared CXL slab pool, by index. The
/// single `cxlfilesrc` element both sources the file and publishes into CXL —
/// the only payload copy is the file -> CXL-chunk ingest; nothing is copied
/// across the process boundary.
async fn run_produce(a: &ProduceArgs) -> Result<()> {
    let size = parse_size(&a.epipe.size)?;
    // The trailing `! noop` is only a scheduling terminus: the ePipe runtime
    // schedules a source element via its downstream sink node, so a lone source
    // would never be polled. `cxlfilesrc` publishes into CXL by index and emits
    // `Consumed`, so nothing actually flows to `noop`.
    let (cxl_path, cxl_off) =
        resolve_path_offset(&a.epipe.path, a.epipe.offset)?;
    let cmd = format!(
        "cxlfilesrc path='{}' cxl='{}' offset={} size={} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
        a.input,
        cxl_path,
        cxl_off,
        size,
        a.epipe.chunk_size,
        a.epipe.ring_capacity,
        a.epipe.pool_min_chunks,
        a.epipe.timeout_ms,
        a.epipe.fold,
    );
    run_pipeline(&cmd).await?;
    let terminal =
        take_epipe_success_terminal(EPipeTerminalRole::Producer, true)?
            .ok_or_else(|| {
                error!(InvalidData, "producer terminal disappeared")
            })?;
    emit_epipe_success_terminal(terminal, TerminalOrigin::Host);
    println!(
        "[epipe] produce: streamed {} into shared CXL pool {} (zero-copy by index).",
        a.input, cxl_path,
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
        "cxlsrc cxl='{}' offset={} size={} chunk-size={} ring-capacity={} pool-min-chunks={} timeout-ms={} fold={} ! noop",
        cxl_path,
        cxl_off,
        size,
        a.epipe.chunk_size,
        a.epipe.ring_capacity,
        a.epipe.pool_min_chunks,
        a.epipe.timeout_ms,
        a.epipe.fold,
    );
    run_pipeline(&cmd).await?;
    let terminal =
        take_epipe_success_terminal(EPipeTerminalRole::Consumer, true)?
            .ok_or_else(|| {
                error!(InvalidData, "consumer terminal disappeared")
            })?;
    emit_epipe_success_terminal(terminal, TerminalOrigin::Host);
    // Honest console line: the consumer always reads the slab chunks IN PLACE
    // by position-independent index and verifies the end-to-end checksum.
    // The 0-boundary-copy ("zero-copy") property holds only for a LIVE
    // SHARED mapping (intra-node / real CXL); a region copied/transported
    // to this node (e.g. an Ethernet-emulated CXL snapshot) is NOT
    // zero-copy across the boundary — so this line must not assert
    // cross-node zero-copy.
    println!(
        "[epipe] consume: verified shared CXL stream by in-place slab-index reads \
         (checksum OK) — 0 boundary copies for a live shared mapping (intra-node).",
    );
    Ok(())
}

/// Returns `true` if `addr` falls within any mapping in `/proc/self/maps`.
fn maps_contains(addr: usize) -> bool {
    let maps = match std::fs::read_to_string("/proc/self/maps") {
        Ok(s) => s,
        Err(_) => return false,
    };
    for line in maps.lines() {
        let Some((range, _)) = line.split_once(' ') else {
            continue;
        };
        let Some((s, e)) = range.split_once('-') else {
            continue;
        };
        if let (Ok(s), Ok(e)) =
            (usize::from_str_radix(s, 16), usize::from_str_radix(e, 16))
            && addr >= s
            && addr < e
        {
            return true;
        }
    }
    false
}

/// Verifies the [`EdmaMmap`] lifecycle empirically against `/proc/self/maps`:
/// the region stays mapped while the handle is held (even as the runtime is
/// driven — the idle child work never completes, so it is not GC'd), and is
/// `munmap`ped only when the handle is dropped (its `Drop` aborts the child
/// `WorkId` → the runtime removes the work → `Mmap::drop` → `munmap`).
async fn run_abort_unmap() -> Result<()> {
    // Map an 8 MiB region through the eDMA mmap interface (the Linux path).
    let map = EdmaMmap::from_mmap(
        Mmap::anonymous()
            .capacity(8 * 1024 * 1024)
            .private()
            .build()?,
    );
    let work = map.work_id();
    let base = map.as_mut_ptr() as usize;
    let present_before = maps_contains(base);

    // CONTROL: drive the runtime while the handle is held — the mapping must
    // still be live, proving the unmap below is caused by dropping the handle,
    // not by merely running the GC.
    for _ in 0..8 {
        yield_now().await;
    }
    let present_control = maps_contains(base);

    // Drop the handle: its `Drop` aborts the child WorkId, which the runtime
    // removes -> Drop for Work -> Mmap::drop -> munmap.
    drop(map);
    for _ in 0..8 {
        yield_now().await;
    }
    let present_after = maps_contains(base);

    println!("[abort-unmap] EdmaMmap child WorkId       = {work}");
    println!("[abort-unmap] mapping @ {base:#x}");
    println!("[abort-unmap] present before drop          = {present_before}");
    println!("[abort-unmap] present while handle held    = {present_control}");
    println!("[abort-unmap] present after handle drop    = {present_after}");

    if present_before && present_control && !present_after {
        println!(
            "[abort-unmap] RESULT: PASS — EdmaMmap keeps the region mapped while its WorkId is held; dropping it abort()s the work and munmaps"
        );
        Ok(())
    } else {
        bail!(
            InvalidData,
            "EdmaMmap did not release on drop (before={present_before}, control={present_control}, after={present_after})"
        )
    }
}

fn main() {
    clear_epipe_rejection();
    clear_epipe_success_terminal();
    if let Err(error) = try_main() {
        if let Some(rejection) = take_epipe_rejection() {
            eprintln!(
                "EPIPE_REJECTION v=1 kind={:?} reason={} stage={}",
                error.kind(),
                rejection.reason(),
                rejection.stage(),
            );
        }
        // Preserve the runner's established terminal diagnostic as well as the
        // machine-readable record above it.
        eprintln!("Error: {error:?}");
        std::process::exit(1);
    }
}

fn try_main() -> Result<()> {
    let cli = Cli::parse();

    // The linked guest-facing interpreter is capability-only. In particular,
    // the default filesystem and descriptor elements are not registered, so a
    // guest graph cannot turn pipeline text into ambient host I/O authority.
    let mut guest_epipe = EPipeInterpreter::<EPipeSize>::try_empty()?;
    guest_epipe.set_resource_policy(guest_epipe_resource_policy(&cli)?);
    guest_epipe.register(RegionsrcBuilder::default());
    guest_epipe.register(NoopBuilder::default());
    let runtime =
        RuntimeBuilder::try_default()?.build_local_with_epipe(guest_epipe)?;
    runtime.block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    // eDMA + ePipe path: producer/consumer pipelines over the shared CXL ring.
    match &cli.cmd {
        Command::Produce(a) => return run_produce(a).await,
        Command::Consume(a) => return run_consume(a).await,
        Command::HostConsume(a) => return run_host_consume(a).await,
        Command::GuestConsume(a) => return run_guest_consume(a).await,
        Command::GuestPipe(a) => return run_guest_pipe(a).await,
        Command::HostDiagnostic(a) => {
            return run_host_diagnostic(a).await;
        }
        Command::CompileGuest(a) => {
            let engine = a.wasmtime.build()?;
            engine.precompile_module_file(&a.guest, &a.output)?;
            println!(
                "[epipe] compiled WebAssembly guest {} to trusted Wasmtime artifact {}.",
                a.guest, a.output
            );
            return Ok(());
        }
        Command::Pipe { cmd } => return run_pipeline(cmd).await,
        Command::AbortUnmap => return run_abort_unmap().await,
        _ => {}
    }

    // wasm-direct guest path: init/echo/ping over the dynamically-shared
    // window.
    let (common, role, count, payload) = match &cli.cmd {
        Command::Init(a) => (&a.common, ROLE_INIT, 0, a.payload),
        Command::Echo(c) => (c, ROLE_ECHO, 0, 0),
        Command::Ping(p) => (&p.common, ROLE_PING, p.count, p.payload),
        _ => unreachable!("pipeline subcommands handled above"),
    };

    // The shared window; the guest's CXL arena is 4x larger so the window is a
    // proper sub-region with private margins on both sides.
    let shared_len = (parse_size(&common.size)? as usize)
        .next_power_of_two()
        .max(PAGE_SIZE * 16);
    let arena_len = shared_len * 4;

    let arena_base = alloc_arena(arena_len)?;
    let (shared_path, shared_off) =
        resolve_path_offset(&common.path, common.offset)?;
    let fd = open_shared(&shared_path, shared_len, role == ROLE_INIT)?;

    // Publish the share-upcall context.
    SHARE_FD.store(fd, Ordering::Relaxed);
    SHARE_ARENA_BASE.store(arena_base as usize, Ordering::Relaxed);
    SHARE_ARENA_LEN.store(arena_len, Ordering::Relaxed);
    SHARE_SHARED_LEN.store(shared_len as u64, Ordering::Relaxed);
    SHARE_SHARED_OFF.store(shared_off, Ordering::Relaxed);

    let role_name = match role {
        ROLE_INIT => "init",
        ROLE_PING => "ping",
        _ => "echo",
    };
    println!(
        "[runner] node {} role {role_name}: CXL arena {arena_len}B @ {arena_base:p}; shared device {} (window {shared_len}B); guest {}",
        common.node, common.path, common.guest,
    );

    let out = run_guest(
        &common.guest,
        arena_base,
        arena_len as u64,
        shared_len as u64,
        role,
        count,
        payload,
    )
    .await?;

    match role {
        ROLE_INIT => {
            println!("[runner] init: guest formatted the shared CXL window.")
        }
        ROLE_PING => println!(
            "[runner] ping: guest verified {out} zero-copy round-trips over CXL."
        ),
        _ => println!(
            "[runner] echo: guest echoed {out} messages in place over CXL."
        ),
    }
    Ok(())
}

#[cfg(test)]
mod runner_tests {
    use clap::Parser;
    use wasm_direct_core::error::ErrorKind;

    use super::{Cli, Command, resolve_path_offset};

    #[test]
    fn path_suffix_offset_is_checked() {
        let (path, offset) = resolve_path_offset("/dev/null@7", 5).unwrap();
        assert_eq!(path, "/dev/null");
        assert_eq!(offset, 12);

        let error = resolve_path_offset("/dev/null@1", u64::MAX).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::InvalidInput);
    }

    #[test]
    fn host_diagnostic_cli_has_no_guest_or_aot_input() {
        let cli = Cli::try_parse_from([
            "cxl-guest-runner",
            "host-diagnostic",
            "--path",
            "/tmp/region",
            "--size",
            "4096",
            "--capability",
            "24",
            "--max-wait-ms",
            "1000",
            "--cmd",
            "noop",
        ])
        .unwrap();
        let Command::HostDiagnostic(args) = cli.cmd else {
            panic!("host-diagnostic parsed as the wrong subcommand");
        };
        assert_eq!(args.path, "/tmp/region");
        assert_eq!(args.cmd, "noop");
        assert_eq!(args.capability, 24);
    }
}
