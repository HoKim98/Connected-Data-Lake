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
    fs::OpenOptions,
    os::{fd::IntoRawFd, unix::fs::FileTypeExt},
};

use core::{
    ffi::c_void,
    sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering},
};

use clap::{Parser, Subcommand};
use wasm_direct_core::{
    buf::BufMut,
    default::TryDefault,
    dylib::{handle::GuestWorkHandleExt, native::NativeWorkModule},
    edma::mmap::EdmaMmap,
    epipe::EPipeInterpreter,
    error::{bail, error},
    future::yield_now,
    main,
    mmap::Mmap,
    page::PAGE_SIZE,
    path::PathBuf,
    result::Result,
};

// ePipe elements that bridge a pipeline to the shared CXL region (a real ePipe
// slab pool in CXL + an idle child work owning the mmap), zero-copy by index.
mod epipe_cxl;
use self::epipe_cxl::{CxlfilesrcBuilder, CxlsrcBuilder};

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
    /// Format the shared CXL window (run once before echo/ping).
    Init(CommonArgs),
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
    /// check.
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
struct CommonArgs {
    /// Shared CXL device (e.g. /dev/dax0.0) — or a file for a local check.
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
    Ok((num * mult) as u64)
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

/// Builds an interpreter with the CXL elements registered and runs `cmd`.
async fn run_pipeline(cmd: &str) -> Result<()> {
    let mut rt = EPipeInterpreter::<usize>::try_default()?;
    rt.register(CxlfilesrcBuilder::default());
    rt.register(CxlsrcBuilder::default());
    println!("[epipe] {cmd}");
    rt.eval(cmd)?.await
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
    let cmd = format!(
        "cxlfilesrc path='{}' cxl='{}' offset={} size={} chunk-size={} ! noop",
        a.input, a.epipe.path, a.epipe.offset, size, a.epipe.chunk_size,
    );
    run_pipeline(&cmd).await?;
    println!(
        "[epipe] produce: streamed {} into shared CXL pool {} (zero-copy by index).",
        a.input, a.epipe.path,
    );
    Ok(())
}

/// ePipe consumer: pop buffer indices from the shared CXL pool and emit the CXL
/// chunks downstream in place (zero copy). `cxlsrc` folds the FNV checksum over
/// the bytes it reads from the shared slots and compares it against the one the
/// producer stored, returning an error on any mismatch.
async fn run_consume(a: &ConsumeArgs) -> Result<()> {
    let size = parse_size(&a.epipe.size)?;
    let cmd = format!(
        "cxlsrc cxl='{}' offset={} size={} chunk-size={} ! noop",
        a.epipe.path, a.epipe.offset, size, a.epipe.chunk_size,
    );
    run_pipeline(&cmd).await?;
    // Honest console line: the consumer always reads the slab chunks IN PLACE by
    // position-independent index and verifies the end-to-end checksum. The
    // 0-boundary-copy ("zero-copy") property holds only for a LIVE SHARED mapping
    // (intra-node / real CXL); a region copied/transported to this node (e.g. an
    // Ethernet-emulated CXL snapshot) is NOT zero-copy across the boundary — so
    // this line must not assert cross-node zero-copy.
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

#[main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // eDMA + ePipe path: producer/consumer pipelines over the shared CXL ring.
    match &cli.cmd {
        Command::Produce(a) => return run_produce(a).await,
        Command::Consume(a) => return run_consume(a).await,
        Command::Pipe { cmd } => return run_pipeline(cmd).await,
        Command::AbortUnmap => return run_abort_unmap().await,
        _ => {}
    }

    // wasm-direct guest path: init/echo/ping over the dynamically-shared
    // window.
    let (common, role, count, payload) = match &cli.cmd {
        Command::Init(c) => (c, ROLE_INIT, 0, 0),
        Command::Echo(c) => (c, ROLE_ECHO, 0, 0),
        Command::Ping(p) => (&p.common, ROLE_PING, p.count, p.payload),
        _ => unreachable!("epipe subcommands handled above"),
    };

    // The shared window; the guest's CXL arena is 4x larger so the window is a
    // proper sub-region with private margins on both sides.
    let shared_len = (parse_size(&common.size)? as usize)
        .next_power_of_two()
        .max(PAGE_SIZE * 16);
    let arena_len = shared_len * 4;

    let arena_base = alloc_arena(arena_len)?;
    let fd = open_shared(&common.path, shared_len, role == ROLE_INIT)?;

    // Publish the share-upcall context.
    SHARE_FD.store(fd, Ordering::Relaxed);
    SHARE_ARENA_BASE.store(arena_base as usize, Ordering::Relaxed);
    SHARE_ARENA_LEN.store(arena_len, Ordering::Relaxed);
    SHARE_SHARED_LEN.store(shared_len as u64, Ordering::Relaxed);
    SHARE_SHARED_OFF.store(common.offset, Ordering::Relaxed);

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
