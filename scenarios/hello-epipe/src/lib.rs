//! Log filtering scenarios over epipes, guest elements and host pipelines.
#![expect(
    incomplete_features,
    reason = "`generic_const_exprs` carries the compiler's unfinished mark; \
the element arrays of the epipe elements use it"
)]
#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(generic_const_exprs)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

mod consts;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{cell::UnsafeCell, future::ready, hint::black_box};

use serde::Deserialize;
use wasm_direct_core::{
    debug::DebugCounter,
    default::TryDefault,
    epipe::{
        DynElement, EPipeBuf, EPipeBufQueue, EPipeInterpreter, EPipeSize,
        ElementBuilder, ElementList, ElementResult, ElementState, LazyGraph,
        LazyNode, StaticElement,
        builtins::{GrepBuilder, QueueBuilder, Sha256SumBuilder},
        spawn_unchecked, static_element,
    },
    future::yield_now,
    primitive::U64Primitive,
    result::Result,
    ring::{GuestRing, RawGuestRing},
    work_queue::{
        FIFOWorkQueue, GuestWorkQueue, LocalWorkQueue, LocalWorkTable,
    },
};
use wasm_direct_scenario_log_filter_pipe::{grep_args, stages};

use crate::consts::{
    ADD_COUNT, ADD_SUM, BGL, BGL_CLEAN, BGL_CLEAN_PATTERN, BUFFER_QUEUE_SIZE,
    COPY_CAPACITY, COPY_SOURCE, DATASET_DIR, ELEMENT_QUEUE_BUFFER_SIZE,
    ELEMENT_QUEUE_SIZE, ERROR_PATTERN, EXPECTED, SHA256SUM_ARGS, THUNDERBIRD,
};

/// The arguments of [`Nop`].
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct NopTemplate {}

/// An element that passes every chunk through and counts it.
#[static_element]
struct Nop {
    /// The chunks passed through.
    counter: DebugCounter,
}

impl StaticElement for Nop {
    type Template = NopTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 1;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {} = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/nop").await,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self { ref mut counter } = self;

        // get sources
        let [src] = srcs;

        // get sinks
        let [_] = sinks;

        // passthrough
        match src {
            Some(src) => {
                counter.with(|| ready(())).await;
                Ok(ElementResult::Ready(src))
            }
            None => {
                counter.print().await;
                Ok(ElementResult::Fuse)
            }
        }
    }
}

/// One log dataset of the scenarios.
#[derive(Copy, Clone)]
enum Log {
    /// The BlueGene/L supercomputer log.
    Bgl,
    /// The BlueGene/L lines before its binary memory dump.
    BglClean,
    /// The Thunderbird supercomputer log, its SHA-256 sum checked against
    /// [`EXPECTED`].
    Thunderbird,
}

impl Log {
    /// The file of the log under [`DATASET_DIR`].
    const fn file(self) -> &'static str {
        match self {
            Self::Bgl => BGL,
            Self::BglClean => BGL_CLEAN,
            Self::Thunderbird => THUNDERBIRD,
        }
    }

    /// The pattern the pipelines over the log filter.
    const fn pattern(self) -> &'static str {
        match self {
            Self::Bgl | Self::Thunderbird => ERROR_PATTERN,
            Self::BglClean => BGL_CLEAN_PATTERN,
        }
    }

    /// The `sha256sum` stage of the pipelines over the log.
    fn sha256sum(self) -> String {
        match self {
            Self::Thunderbird if !EXPECTED.is_empty() => {
                format!("sha256sum expect=\"{EXPECTED}\"")
            }
            _ => String::from("sha256sum"),
        }
    }
}

/// Where a pipeline places its `call id=0` or its extra host element.
#[derive(Copy, Clone)]
enum Shape {
    /// `filesrc ! grep ! interpolate ! sha256sum`.
    Base,
    /// A `call` after `grep`.
    CallAfter,
    /// A `call` before `grep`.
    CallBefore,
    /// A `call` in place of `grep`.
    CallGrep,
    /// A `call` in place of `sha256sum`.
    CallSha256Sum,
    /// A host `nop` after `grep`.
    Nop,
    /// A `queue` before `grep`.
    QueuePrefix,
    /// A `queue` after `grep`.
    QueueSuffix,
}

/// The guest element behind a `call id=0`.
#[derive(Copy, Clone)]
enum Guest {
    /// `grep` over the pattern of the log.
    Grep,
    /// [`Nop`].
    Nop,
    /// `queue`.
    Queue,
    /// `sha256sum` against the SHA-256 sum of the filtered Thunderbird log.
    Sha256Sum,
}

/// The `chunk-size` spelling of `bytes`.
fn size(bytes: usize) -> String {
    if bytes.is_multiple_of(1 << 20) {
        format!("{}MiB", bytes >> 20)
    } else if bytes.is_multiple_of(1 << 10) {
        format!("{}KiB", bytes >> 10)
    } else {
        format!("{bytes}B")
    }
}

/// The pipeline of `shape` over `log` in chunks of `bytes`.
fn command(shape: Shape, log: Log, bytes: usize) -> String {
    let source = format!(
        "filesrc path={DATASET_DIR}/{file} chunk-size={size} size=1GiB",
        file = log.file(),
        size = size(bytes),
    );
    let [grep, interpolate] = stages(log.pattern());
    let sha256sum = log.sha256sum();
    let (source, grep, interpolate, sha256sum) =
        (&*source, &*grep, &*interpolate, &*sha256sum);
    let call = "call id=0";
    let chain: &[&str] = match shape {
        Shape::Base => &[source, grep, interpolate, sha256sum],
        Shape::CallAfter => &[source, grep, call, interpolate, sha256sum],
        Shape::CallBefore => &[source, call, grep, interpolate, sha256sum],
        Shape::CallGrep => &[source, call, interpolate, sha256sum],
        Shape::CallSha256Sum => &[source, grep, interpolate, call],
        Shape::Nop => &[source, grep, "nop", interpolate, sha256sum],
        Shape::QueuePrefix => &[source, "queue", grep, interpolate, sha256sum],
        Shape::QueueSuffix => &[source, grep, "queue", interpolate, sha256sum],
    };
    chain.join(" ! ")
}

/// Spawns `command` with the guest `elements` over `bufs_host` and
/// `graph_host`, and waits for it.
async fn spawn<T>(
    command: &str,
    elements: T,
    bufs_host: &mut [EPipeBufQueue],
    graph_host: &LazyGraph<EPipeSize>,
) -> Result<()>
where
    T: ElementList<EPipeSize> + Unpin,
{
    // build guest buffers
    let mut bufs_guest: Box<[_]> = bufs_host
        .iter()
        .map(|buf| buf.as_raw().expose_provenance().to_u64())
        .collect();

    // create a queue buffer
    let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue ring
    // SAFETY: the zeroed buffers outlive the rings
    let mut cq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
    };
    // SAFETY: the zeroed buffers outlive the rings
    let mut sq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
    };

    // create a queue pair buffers
    let cq = GuestRing::from_host(&mut cq)?;
    let sq = GuestRing::from_host(&mut sq)?;

    // create a queue pair
    let capacity = ELEMENT_QUEUE_SIZE.to_u64();
    let cq = LocalWorkTable::with_capacity(GuestWorkQueue::new(cq), capacity);
    let sq = LocalWorkQueue::new(GuestWorkQueue::new(sq));
    let wq = LocalWorkTable::with_capacity(wq, capacity);

    // spawn
    // SAFETY: the host graph outlives the guest graph
    let graph_guest = unsafe { graph_host.to_guest() };
    // SAFETY: the buffers, graphs and queues outlive the epipe
    let epipe = unsafe {
        spawn_unchecked(
            command,
            &mut bufs_guest,
            bufs_host,
            &graph_guest,
            graph_host,
            elements,
            cq,
            sq,
            wq,
        )?
    };

    // wait
    epipe.await
}

/// Runs the pipeline of `shape` over `log` in chunks of `bytes` as an epipe
/// of host elements alone.
async fn epipe(shape: Shape, log: Log, bytes: usize) -> Result<()> {
    let elements: [DynElement<EPipeSize>; 0] = [];
    let command = command(shape, log, bytes);
    spawn(&command, elements, &mut [], &LazyGraph::default()).await
}

/// Runs the pipeline of `shape` over `log` in chunks of `bytes` as an
/// epipe, `guest` behind its `call id=0`.
async fn guest(
    guest: Guest,
    shape: Shape,
    log: Log,
    bytes: usize,
) -> Result<()> {
    let command = command(shape, log, bytes);
    match guest {
        Guest::Grep => {
            let args = grep_args(log.pattern());
            element(GrepBuilder::default(), "grep", &args, &command, bytes)
                .await
        }
        Guest::Nop => {
            element(NopBuilder::default(), "nop", "", &command, bytes).await
        }
        Guest::Queue => {
            element(QueueBuilder::default(), "queue", "", &command, bytes).await
        }
        Guest::Sha256Sum => {
            let builder = Sha256SumBuilder::default();
            element(builder, "sha256sum", SHA256SUM_ARGS, &command, bytes).await
        }
    }
}

/// Runs `command` as an epipe whose `call id=0` runs the guest element
/// `node` of `builder` with `args` over a buffer pool of `bytes` chunks.
async fn element<B>(
    builder: B,
    node: &str,
    args: &str,
    command: &str,
    bytes: usize,
) -> Result<()>
where
    B: ElementBuilder<EPipeSize> + 'static,
{
    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(builder);

    // build guest elements
    let mut state = ElementState::default();
    let buf_id = state.create_buffer_pool(bytes, BUFFER_QUEUE_SIZE)?;
    let elements = [interpreter.build_node(node, args, &mut state)?];
    drop(interpreter);

    // build guest buffer graph
    let mut graph_host = LazyGraph::default();
    graph_host.push_lazy(LazyNode {
        srcs: &[buf_id],
        sinks: &[buf_id],
    })?;

    // spawn
    let mut bufs_host = state.into_bufs();
    spawn(command, elements, &mut bufs_host, &graph_host).await
}

/// Runs the pipeline of `shape` over `log` in chunks of `bytes` on the host.
async fn native(shape: Shape, log: Log, bytes: usize) -> Result<()> {
    let mut rt = EPipeInterpreter::<usize>::try_default()?;
    if let Shape::Nop = shape {
        rt.register(NopBuilder::default());
    }
    rt.eval(&command(shape, log, bytes))?.await
}

/// Sums [`ADD_COUNT`] integers.
#[::wasm_direct_core::export(namespace = "scenario", name = "bench-add")]
async fn bench_add() -> Result<()> {
    let mut sum = 0;
    for n in 0..ADD_COUNT {
        sum += black_box(n)
    }
    assert_eq!(sum, ADD_SUM);
    Ok(())
}

/// Copies [`COPY_SOURCE`] into a fresh buffer.
#[::wasm_direct_core::export(namespace = "scenario", name = "bench-copy")]
async fn bench_copy() -> Result<()> {
    let mut dst = Vec::with_capacity(COPY_CAPACITY);
    black_box(&mut dst).extend_from_slice(black_box(COPY_SOURCE));
    drop(dst);
    Ok(())
}

/// Returns at once.
#[::wasm_direct_core::export(namespace = "scenario", name = "bench-void")]
async fn bench_void() -> Result<()> {
    Ok(())
}

/// Yields once.
#[::wasm_direct_core::export(namespace = "scenario", name = "bench-yield")]
async fn bench_yield() -> Result<()> {
    yield_now().await;
    Ok(())
}

/// Exports one scenario per entry: the runner `$run` with its leading
/// arguments, then the entry's log and chunk bytes.
macro_rules! scenarios {
    (
        $run:ident $args:tt:
        $($function:ident, $name:literal, $log:ident, $bytes:literal;)+
    ) => {
        $(scenarios!(@entry $run $args $function $name $log $bytes);)+
    };
    (
        @entry $run:ident ($($arg:expr),*)
        $function:ident $name:literal $log:ident $bytes:literal
    ) => {
        #[doc = concat!("The `", $name, "` scenario.")]
        #[::wasm_direct_core::export(namespace = "scenario", name = $name)]
        async fn $function() -> Result<()> {
            $run($($arg,)* Log::$log, $bytes).await
        }
    };
}

scenarios!(epipe(Shape::Base):
    bench_epipe,                   "bench-epipe",                   Thunderbird, 1048576;
    bench_epipe_base_bgl,          "bench-epipe-base-bgl",          Bgl,         1048576;
    bench_epipe_base_bglc,         "bench-epipe-base-bglc",         BglClean,    1048576;
    bench_sweep_epipe_base_1mib,   "bench-sweep-epipe-base-1mib",   Thunderbird, 1048576;
    bench_sweep_epipe_base_512kib, "bench-sweep-epipe-base-512kib", Thunderbird, 524288;
    bench_sweep_epipe_base_256kib, "bench-sweep-epipe-base-256kib", Thunderbird, 262144;
    bench_sweep_epipe_base_128kib, "bench-sweep-epipe-base-128kib", Thunderbird, 131072;
    bench_sweep_epipe_base_64kib,  "bench-sweep-epipe-base-64kib",  Thunderbird, 65536;
    bench_sweep_epipe_base_32kib,  "bench-sweep-epipe-base-32kib",  Thunderbird, 32768;
    bench_sweep_epipe_base_16kib,  "bench-sweep-epipe-base-16kib",  Thunderbird, 16384;
    bench_sweep_epipe_base_8kib,   "bench-sweep-epipe-base-8kib",   Thunderbird, 8192;
    bench_sweep_epipe_base_4kib,   "bench-sweep-epipe-base-4kib",   Thunderbird, 4096;
    bench_sweep_epipe_base_2kib,   "bench-sweep-epipe-base-2kib",   Thunderbird, 2048;
    bench_sweep_epipe_base_1kib,   "bench-sweep-epipe-base-1kib",   Thunderbird, 1024;
    bench_sweep_epipe_base_512b,   "bench-sweep-epipe-base-512b",   Thunderbird, 512;
);

scenarios!(guest(Guest::Grep, Shape::CallGrep):
    bench_epipe_with_grep,         "bench-epipe-with-grep",         Thunderbird, 1048576;
    bench_epipe_with_grep_bgl,     "bench-epipe-with-grep-bgl",     Bgl,         1048576;
    bench_epipe_with_grep_bglc,    "bench-epipe-with-grep-bglc",    BglClean,    1048576;
    bench_sweep_epipe_grep_1mib,   "bench-sweep-epipe-grep-1mib",   Thunderbird, 1048576;
    bench_sweep_epipe_grep_512kib, "bench-sweep-epipe-grep-512kib", Thunderbird, 524288;
    bench_sweep_epipe_grep_256kib, "bench-sweep-epipe-grep-256kib", Thunderbird, 262144;
    bench_sweep_epipe_grep_128kib, "bench-sweep-epipe-grep-128kib", Thunderbird, 131072;
    bench_sweep_epipe_grep_64kib,  "bench-sweep-epipe-grep-64kib",  Thunderbird, 65536;
    bench_sweep_epipe_grep_32kib,  "bench-sweep-epipe-grep-32kib",  Thunderbird, 32768;
    bench_sweep_epipe_grep_16kib,  "bench-sweep-epipe-grep-16kib",  Thunderbird, 16384;
    bench_sweep_epipe_grep_8kib,   "bench-sweep-epipe-grep-8kib",   Thunderbird, 8192;
    bench_sweep_epipe_grep_4kib,   "bench-sweep-epipe-grep-4kib",   Thunderbird, 4096;
    bench_sweep_epipe_grep_2kib,   "bench-sweep-epipe-grep-2kib",   Thunderbird, 2048;
    bench_sweep_epipe_grep_1kib,   "bench-sweep-epipe-grep-1kib",   Thunderbird, 1024;
    bench_sweep_epipe_grep_512b,   "bench-sweep-epipe-grep-512b",   Thunderbird, 512;
);

scenarios!(guest(Guest::Nop, Shape::CallBefore):
    bench_epipe_with_nop,         "bench-epipe-with-nop",         Thunderbird, 1048576;
    bench_epipe_with_nop_bgl,     "bench-epipe-with-nop-bgl",     Bgl,         1048576;
    bench_epipe_with_nop_bglc,    "bench-epipe-with-nop-bglc",    BglClean,    1048576;
    bench_sweep_epipe_nop_1mib,   "bench-sweep-epipe-nop-1mib",   Thunderbird, 1048576;
    bench_sweep_epipe_nop_512kib, "bench-sweep-epipe-nop-512kib", Thunderbird, 524288;
    bench_sweep_epipe_nop_256kib, "bench-sweep-epipe-nop-256kib", Thunderbird, 262144;
    bench_sweep_epipe_nop_128kib, "bench-sweep-epipe-nop-128kib", Thunderbird, 131072;
    bench_sweep_epipe_nop_64kib,  "bench-sweep-epipe-nop-64kib",  Thunderbird, 65536;
    bench_sweep_epipe_nop_32kib,  "bench-sweep-epipe-nop-32kib",  Thunderbird, 32768;
    bench_sweep_epipe_nop_16kib,  "bench-sweep-epipe-nop-16kib",  Thunderbird, 16384;
    bench_sweep_epipe_nop_8kib,   "bench-sweep-epipe-nop-8kib",   Thunderbird, 8192;
    bench_sweep_epipe_nop_4kib,   "bench-sweep-epipe-nop-4kib",   Thunderbird, 4096;
    bench_sweep_epipe_nop_2kib,   "bench-sweep-epipe-nop-2kib",   Thunderbird, 2048;
    bench_sweep_epipe_nop_1kib,   "bench-sweep-epipe-nop-1kib",   Thunderbird, 1024;
    bench_sweep_epipe_nop_512b,   "bench-sweep-epipe-nop-512b",   Thunderbird, 512;
);

scenarios!(guest(Guest::Queue, Shape::CallBefore):
    bench_epipe_with_queue_prefix, "bench-epipe-with-queue-prefix", Thunderbird, 1048576;
);

scenarios!(guest(Guest::Queue, Shape::CallAfter):
    bench_epipe_with_queue_suffix, "bench-epipe-with-queue-suffix", Thunderbird, 1048576;
);

scenarios!(guest(Guest::Sha256Sum, Shape::CallSha256Sum):
    bench_epipe_with_sha256sum, "bench-epipe-with-sha256sum", Thunderbird, 1048576;
);

scenarios!(native(Shape::Base):
    bench_native,                   "bench-native",                   Thunderbird, 1048576;
    bench_sweep_native_base_1mib,   "bench-sweep-native-base-1mib",   Thunderbird, 1048576;
    bench_sweep_native_base_512kib, "bench-sweep-native-base-512kib", Thunderbird, 524288;
    bench_sweep_native_base_256kib, "bench-sweep-native-base-256kib", Thunderbird, 262144;
    bench_sweep_native_base_128kib, "bench-sweep-native-base-128kib", Thunderbird, 131072;
    bench_sweep_native_base_64kib,  "bench-sweep-native-base-64kib",  Thunderbird, 65536;
    bench_sweep_native_base_32kib,  "bench-sweep-native-base-32kib",  Thunderbird, 32768;
    bench_sweep_native_base_16kib,  "bench-sweep-native-base-16kib",  Thunderbird, 16384;
    bench_sweep_native_base_8kib,   "bench-sweep-native-base-8kib",   Thunderbird, 8192;
    bench_sweep_native_base_4kib,   "bench-sweep-native-base-4kib",   Thunderbird, 4096;
    bench_sweep_native_base_2kib,   "bench-sweep-native-base-2kib",   Thunderbird, 2048;
    bench_sweep_native_base_1kib,   "bench-sweep-native-base-1kib",   Thunderbird, 1024;
    bench_sweep_native_base_512b,   "bench-sweep-native-base-512b",   Thunderbird, 512;
);

scenarios!(native(Shape::Nop):
    bench_native_with_nop,         "bench-native-with-nop",         Thunderbird, 1048576;
    bench_native_with_nop_bgl,     "bench-native-with-nop-bgl",     Bgl,         1048576;
    bench_native_with_nop_bglc,    "bench-native-with-nop-bglc",    BglClean,    1048576;
    bench_sweep_native_nop_1mib,   "bench-sweep-native-nop-1mib",   Thunderbird, 1048576;
    bench_sweep_native_nop_512kib, "bench-sweep-native-nop-512kib", Thunderbird, 524288;
    bench_sweep_native_nop_256kib, "bench-sweep-native-nop-256kib", Thunderbird, 262144;
    bench_sweep_native_nop_128kib, "bench-sweep-native-nop-128kib", Thunderbird, 131072;
    bench_sweep_native_nop_64kib,  "bench-sweep-native-nop-64kib",  Thunderbird, 65536;
    bench_sweep_native_nop_32kib,  "bench-sweep-native-nop-32kib",  Thunderbird, 32768;
    bench_sweep_native_nop_16kib,  "bench-sweep-native-nop-16kib",  Thunderbird, 16384;
    bench_sweep_native_nop_8kib,   "bench-sweep-native-nop-8kib",   Thunderbird, 8192;
    bench_sweep_native_nop_4kib,   "bench-sweep-native-nop-4kib",   Thunderbird, 4096;
    bench_sweep_native_nop_2kib,   "bench-sweep-native-nop-2kib",   Thunderbird, 2048;
    bench_sweep_native_nop_1kib,   "bench-sweep-native-nop-1kib",   Thunderbird, 1024;
    bench_sweep_native_nop_512b,   "bench-sweep-native-nop-512b",   Thunderbird, 512;
);

scenarios!(native(Shape::QueuePrefix):
    bench_native_with_queue_prefix, "bench-native-with-queue-prefix", Thunderbird, 1048576;
);

scenarios!(native(Shape::QueueSuffix):
    bench_native_with_queue_suffix, "bench-native-with-queue-suffix", Thunderbird, 1048576;
);
