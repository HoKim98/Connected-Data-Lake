#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use core::{cell::UnsafeCell, future::ready, hint::black_box};

use serde::Deserialize;
use wasm_direct_core::{
    debug::DebugCounter,
    default::TryDefault,
    epipe::{
        DynElement, EPipeBuf, EPipeBufQueue, EPipeEntry, EPipeInterpreter,
        EPipeSize, ElementResult, ElementState, LazyGraph, LazyNode,
        StaticElement,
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

// define a pipeline
const COMMAND: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";
const COMMAND_WITH_CALL: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! call id=0 ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";
const COMMAND_WITH_CALL_GREP: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! call id=0 ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";
const COMMAND_WITH_CALL_SHA256SUM: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! grep pattern='ERROR' ! interpolate sep='\n' ! call id=0";
const COMMAND_WITH_NOP: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! grep pattern='ERROR' ! nop ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";

const COMMAND_WITH_CALL_QUEUE_PREFIX: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! call id=0 ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";
const COMMAND_WITH_CALL_QUEUE_SUFFIX: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! grep pattern='ERROR' ! call id=0 ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";
const COMMAND_WITH_QUEUE_PREFIX: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! queue ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";
const COMMAND_WITH_QUEUE_SUFFIX: &str = "filesrc path=/opt/datasets/Thunderbird.log chunk-size=1MiB size=1GiB ! grep pattern='ERROR' ! queue ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"";

const BUFFER_CHUNK_SIZE: usize = 1048576; // 1MiB
const BUFFER_QUEUE_SIZE: usize = 32;
const ELEMENT_QUEUE_SIZE: usize = (8 * 5_usize).next_power_of_two();
const ELEMENT_QUEUE_BUFFER_SIZE: usize =
    ELEMENT_QUEUE_SIZE * size_of::<EPipeEntry>();

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct NopTemplate {}

#[static_element]
struct Nop {
    counter: DebugCounter,
}

impl StaticElement for Nop {
    type Template = NopTemplate;

    const NUM_SRCS: usize = 1;
    const NUM_SINKS: usize = 1;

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

#[::wasm_direct_core::export(namespace = "scenario", name = "bench-epipe")]
async fn bench_epipe() -> Result<()> {
    // build guest elements
    let elements: [DynElement<EPipeSize>; 0] = [];

    // build guest buffer graph
    let graph_host = LazyGraph::default();

    // build guest buffers
    let mut bufs_host: [EPipeBufQueue; 0] = [];
    let mut bufs_guest: Box<[_]> = bufs_host
        .iter()
        .map(|buf| buf.as_raw().expose_provenance().to_u64())
        .collect();

    // create a queue buffer
    let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue ring
    let mut cq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
    };
    let mut sq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
    };

    // create a queue pair buffers
    let cq = GuestRing::from_host(&mut cq)?;
    let sq = GuestRing::from_host(&mut sq)?;
    let wq = LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue pair
    let capacity = ELEMENT_QUEUE_SIZE.to_u64();
    let cq = {
        // create a work completion queue
        let queue = GuestWorkQueue::new(cq);
        LocalWorkTable::with_capacity(queue, capacity)
    };
    let sq = {
        // create a work submission queue
        let queue = GuestWorkQueue::new(sq);
        LocalWorkQueue::new(queue)
    };

    // spawn
    let command = COMMAND;
    let graph_guest = unsafe { graph_host.to_guest() };
    let epipe = unsafe {
        spawn_unchecked(
            command,
            &mut bufs_guest,
            &mut bufs_host,
            &graph_guest,
            &graph_host,
            elements,
            cq,
            sq,
            wq,
        )?
    };

    // wait
    epipe.await?;

    // release
    drop((command, bufs_host, graph_host));
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-epipe-with-nop"
)]
async fn bench_epipe_with_nop() -> Result<()> {
    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(NopBuilder::default());

    // build guest elements
    let mut state = ElementState::default();
    let buf_id =
        state.create_buffer_pool(BUFFER_CHUNK_SIZE, BUFFER_QUEUE_SIZE)?;
    let elements = [interpreter.build_node("nop", "", &mut state)?];
    drop(interpreter);

    // build guest buffers
    let mut bufs_host = state.into_bufs();
    let mut bufs_guest: Box<[_]> = bufs_host
        .iter()
        .map(|buf| buf.as_raw().expose_provenance().to_u64())
        .collect();

    // build guest buffer graph
    let mut graph_host = LazyGraph::default();
    graph_host.push_lazy(LazyNode {
        srcs: &[buf_id],
        sinks: &[buf_id],
    })?;

    // create a queue buffer
    let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue ring
    let mut cq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
    };
    let mut sq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
    };

    // create a queue pair buffers
    let cq = GuestRing::from_host(&mut cq)?;
    let sq = GuestRing::from_host(&mut sq)?;

    // create a queue pair
    let capacity = ELEMENT_QUEUE_SIZE.to_u64();
    let cq = {
        // create a work completion queue
        let queue = GuestWorkQueue::new(cq);
        LocalWorkTable::with_capacity(queue, capacity)
    };
    let sq = {
        // create a work submission queue
        let queue = GuestWorkQueue::new(sq);
        LocalWorkQueue::new(queue)
    };
    let wq = LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

    // spawn
    let command = COMMAND_WITH_CALL;
    let graph_guest = unsafe { graph_host.to_guest() };
    let epipe = unsafe {
        spawn_unchecked(
            command,
            &mut bufs_guest,
            &mut bufs_host,
            &graph_guest,
            &graph_host,
            elements,
            cq,
            sq,
            wq,
        )?
    };

    // wait
    epipe.await?;

    // release
    drop((command, bufs_host, graph_host));
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-epipe-with-grep"
)]
async fn bench_epipe_with_grep() -> Result<()> {
    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(GrepBuilder::default());

    // build guest elements
    let mut state = ElementState::default();
    let buf_id =
        state.create_buffer_pool(BUFFER_CHUNK_SIZE, BUFFER_QUEUE_SIZE)?;
    let args = "pattern='ERROR'";
    let elements = [interpreter.build_node("grep", args, &mut state)?];
    drop(interpreter);

    // build guest buffers
    let mut bufs_host = state.into_bufs();
    let mut bufs_guest: Box<[_]> = bufs_host
        .iter()
        .map(|buf| buf.as_raw().expose_provenance().to_u64())
        .collect();

    // build guest buffer graph
    let mut graph_host = LazyGraph::default();
    graph_host.push_lazy(LazyNode {
        srcs: &[buf_id],
        sinks: &[buf_id],
    })?;

    // create a queue buffer
    let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue ring
    let mut cq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
    };
    let mut sq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
    };

    // create a queue pair buffers
    let cq = GuestRing::from_host(&mut cq)?;
    let sq = GuestRing::from_host(&mut sq)?;

    // create a queue pair
    let capacity = ELEMENT_QUEUE_SIZE.to_u64();
    let cq = {
        // create a work completion queue
        let queue = GuestWorkQueue::new(cq);
        LocalWorkTable::with_capacity(queue, capacity)
    };
    let sq = {
        // create a work submission queue
        let queue = GuestWorkQueue::new(sq);
        LocalWorkQueue::new(queue)
    };
    let wq = LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

    // spawn
    let command = COMMAND_WITH_CALL_GREP;
    let graph_guest = unsafe { graph_host.to_guest() };
    let epipe = unsafe {
        spawn_unchecked(
            command,
            &mut bufs_guest,
            &mut bufs_host,
            &graph_guest,
            &graph_host,
            elements,
            cq,
            sq,
            wq,
        )?
    };

    // wait
    epipe.await?;

    // release
    drop((command, bufs_host, graph_host));
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-epipe-with-sha256sum"
)]
async fn bench_epipe_with_sha256sum() -> Result<()> {
    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(Sha256SumBuilder::default());

    // build guest elements
    let mut state = ElementState::default();
    let buf_id =
        state.create_buffer_pool(BUFFER_CHUNK_SIZE, BUFFER_QUEUE_SIZE)?;
    let args = "expect='af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58'";
    let elements = [interpreter.build_node("sha256sum", args, &mut state)?];
    drop(interpreter);

    // build guest buffers
    let mut bufs_host = state.into_bufs();
    let mut bufs_guest: Box<[_]> = bufs_host
        .iter()
        .map(|buf| buf.as_raw().expose_provenance().to_u64())
        .collect();

    // build guest buffer graph
    let mut graph_host = LazyGraph::default();
    graph_host.push_lazy(LazyNode {
        srcs: &[buf_id],
        sinks: &[buf_id],
    })?;

    // create a queue buffer
    let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue ring
    let mut cq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
    };
    let mut sq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
    };

    // create a queue pair buffers
    let cq = GuestRing::from_host(&mut cq)?;
    let sq = GuestRing::from_host(&mut sq)?;

    // create a queue pair
    let capacity = ELEMENT_QUEUE_SIZE.to_u64();
    let cq = {
        // create a work completion queue
        let queue = GuestWorkQueue::new(cq);
        LocalWorkTable::with_capacity(queue, capacity)
    };
    let sq = {
        // create a work submission queue
        let queue = GuestWorkQueue::new(sq);
        LocalWorkQueue::new(queue)
    };
    let wq = LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

    // spawn
    let command = COMMAND_WITH_CALL_SHA256SUM;
    let graph_guest = unsafe { graph_host.to_guest() };
    let epipe = unsafe {
        spawn_unchecked(
            command,
            &mut bufs_guest,
            &mut bufs_host,
            &graph_guest,
            &graph_host,
            elements,
            cq,
            sq,
            wq,
        )?
    };

    // wait
    epipe.await?;

    // release
    drop((command, bufs_host, graph_host));
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-epipe-with-queue-prefix"
)]
async fn bench_epipe_with_queue_prefix() -> Result<()> {
    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(QueueBuilder::default());

    // build guest elements
    let mut state = ElementState::default();
    let buf_id =
        state.create_buffer_pool(BUFFER_CHUNK_SIZE, BUFFER_QUEUE_SIZE)?;
    let args = "";
    let elements = [interpreter.build_node("queue", args, &mut state)?];
    drop(interpreter);

    // build guest buffers
    let mut bufs_host = state.into_bufs();
    let mut bufs_guest: Box<[_]> = bufs_host
        .iter()
        .map(|buf| buf.as_raw().expose_provenance().to_u64())
        .collect();

    // build guest buffer graph
    let mut graph_host = LazyGraph::default();
    graph_host.push_lazy(LazyNode {
        srcs: &[buf_id],
        sinks: &[buf_id],
    })?;

    // create a queue buffer
    let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue ring
    let mut cq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
    };
    let mut sq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
    };

    // create a queue pair buffers
    let cq = GuestRing::from_host(&mut cq)?;
    let sq = GuestRing::from_host(&mut sq)?;

    // create a queue pair
    let capacity = ELEMENT_QUEUE_SIZE.to_u64();
    let cq = {
        // create a work completion queue
        let queue = GuestWorkQueue::new(cq);
        LocalWorkTable::with_capacity(queue, capacity)
    };
    let sq = {
        // create a work submission queue
        let queue = GuestWorkQueue::new(sq);
        LocalWorkQueue::new(queue)
    };
    let wq = LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

    // spawn
    let command = COMMAND_WITH_CALL_QUEUE_PREFIX;
    let graph_guest = unsafe { graph_host.to_guest() };
    let epipe = unsafe {
        spawn_unchecked(
            command,
            &mut bufs_guest,
            &mut bufs_host,
            &graph_guest,
            &graph_host,
            elements,
            cq,
            sq,
            wq,
        )?
    };

    // wait
    epipe.await?;

    // release
    drop((command, bufs_host, graph_host));
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-epipe-with-queue-suffix"
)]
async fn bench_epipe_with_queue_suffix() -> Result<()> {
    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(QueueBuilder::default());

    // build guest elements
    let mut state = ElementState::default();
    let buf_id =
        state.create_buffer_pool(BUFFER_CHUNK_SIZE, BUFFER_QUEUE_SIZE)?;
    let args = "";
    let elements = [interpreter.build_node("queue", args, &mut state)?];
    drop(interpreter);

    // build guest buffers
    let mut bufs_host = state.into_bufs();
    let mut bufs_guest: Box<[_]> = bufs_host
        .iter()
        .map(|buf| buf.as_raw().expose_provenance().to_u64())
        .collect();

    // build guest buffer graph
    let mut graph_host = LazyGraph::default();
    graph_host.push_lazy(LazyNode {
        srcs: &[buf_id],
        sinks: &[buf_id],
    })?;

    // create a queue buffer
    let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
    let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

    // create a queue ring
    let mut cq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
    };
    let mut sq = unsafe {
        UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
    };

    // create a queue pair buffers
    let cq = GuestRing::from_host(&mut cq)?;
    let sq = GuestRing::from_host(&mut sq)?;

    // create a queue pair
    let capacity = ELEMENT_QUEUE_SIZE.to_u64();
    let cq = {
        // create a work completion queue
        let queue = GuestWorkQueue::new(cq);
        LocalWorkTable::with_capacity(queue, capacity)
    };
    let sq = {
        // create a work submission queue
        let queue = GuestWorkQueue::new(sq);
        LocalWorkQueue::new(queue)
    };
    let wq = LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

    // spawn
    let command = COMMAND_WITH_CALL_QUEUE_SUFFIX;
    let graph_guest = unsafe { graph_host.to_guest() };
    let epipe = unsafe {
        spawn_unchecked(
            command,
            &mut bufs_guest,
            &mut bufs_host,
            &graph_guest,
            &graph_host,
            elements,
            cq,
            sq,
            wq,
        )?
    };

    // wait
    epipe.await?;

    // release
    drop((command, bufs_host, graph_host));
    Ok(())
}

#[::wasm_direct_core::export(namespace = "scenario", name = "bench-native")]
async fn bench_native() -> Result<()> {
    // spawn
    let rt = EPipeInterpreter::<usize>::try_default()?;
    let handle = rt.eval(COMMAND)?;

    // wait
    handle.await?;
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-native-with-nop"
)]
async fn bench_native_with_nop() -> Result<()> {
    // spawn
    let mut rt = EPipeInterpreter::<usize>::try_default()?;
    rt.register(NopBuilder::default());
    let handle = rt.eval(COMMAND_WITH_NOP)?;

    // wait
    handle.await?;
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-native-with-queue-prefix"
)]
async fn bench_native_with_queue_prefix() -> Result<()> {
    // spawn
    let mut rt = EPipeInterpreter::<usize>::try_default()?;
    rt.register(NopBuilder::default());
    let handle = rt.eval(COMMAND_WITH_QUEUE_PREFIX)?;

    // wait
    handle.await?;
    Ok(())
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-native-with-queue-suffix"
)]
async fn bench_native_with_queue_suffix() -> Result<()> {
    // spawn
    let mut rt = EPipeInterpreter::<usize>::try_default()?;
    rt.register(NopBuilder::default());
    let handle = rt.eval(COMMAND_WITH_QUEUE_SUFFIX)?;

    // wait
    handle.await?;
    Ok(())
}

#[::wasm_direct_core::export(namespace = "scenario", name = "bench-add")]
async fn bench_add() -> Result<()> {
    const N: u64 = 1000000;
    const OUT: u64 = (N * (N - 1)) / 2;
    let mut sum = 0;
    for n in 0..N {
        sum += black_box(n)
    }
    assert_eq!(sum, OUT);
    Ok(())
}

#[::wasm_direct_core::export(namespace = "scenario", name = "bench-copy")]
async fn bench_copy() -> Result<()> {
    extern crate alloc;
    use alloc::vec::Vec;

    const CAPACITY: usize = 1 * 1024 * 1024; // 1MiB
    const SRC: &[u8; CAPACITY] = &[42; CAPACITY];
    let mut dst = Vec::with_capacity(CAPACITY);
    black_box(&mut dst).extend_from_slice(black_box(SRC));
    drop(dst);

    Ok(())
}

#[::wasm_direct_core::export(namespace = "scenario", name = "bench-void")]
async fn bench_void() -> Result<()> {
    Ok(())
}

#[::wasm_direct_core::export(namespace = "scenario", name = "bench-yield")]
async fn bench_yield() -> Result<()> {
    yield_now().await;
    Ok(())
}

// chunk-size parametrised command strings (one arm per pipeline shape)
macro_rules! sweep_cmd {
    (base $c:literal) => {
        concat!("filesrc path=/opt/datasets/Thunderbird.log chunk-size=", $c, " size=1GiB ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"")
    };
    (call_before $c:literal) => {
        concat!("filesrc path=/opt/datasets/Thunderbird.log chunk-size=", $c, " size=1GiB ! call id=0 ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"")
    };
    (call_grep $c:literal) => {
        concat!("filesrc path=/opt/datasets/Thunderbird.log chunk-size=", $c, " size=1GiB ! call id=0 ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"")
    };
    (host_nop $c:literal) => {
        concat!("filesrc path=/opt/datasets/Thunderbird.log chunk-size=", $c, " size=1GiB ! grep pattern='ERROR' ! nop ! interpolate sep='\n' ! sha256sum expect=\"af38ebccf2690020cec80098cd794f98865ed872dda9377117ffa254e5eb2d58\"")
    };
}

// epipe scenario with a single guest element (mirrors bench_epipe_with_grep)
macro_rules! def_epipe_scenario {
    ($fn:ident, $name:literal, $builder:expr, $node:literal, $args:literal, $cmd:expr, $bytes:expr) => {
        #[::wasm_direct_core::export(namespace = "scenario", name = $name)]
        async fn $fn() -> Result<()> {
            let mut interpreter = EPipeInterpreter::try_empty()?;
            interpreter.register($builder);

            let mut state = ElementState::default();
            let buf_id = state.create_buffer_pool($bytes, BUFFER_QUEUE_SIZE)?;
            let args = $args;
            let elements = [interpreter.build_node($node, args, &mut state)?];
            drop(interpreter);

            let mut bufs_host = state.into_bufs();
            let mut bufs_guest: Box<[_]> = bufs_host
                .iter()
                .map(|buf| buf.as_raw().expose_provenance().to_u64())
                .collect();

            let mut graph_host = LazyGraph::default();
            graph_host.push_lazy(LazyNode {
                srcs: &[buf_id],
                sinks: &[buf_id],
            })?;

            let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
            let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
            let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

            let mut cq = unsafe {
                UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
            };
            let mut sq = unsafe {
                UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
            };

            let cq = GuestRing::from_host(&mut cq)?;
            let sq = GuestRing::from_host(&mut sq)?;

            let capacity = ELEMENT_QUEUE_SIZE.to_u64();
            let cq = {
                let queue = GuestWorkQueue::new(cq);
                LocalWorkTable::with_capacity(queue, capacity)
            };
            let sq = {
                let queue = GuestWorkQueue::new(sq);
                LocalWorkQueue::new(queue)
            };
            let wq =
                LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

            let command = $cmd;
            let graph_guest = unsafe { graph_host.to_guest() };
            let epipe = unsafe {
                spawn_unchecked(
                    command,
                    &mut bufs_guest,
                    &mut bufs_host,
                    &graph_guest,
                    &graph_host,
                    elements,
                    cq,
                    sq,
                    wq,
                )?
            };

            epipe.await?;
            drop((command, bufs_host, graph_host));
            Ok(())
        }
    };
}

// epipe baseline, no guest element (mirrors bench_epipe)
macro_rules! def_epipe_base_scenario {
    ($fn:ident, $name:literal, $cmd:expr) => {
        #[::wasm_direct_core::export(namespace = "scenario", name = $name)]
        async fn $fn() -> Result<()> {
            let elements: [DynElement<EPipeSize>; 0] = [];
            let graph_host = LazyGraph::default();
            let mut bufs_host: [EPipeBufQueue; 0] = [];
            let mut bufs_guest: Box<[_]> = bufs_host
                .iter()
                .map(|buf| buf.as_raw().expose_provenance().to_u64())
                .collect();

            let mut cq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
            let mut sq = Box::new_zeroed_slice(ELEMENT_QUEUE_BUFFER_SIZE);
            let wq = FIFOWorkQueue::with_capacity(ELEMENT_QUEUE_SIZE.to_u64());

            let mut cq = unsafe {
                UnsafeCell::new(RawGuestRing::from_raw_slice(&mut cq).unwrap())
            };
            let mut sq = unsafe {
                UnsafeCell::new(RawGuestRing::from_raw_slice(&mut sq).unwrap())
            };

            let cq = GuestRing::from_host(&mut cq)?;
            let sq = GuestRing::from_host(&mut sq)?;
            let wq =
                LocalWorkTable::with_capacity(wq, ELEMENT_QUEUE_SIZE.to_u64());

            let capacity = ELEMENT_QUEUE_SIZE.to_u64();
            let cq = {
                let queue = GuestWorkQueue::new(cq);
                LocalWorkTable::with_capacity(queue, capacity)
            };
            let sq = {
                let queue = GuestWorkQueue::new(sq);
                LocalWorkQueue::new(queue)
            };

            let command = $cmd;
            let graph_guest = unsafe { graph_host.to_guest() };
            let epipe = unsafe {
                spawn_unchecked(
                    command,
                    &mut bufs_guest,
                    &mut bufs_host,
                    &graph_guest,
                    &graph_host,
                    elements,
                    cq,
                    sq,
                    wq,
                )?
            };

            epipe.await?;
            drop((command, bufs_host, graph_host));
            Ok(())
        }
    };
}

// native (in-context) baseline (mirrors bench_native)
macro_rules! def_native_scenario {
    ($fn:ident, $name:literal, $cmd:expr) => {
        #[::wasm_direct_core::export(namespace = "scenario", name = $name)]
        async fn $fn() -> Result<()> {
            let rt = EPipeInterpreter::<usize>::try_default()?;
            let handle = rt.eval($cmd)?;
            handle.await?;
            Ok(())
        }
    };
}

// native (in-context) with a host element (mirrors bench_native_with_nop)
macro_rules! def_native_nop_scenario {
    ($fn:ident, $name:literal, $cmd:expr) => {
        #[::wasm_direct_core::export(namespace = "scenario", name = $name)]
        async fn $fn() -> Result<()> {
            let mut rt = EPipeInterpreter::<usize>::try_default()?;
            rt.register(NopBuilder::default());
            let handle = rt.eval($cmd)?;
            handle.await?;
            Ok(())
        }
    };
}

// fan-out: instantiate one configuration across every sweep chunk size
macro_rules! sweep_epipe_base {
    ($($fn:ident, $name:literal, $tok:literal);+ $(;)?) => {
        $( def_epipe_base_scenario!($fn, $name, sweep_cmd!(base $tok)); )+
    };
}
macro_rules! sweep_epipe_nop {
    ($($fn:ident, $name:literal, $tok:literal, $bytes:expr);+ $(;)?) => {
        $( def_epipe_scenario!($fn, $name, NopBuilder::default(), "nop", "", sweep_cmd!(call_before $tok), $bytes); )+
    };
}
macro_rules! sweep_epipe_grep {
    ($($fn:ident, $name:literal, $tok:literal, $bytes:expr);+ $(;)?) => {
        $( def_epipe_scenario!($fn, $name, GrepBuilder::default(), "grep", "pattern='ERROR'", sweep_cmd!(call_grep $tok), $bytes); )+
    };
}
macro_rules! sweep_native_base {
    ($($fn:ident, $name:literal, $tok:literal);+ $(;)?) => {
        $( def_native_scenario!($fn, $name, sweep_cmd!(base $tok)); )+
    };
}
macro_rules! sweep_native_nop {
    ($($fn:ident, $name:literal, $tok:literal);+ $(;)?) => {
        $( def_native_nop_scenario!($fn, $name, sweep_cmd!(host_nop $tok)); )+
    };
}

sweep_epipe_base!(
    bench_sweep_epipe_base_1mib,   "bench-sweep-epipe-base-1mib",   "1MiB";
    bench_sweep_epipe_base_512kib, "bench-sweep-epipe-base-512kib", "512KiB";
    bench_sweep_epipe_base_256kib, "bench-sweep-epipe-base-256kib", "256KiB";
    bench_sweep_epipe_base_128kib, "bench-sweep-epipe-base-128kib", "128KiB";
    bench_sweep_epipe_base_64kib,  "bench-sweep-epipe-base-64kib",  "64KiB";
    bench_sweep_epipe_base_32kib,  "bench-sweep-epipe-base-32kib",  "32KiB";
    bench_sweep_epipe_base_16kib,  "bench-sweep-epipe-base-16kib",  "16KiB";
    bench_sweep_epipe_base_8kib,   "bench-sweep-epipe-base-8kib",   "8KiB";
    bench_sweep_epipe_base_4kib,   "bench-sweep-epipe-base-4kib",   "4KiB";
    bench_sweep_epipe_base_2kib,   "bench-sweep-epipe-base-2kib",   "2KiB";
    bench_sweep_epipe_base_1kib,   "bench-sweep-epipe-base-1kib",   "1KiB";
    bench_sweep_epipe_base_512b,   "bench-sweep-epipe-base-512b",   "512B";
);

sweep_epipe_nop!(
    bench_sweep_epipe_nop_1mib,   "bench-sweep-epipe-nop-1mib",   "1MiB",   1048576;
    bench_sweep_epipe_nop_512kib, "bench-sweep-epipe-nop-512kib", "512KiB", 524288;
    bench_sweep_epipe_nop_256kib, "bench-sweep-epipe-nop-256kib", "256KiB", 262144;
    bench_sweep_epipe_nop_128kib, "bench-sweep-epipe-nop-128kib", "128KiB", 131072;
    bench_sweep_epipe_nop_64kib,  "bench-sweep-epipe-nop-64kib",  "64KiB",  65536;
    bench_sweep_epipe_nop_32kib,  "bench-sweep-epipe-nop-32kib",  "32KiB",  32768;
    bench_sweep_epipe_nop_16kib,  "bench-sweep-epipe-nop-16kib",  "16KiB",  16384;
    bench_sweep_epipe_nop_8kib,   "bench-sweep-epipe-nop-8kib",   "8KiB",   8192;
    bench_sweep_epipe_nop_4kib,   "bench-sweep-epipe-nop-4kib",   "4KiB",   4096;
    bench_sweep_epipe_nop_2kib,   "bench-sweep-epipe-nop-2kib",   "2KiB",   2048;
    bench_sweep_epipe_nop_1kib,   "bench-sweep-epipe-nop-1kib",   "1KiB",   1024;
    bench_sweep_epipe_nop_512b,   "bench-sweep-epipe-nop-512b",   "512B",   512;
);

sweep_epipe_grep!(
    bench_sweep_epipe_grep_1mib,   "bench-sweep-epipe-grep-1mib",   "1MiB",   1048576;
    bench_sweep_epipe_grep_512kib, "bench-sweep-epipe-grep-512kib", "512KiB", 524288;
    bench_sweep_epipe_grep_256kib, "bench-sweep-epipe-grep-256kib", "256KiB", 262144;
    bench_sweep_epipe_grep_128kib, "bench-sweep-epipe-grep-128kib", "128KiB", 131072;
    bench_sweep_epipe_grep_64kib,  "bench-sweep-epipe-grep-64kib",  "64KiB",  65536;
    bench_sweep_epipe_grep_32kib,  "bench-sweep-epipe-grep-32kib",  "32KiB",  32768;
    bench_sweep_epipe_grep_16kib,  "bench-sweep-epipe-grep-16kib",  "16KiB",  16384;
    bench_sweep_epipe_grep_8kib,   "bench-sweep-epipe-grep-8kib",   "8KiB",   8192;
    bench_sweep_epipe_grep_4kib,   "bench-sweep-epipe-grep-4kib",   "4KiB",   4096;
    bench_sweep_epipe_grep_2kib,   "bench-sweep-epipe-grep-2kib",   "2KiB",   2048;
    bench_sweep_epipe_grep_1kib,   "bench-sweep-epipe-grep-1kib",   "1KiB",   1024;
    bench_sweep_epipe_grep_512b,   "bench-sweep-epipe-grep-512b",   "512B",   512;
);

sweep_native_base!(
    bench_sweep_native_base_1mib,   "bench-sweep-native-base-1mib",   "1MiB";
    bench_sweep_native_base_512kib, "bench-sweep-native-base-512kib", "512KiB";
    bench_sweep_native_base_256kib, "bench-sweep-native-base-256kib", "256KiB";
    bench_sweep_native_base_128kib, "bench-sweep-native-base-128kib", "128KiB";
    bench_sweep_native_base_64kib,  "bench-sweep-native-base-64kib",  "64KiB";
    bench_sweep_native_base_32kib,  "bench-sweep-native-base-32kib",  "32KiB";
    bench_sweep_native_base_16kib,  "bench-sweep-native-base-16kib",  "16KiB";
    bench_sweep_native_base_8kib,   "bench-sweep-native-base-8kib",   "8KiB";
    bench_sweep_native_base_4kib,   "bench-sweep-native-base-4kib",   "4KiB";
    bench_sweep_native_base_2kib,   "bench-sweep-native-base-2kib",   "2KiB";
    bench_sweep_native_base_1kib,   "bench-sweep-native-base-1kib",   "1KiB";
    bench_sweep_native_base_512b,   "bench-sweep-native-base-512b",   "512B";
);

sweep_native_nop!(
    bench_sweep_native_nop_1mib,   "bench-sweep-native-nop-1mib",   "1MiB";
    bench_sweep_native_nop_512kib, "bench-sweep-native-nop-512kib", "512KiB";
    bench_sweep_native_nop_256kib, "bench-sweep-native-nop-256kib", "256KiB";
    bench_sweep_native_nop_128kib, "bench-sweep-native-nop-128kib", "128KiB";
    bench_sweep_native_nop_64kib,  "bench-sweep-native-nop-64kib",  "64KiB";
    bench_sweep_native_nop_32kib,  "bench-sweep-native-nop-32kib",  "32KiB";
    bench_sweep_native_nop_16kib,  "bench-sweep-native-nop-16kib",  "16KiB";
    bench_sweep_native_nop_8kib,   "bench-sweep-native-nop-8kib",   "8KiB";
    bench_sweep_native_nop_4kib,   "bench-sweep-native-nop-4kib",   "4KiB";
    bench_sweep_native_nop_2kib,   "bench-sweep-native-nop-2kib",   "2KiB";
    bench_sweep_native_nop_1kib,   "bench-sweep-native-nop-1kib",   "1KiB";
    bench_sweep_native_nop_512b,   "bench-sweep-native-nop-512b",   "512B";
);

// ---------------------------------------------------------------------------
// Workload-generalisation variants (BGL: BlueGene/L supercomputer log, loghub).
// Additive: mirrors the Thunderbird scenarios via the same macros, BGL.log
// path, no `expect=`. 1 MiB chunk. Tests whether the grep tax (R3) and the
// data-path tax removal (R2) generalise to a second, structurally similar real
// log.
// ---------------------------------------------------------------------------
def_epipe_scenario!(
    bench_epipe_with_nop_bgl,
    "bench-epipe-with-nop-bgl",
    NopBuilder::default(),
    "nop",
    "",
    "filesrc path=/opt/datasets/BGL.log chunk-size=1MiB size=1GiB ! call id=0 ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum",
    1048576
);
def_epipe_scenario!(
    bench_epipe_with_grep_bgl,
    "bench-epipe-with-grep-bgl",
    GrepBuilder::default(),
    "grep",
    "pattern='ERROR'",
    "filesrc path=/opt/datasets/BGL.log chunk-size=1MiB size=1GiB ! call id=0 ! interpolate sep='\n' ! sha256sum",
    1048576
);
def_native_nop_scenario!(
    bench_native_with_nop_bgl,
    "bench-native-with-nop-bgl",
    "filesrc path=/opt/datasets/BGL.log chunk-size=1MiB size=1GiB ! grep pattern='ERROR' ! nop ! interpolate sep='\n' ! sha256sum"
);
def_epipe_base_scenario!(
    bench_epipe_base_bgl,
    "bench-epipe-base-bgl",
    "filesrc path=/opt/datasets/BGL.log chunk-size=1MiB size=1GiB ! grep pattern='ERROR' ! interpolate sep='\n' ! sha256sum"
);

// Clean-ASCII BGL slice (lines before the embedded binary memory-dump region).
def_epipe_scenario!(
    bench_epipe_with_nop_bglc,
    "bench-epipe-with-nop-bglc",
    NopBuilder::default(),
    "nop",
    "",
    "filesrc path=/opt/datasets/BGL_clean.log chunk-size=1MiB size=1GiB ! call id=0 ! grep pattern='exited abnormally' ! interpolate sep='\n' ! sha256sum",
    1048576
);
def_epipe_scenario!(
    bench_epipe_with_grep_bglc,
    "bench-epipe-with-grep-bglc",
    GrepBuilder::default(),
    "grep",
    "pattern='exited abnormally'",
    "filesrc path=/opt/datasets/BGL_clean.log chunk-size=1MiB size=1GiB ! call id=0 ! interpolate sep='\n' ! sha256sum",
    1048576
);
def_native_nop_scenario!(
    bench_native_with_nop_bglc,
    "bench-native-with-nop-bglc",
    "filesrc path=/opt/datasets/BGL_clean.log chunk-size=1MiB size=1GiB ! grep pattern='exited abnormally' ! nop ! interpolate sep='\n' ! sha256sum"
);
def_epipe_base_scenario!(
    bench_epipe_base_bglc,
    "bench-epipe-base-bglc",
    "filesrc path=/opt/datasets/BGL_clean.log chunk-size=1MiB size=1GiB ! grep pattern='exited abnormally' ! interpolate sep='\n' ! sha256sum"
);
