#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(ptr_metadata)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

use alloc::{boxed::Box, format, string::String};
use core::{cell::UnsafeCell, ptr};

use byte_unit::Byte;
use serde::Deserialize;
use wasm_direct_core::{
    buf::{Buf, BufDyn, DMABuf},
    debug::DebugCounter,
    default::TryDefault,
    epipe::{
        EPipeBuf, EPipeBufQueue, EPipeEntry, EPipeInterpreter, ElementResult,
        ElementState, LazyGraph, LazyNode, StaticElement, spawn_unchecked,
        static_element,
    },
    future::requeue,
    primitive::U64Primitive,
    result::Result,
    ring::{GuestRing, RawGuestRing},
    sys::device::nvme,
    work_queue::{
        FIFOWorkQueue, GuestWorkQueue, LocalWorkQueue, LocalWorkTable,
    },
    zerocopy::{FromBytes, IntoBytes},
};

// define a pipeline
const BUFFER_CHUNK_SIZE: usize = 1048576; // 1MiB
const BUFFER_QUEUE_SIZE: usize = 32;
const ELEMENT_QUEUE_SIZE: usize = (8 * 3_usize).next_power_of_two();
const ELEMENT_QUEUE_BUFFER_SIZE: usize =
    ELEMENT_QUEUE_SIZE * size_of::<EPipeEntry>();

fn build_command(buf: &DMABuf) -> String {
    let base = buf.as_ptr().expose_provenance();
    let len = buf.len();
    format!(
        "call id=0 ! nvmecmd pci-addr=\"0000:ca:00.0\" base={base} len={len} ! call id=1"
    )
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct NvmeTestSrcTemplate {}

#[static_element]
struct NvmeTestSrc {
    counter: DebugCounter,
    fused: bool,
}

impl StaticElement for NvmeTestSrc {
    type Template = NvmeTestSrcTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 0;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {} = template;

        // get sources
        let [] = srcs;

        // get sinks
        let [_sink] = sinks;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/nvme-test-src").await,
            fused: false,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref mut counter,
            ref mut fused,
        } = self;

        // enter
        #[cfg(feature = "tracing")]
        ::tracing::debug!("nvmetestsrc");

        // get sources
        let [] = srcs;

        // get sinks
        let [sink] = sinks;

        // fuse
        if *fused {
            return Ok(ElementResult::Fuse);
        }

        // get a chunk
        let mut chunk = sink.alloc().await;

        // create a submission entry
        // FIXME: offset 상수 정의 (0x100000000)
        let addr = 0x2A000;
        wasm_direct_core::print::dbg!(addr);
        let cid = 0;
        let nsid = 1;
        let lba: u64 = 0;
        let nlb: u16 = 8;
        let sqe = nvme::squeue::Entry {
            opcode: nvme::squeue::NvmeCommandOpcode::Read,
            cid,
            nsid,
            dptr: addr.to_u64(),
            cdw10: lba as u32, // Starting LBA (SLBA); 31:00
            cdw11: (lba >> 32) as u32, // Starting LBA (SLBA); 63:32
            cdw12: {
                let lr = 0b0 << 31; // Limited Retry (LR)
                let fua = 0b0 << 30; // Force Unit Access (FUA)
                let prinfo = 0x0 << 26; // Protection Information Field (PRINFO)
                let nlb = u32::from(nlb.strict_sub(1)); // Number of Logical Blocks (NLB)
                lr | fua | prinfo | nlb
            },
            cdw13: {
                #[allow(clippy::let_and_return, clippy::unusual_byte_groupings)]
                let dsm = 0b_00_00_0000; // Dataset Management (DSM)
                dsm
            },
            cdw14: {
                #[allow(clippy::let_and_return)]
                let eilbrt = 0x00000000; // Expected Initial Logical Block Reference Tag (EILBRT)
                eilbrt
            },
            cdw15: {
                let elbatm = 0x0000 << 16; // Expected Logical Block Application Tag Mask (ELBATM)
                let elbat = 0x0000; // Expected Logical Block Application Tag (ELBAT)
                elbatm | elbat
            },
            ..Default::default()
        };

        // write
        for _ in 0..1000 {
            chunk.extend_from_slice(sqe.as_bytes())?;
        }

        // fuse
        *fused = true;

        // requeue
        requeue().await;

        // return
        Ok(ElementResult::Ready(chunk.freeze()))
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct NvmeTestSinkTemplate {
    addr: Byte,
    len: Byte,
}

#[static_element]
struct NvmeTestSink {
    counter: DebugCounter,
    buf: *const [u8],
}

impl StaticElement for NvmeTestSink {
    type Template = NvmeTestSinkTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 1;

    #[inline]
    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template { addr, len } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // get a DMA buffer
        let buf = {
            let data: *const u8 =
                ptr::with_exposed_provenance(addr.as_u64() as usize);
            let len = len.as_u64() as usize;
            ptr::from_raw_parts(data, len)
        };

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/nvme-test-sink").await,
            buf,
        })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self {
            ref mut counter,
            buf,
        } = self;

        // enter
        #[cfg(feature = "tracing")]
        ::tracing::debug!("nvmetestsink");

        // get sources
        let [src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // fuse
        let src = match src {
            Some(chunk) => chunk,
            None => return Ok(ElementResult::Fuse),
        };

        // convert
        let cqes = <[nvme::cqueue::Entry]>::ref_from_bytes(src.as_slice())
            .expect("invalid nvme completion entries");

        // handle entries
        for cqe in cqes {
            // wasm_direct_core::print::dbg!(cqe);
        }
        // wasm_direct_core::print::dbg!(str::from_utf8(unsafe {
        //     buf.as_ref_unchecked()
        // })?);

        // done
        Ok(ElementResult::Ready(src))
    }
}

#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-epipe-with-nvme-cmd"
)]
async fn bench_epipe_with_nvme_cmd() -> Result<()> {
    // create a DMA buffer
    let buf: DMABuf = cfg_select! {
        target_family = "wasm" => {{
            let capacity = 4096;
            let layout = ::core::alloc::Layout::from_size_align(capacity, capacity)?;
            DMABuf::new_heap(layout).into_dyn()
        }},
        _ => {{
            let capacity = 4096;
            DMABuf::anonymous(capacity)?.into_dyn()
        }},
    };

    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(NvmeTestSrcBuilder::default());
    interpreter.register(NvmeTestSinkBuilder::default());

    // build guest elements
    let mut state = ElementState::default();
    let buf_id =
        state.create_buffer_pool(BUFFER_CHUNK_SIZE, BUFFER_QUEUE_SIZE)?;
    let args = format!(
        "addr={addr} len={len}",
        addr = buf.as_ptr().expose_provenance(),
        len = buf.len(),
    );
    let elements = [
        interpreter.build_node("nvmetestsrc", &args, &mut state)?,
        interpreter.build_node("nvmetestsink", &args, &mut state)?,
    ];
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
        srcs: &[],
        sinks: &[buf_id],
    })?;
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
    let command = build_command(&buf);
    let graph_guest = unsafe { graph_host.to_guest() };
    let epipe = unsafe {
        spawn_unchecked(
            &command,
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
    drop((buf, bufs_host, command, graph_host));
    Ok(())
}
