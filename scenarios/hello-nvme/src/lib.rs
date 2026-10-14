//! NVMe read commands through an epipe between two guest elements.
#![expect(
    incomplete_features,
    reason = "`generic_const_exprs` carries the compiler's unfinished mark; \
the element arrays of the epipe elements use it"
)]
#![feature(const_default)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(generic_const_exprs)]
#![feature(ptr_metadata)]
#![feature(type_alias_impl_trait)]
#![no_std]

extern crate alloc;

mod consts;

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{cell::UnsafeCell, ptr};

use byte_unit::Byte;
use serde::Deserialize;
use spin::Once;
use wasm_direct_core::{
    buf::{Buf, BufDyn, DMABuf},
    builtins,
    epipe::{
        EPipeBuf, EPipeBufQueue, EPipeInterpreter, ElementResult, ElementState,
        LazyGraph, LazyNode, StaticElement, spawn_unchecked, static_element,
    },
    error::{ErrorKind, bail},
    fd::AsRawFd,
    future::requeue,
    primitive::{SplitPrimitive, U64Primitive},
    print::STDIN,
    result::Result,
    ring::{GuestRing, RawGuestRing},
    sys::device::nvme,
    work_queue::{
        FIFOWorkQueue, GuestWorkQueue, LocalWorkQueue, LocalWorkTable,
    },
    zerocopy::{FromBytes, IntoBytes},
};

use crate::consts::{
    BUFFER_CHUNK_SIZE, BUFFER_QUEUE_SIZE, CONTROLLER_CHUNK, DMA_BUFFER_SIZE,
    ELEMENT_QUEUE_BUFFER_SIZE, ELEMENT_QUEUE_SIZE, NVME_READ_ADDRESS,
};

/// The PCI address of the NVMe controller this instance drives.
static CONTROLLER: Once<String> = Once::new();

/// The PCI address of the NVMe controller the scenario drives: the next
/// line of standard input, read at the first call of each instance, so every
/// instance a run loads takes a line of its own (`yes <address>` feeds all
/// of them).
async fn controller() -> Result<&'static str> {
    if let Some(address) = CONTROLLER.get() {
        return Ok(address);
    }
    let mut bytes = Vec::new();
    while bytes.last() != Some(&b'\n')
        && builtins::pipe::read(
            STDIN.as_raw_fd(),
            &mut bytes,
            CONTROLLER_CHUNK,
            false,
        )
        .await?
            > 0
    {}
    let text = String::from_utf8(bytes).map_err(|_| ErrorKind::InvalidInput)?;
    let address = text.trim();
    if address.is_empty() {
        bail!(
            InvalidInput,
            "standard input names the PCI address of the NVMe controller"
        );
    }
    Ok(CONTROLLER.call_once(|| String::from(address)))
}

/// The pipeline that runs the submission entries of `buf` on the NVMe
/// controller at `address` between the two guest elements.
fn build_command(buf: &DMABuf, address: &str) -> String {
    let base = buf.as_ptr().expose_provenance();
    let len = buf.len();
    format!(
        "call id=0 ! nvmecmd pci-addr=\"{address}\" base={base} len={len} ! call id=1"
    )
}

/// The arguments of [`NvmeReadSrc`].
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct NvmeReadSrcTemplate {}

/// A source that emits one chunk of NVMe read submission entries.
#[static_element]
struct NvmeReadSrc {
    /// Whether the chunk stands emitted.
    fused: bool,
}

impl StaticElement for NvmeReadSrc {
    type Template = NvmeReadSrcTemplate;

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
        Ok(Self { fused: false })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self { ref mut fused } = self;

        // enter
        ::wasm_direct_core::tracing::debug!("nvmereadsrc");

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
        ::wasm_direct_core::tracing::debug!(
            addr = NVME_READ_ADDRESS,
            "nvme read submission",
        );
        let cid = 0;
        let nsid = 1;
        let lba: u64 = 0;
        let nlb: u16 = 8;
        let sqe = nvme::squeue::Entry {
            opcode: nvme::squeue::NvmeCommandOpcode::Read,
            cid,
            nsid,
            dptr: NVME_READ_ADDRESS,
            cdw10: lba.low_half(), // Starting LBA (SLBA); 31:00
            cdw11: lba.high_half(), // Starting LBA (SLBA); 63:32
            cdw12: {
                let lr = 0b0 << 31; // Limited Retry (LR)
                let fua = 0b0 << 30; // Force Unit Access (FUA)
                let prinfo = 0x0 << 26; // Protection Information Field (PRINFO)
                let nlb = u32::from(nlb.strict_sub(1)); // Number of Logical Blocks (NLB)
                lr | fua | prinfo | nlb
            },
            cdw13: 0, // Dataset Management (DSM)
            cdw14: 0, // Expected Initial Logical Block Reference Tag (EILBRT)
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

/// The arguments of [`NvmeReadSink`].
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct NvmeReadSinkTemplate {
    /// The address of the DMA buffer.
    addr: Byte,
    /// The length of the DMA buffer.
    len: Byte,
}

/// A sink that takes the NVMe completion entries of each chunk.
#[static_element]
struct NvmeReadSink {
    /// The DMA buffer the read commands fill.
    buf: *const [u8],
}

impl StaticElement for NvmeReadSink {
    type Template = NvmeReadSinkTemplate;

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
            let addr = usize::try_from(addr.as_u64())
                .map_err(|_| ErrorKind::InvalidInput)?;
            let len = usize::try_from(len.as_u64())
                .map_err(|_| ErrorKind::InvalidInput)?;
            let data: *const u8 = ptr::with_exposed_provenance(addr);
            ptr::from_raw_parts(data, len)
        };

        // done
        Ok(Self { buf })
    }

    async fn call(
        &mut self,
        srcs: [Option<EPipeBuf>; Self::NUM_SRCS],
        sinks: &mut [EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<ElementResult> {
        let &mut Self { buf } = self;

        // enter
        ::wasm_direct_core::tracing::debug!("nvmereadsink");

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
            .expect("the chunk holds whole NVMe completion entries");

        // report
        ::wasm_direct_core::tracing::debug!(
            completions = cqes.len(),
            len = buf.len(),
            "nvme read completions",
        );

        // done
        Ok(ElementResult::Ready(src))
    }
}

/// Runs NVMe read commands through an epipe between two guest elements.
#[::wasm_direct_core::export(
    namespace = "scenario",
    name = "bench-epipe-with-nvme-cmd"
)]
async fn bench_epipe_with_nvme_cmd() -> Result<()> {
    // find the controller
    let address = controller().await?;

    // create a DMA buffer
    let buf: DMABuf = cfg_select! {
        not(all(feature = "std", unix)) => {
            DMABuf::new_heap(::core::alloc::Layout::from_size_align(
                DMA_BUFFER_SIZE,
                DMA_BUFFER_SIZE,
            )?)
            .into_dyn()
        }
        _ => DMABuf::anonymous(DMA_BUFFER_SIZE)?.into_dyn(),
    };

    // create an interpreter
    let mut interpreter = EPipeInterpreter::try_empty()?;

    // register element builders
    interpreter.register(NvmeReadSrcBuilder::default());
    interpreter.register(NvmeReadSinkBuilder::default());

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
        interpreter.build_node("nvmereadsrc", &args, &mut state)?,
        interpreter.build_node("nvmereadsink", &args, &mut state)?,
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
    let wq = LocalWorkTable::with_capacity(wq, capacity);

    // spawn
    let command = build_command(&buf, address);
    // SAFETY: the host graph outlives the guest graph
    let graph_guest = unsafe { graph_host.to_guest() };
    // SAFETY: the buffers, graphs and queues outlive the epipe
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
