extern crate alloc;

use alloc::boxed::Box;
use core::any::Any;

use byte_unit::Byte;
use itertools::Itertools;
use serde::Deserialize;

use crate::{
    alloc::{SlabDMABuf, get_capacity_for_slab_alloc},
    atomic::AccessMode,
    buf::{Buf, BufDyn, DMABuf},
    debug::DebugCounter,
    error::{bail, error},
    future::requeue,
    page,
    primitive::{BigPrimitive, Primitive, ShortPrimitive, U64Primitive},
    result::Result,
    sys::{
        bus::pci::{PciBusAddr, PciDevice},
        device::nvme::{self, squeue::NvmeCommandOpcode},
    },
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementContext, ElementResult, StaticElement,
    static_element,
};

#[inline]
const fn default_chunk_size() -> Byte {
    Byte::from_u64(page::PAGE_SIZE.to_u64())
}

#[inline]
const fn default_namespace() -> u32 {
    1
}

#[inline]
const fn default_queue_size() -> Byte {
    Byte::from_u64(1024)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct NvmeSrcTemplate {
    pub pci_addr: PciBusAddr,

    #[serde(default = "default_chunk_size")]
    pub chunk_size: Byte,

    #[serde(default = "default_queue_size")]
    pub queue_size: Byte,

    #[serde(default)]
    pub count: Option<Byte>,

    #[serde(default = "default_namespace")]
    pub namespace: u32,
}

#[static_element(crate_name = "crate")]
pub struct NvmeSrc {
    counter: DebugCounter,
    buf: SlabDMABuf<Box<dyn Any>, { AccessMode::AtomicAcqRel }>,
    queue: nvme::NvmeQueue<PciDevice>,
    namespace: nvme::NvmeNamespace,
    namespace_id: u32,
    offset: u64,
    count: Option<u64>,
    fused: bool,
}

impl StaticElement for NvmeSrc {
    type Template = NvmeSrcTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 0;

    #[inline]
    fn link_sinks<U>(
        template: &Self::Template,
        ctx: &mut ElementContext<U>,
    ) -> Result<[EPipeBufQueue; Self::NUM_SINKS]>
    where
        U: BigPrimitive,
    {
        let &Self::Template {
            pci_addr: _,
            chunk_size,
            queue_size,
            count: _,
            namespace: _,
        } = template;

        // use existing buffers ahead
        if let Some(bufs) = ctx.get_buffer_pools_array() {
            return Ok(bufs);
        }

        // create a DMA buffer
        let chunk_size = chunk_size.as_u64().to_usize();
        let queue_size =
            queue_size.max(default_queue_size()).as_u64().to_usize();
        let buf_size = get_capacity_for_slab_alloc(chunk_size, queue_size)
            .ok_or_else(|| error!(InvalidInput, "too large chunk size"))?;
        let buf = DMABuf::anonymous(buf_size)?;
        Ok([ctx.register_buffer_pool(chunk_size, buf)?])
    }

    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {
            pci_addr,
            chunk_size: _,
            queue_size,
            count,
            namespace: nsid,
        } = template;

        // get sources
        let [] = srcs;

        // get sinks
        let [sink] = sinks;

        // parse
        let queue_size = queue_size.max(default_queue_size()).as_u64();
        let Some(queue_size) = queue_size.try_to_u16() else {
            bail!(
                InvalidInput,
                "queue size beyond an NVMe queue: {queue_size}"
            )
        };

        let device = PciDevice::open(pci_addr).await?;
        let device = nvme::NvmeDevice::init(device).await?;
        #[cfg(feature = "tracing")]
        ::tracing::info!("[OK] NvmeDevice::init");

        // identify the controller
        #[cfg(feature = "tracing")]
        ::tracing::info!("[Ok] NVMeDevice::{:#?}", device.identify().await?);

        // create a queue pair
        let mut queue = device.create_queue(queue_size).await?;
        let namespace = queue.alloc_namespace(nsid).await?.clone();
        #[cfg(feature = "tracing")]
        ::tracing::info!("[OK] NvmeDevice::identify: {namespace:?}");

        // link a buffer
        let buf = sink.to_dma_buf();
        let buf = device.attach_dma_buffer(buf).await?;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/nvmesrc").await,
            buf,
            queue,
            namespace,
            namespace_id: nsid,
            offset: 0,
            count: count.map(|count| count.as_u64()),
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
            ref buf,
            ref mut queue,
            ref namespace,
            namespace_id: nsid,
            ref mut offset,
            ref mut count,
            ref mut fused,
        } = self;

        // get sources
        let [] = srcs;

        // get sinks
        let [sink] = sinks;

        // fuse
        if *fused {
            queue.delete().await;
            counter.print().await;
            return Ok(ElementResult::Fuse);
        }

        // get a chunk
        let mut chunk = sink.alloc().await;

        // read a chunk
        let opcode = NvmeCommandOpcode::Read;
        let cid = 0;
        let blocks = chunk.capacity().to_u64() / namespace.block_size;
        let Some(nlb) = blocks.try_to_u16() else {
            bail!(
                InvalidInput,
                "a chunk spans more blocks than one command names: {blocks}"
            )
        };
        let lba = *offset;
        unsafe {
            let offset = chunk.index().to_usize() * chunk.capacity();
            let addr = buf.phy_addr().byte_add(offset);
            counter
                .with(|| {
                    queue.submit_io_unchecked(opcode, cid, nsid, lba, nlb, addr)
                })
                .await?;
            chunk.set_len(nlb.to_usize() * namespace.block_size.to_usize());
        }

        // step
        *offset = offset.wrapping_add(nlb.to_u64());
        if let Some(count) = count {
            *count -= 1;
            // fuse
            if *count == 0 {
                *fused = true;
            }
        }

        // clamp
        if let Some((index, _)) =
            chunk.as_slice().iter().find_position(|&&b| b == 0)
        {
            // SAFETY: caught an `\0`
            unsafe { chunk.set_len(index) }

            // fuse
            *fused = true;
        }

        // yield
        requeue().await;
        Ok(ElementResult::Ready(chunk.freeze()))
    }
}
