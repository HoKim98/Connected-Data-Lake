use core::{mem, task::Poll};

use byte_unit::Byte;
use serde::Deserialize;
use zerocopy::{FromBytes, IntoBytes};

use crate::{
    buf::{Buf, BufDyn, DMABuf},
    debug::DebugCounter,
    dylib::abi::GuestSlice,
    error::bail,
    future::requeue,
    primitive::Primitive,
    result::Result,
    sys::{
        bus::pci::{PciBusAddr, PciDevice},
        device::nvme,
    },
};

use super::super::{
    EPipeBuf, EPipeBufQueue, ElementResult, StaticElement, static_element,
};

#[inline]
const fn default_queue_size() -> Byte {
    Byte::from_u64(1024)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct NvmeCmdTemplate {
    #[serde(flatten)]
    pub buf: GuestSlice<mem::MaybeUninit<u8>>,

    pub pci_addr: PciBusAddr,

    #[serde(default = "default_queue_size")]
    pub queue_size: Byte,
}

#[static_element(crate_name = "crate")]
pub struct NvmeCmd {
    counter: DebugCounter,
    queue: Option<nvme::NvmeQueue<PciDevice>>,
    capacity: u16,
    filled: u16,
    fused: bool,
}

impl StaticElement for NvmeCmd {
    type Template = NvmeCmdTemplate;

    const NUM_SINKS: usize = 1;
    const NUM_SRCS: usize = 1;

    async fn init(
        template: &Self::Template,
        srcs: &[EPipeBufQueue; Self::NUM_SRCS],
        sinks: &[EPipeBufQueue; Self::NUM_SINKS],
    ) -> Result<Self> {
        let &Self::Template {
            buf,
            pci_addr,
            queue_size,
        } = template;

        // get sources
        let [_src] = srcs;

        // get sinks
        let [_sink] = sinks;

        // parse arguments
        let queue_size = queue_size
            .max(default_queue_size())
            .as_u64()
            .next_power_of_two();
        let Some(queue_size) = queue_size.try_to_u16() else {
            bail!(
                InvalidInput,
                "queue size beyond an NVMe queue: {queue_size}"
            )
        };

        // open a device
        let device = PciDevice::open(pci_addr).await?;
        let device = nvme::NvmeDevice::init(device).await?;

        // create a queue pair
        let queue = device.create_queue(queue_size).await?;

        // link a DMA buffer
        let buf = DMABuf::from_raw(buf);
        device.attach_dma_buffer(buf).await?;

        // done
        Ok(Self {
            counter: DebugCounter::new("epipe/nvmecmd").await,
            queue: Some(queue),
            capacity: queue_size,
            filled: 0,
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
            ref mut queue,
            capacity,
            ref mut filled,
            ref mut fused,
        } = self;

        // get sources
        let [sqe] = srcs;

        // get sinks
        let [sink] = sinks;

        // will fuse
        *fused |= sqe.is_none() && *filled == 0;

        // fuse
        if *fused {
            if let Some(mut queue) = queue.take() {
                queue.delete().await;
                counter.print().await;
            }
            return Ok(ElementResult::Fuse);
        }
        let queue = match queue.as_mut() {
            Some(queue) => queue,
            None => return Ok(ElementResult::Fuse),
        };

        // dequeue
        let result = if *filled > 0 {
            // create an empty chunk
            let mut chunk = sink.alloc().await;

            // wait
            if *filled == capacity {
                let cqe = queue.peek().await;
                cqe.value.handle_error()?;
                chunk.extend_from_slice(cqe.value.as_bytes())?;
                *filled -= 1;
            }

            // peek
            while chunk.available() >= size_of::<nvme::cqueue::Entry>()
                && let Poll::Ready(cqe) = queue.peek().try_poll()
            {
                cqe.value.handle_error()?;
                chunk.extend_from_slice(cqe.value.as_bytes())?;
                *filled -= 1;
            }

            // wrap
            if chunk.is_empty() {
                ElementResult::Consumed
            } else {
                ElementResult::Ready(chunk.freeze())
            }
        } else {
            ElementResult::Consumed
        };

        // enqueue
        if let Some(chunk) = sqe {
            let source = chunk.as_slice();
            let entries = match <[nvme::squeue::Entry]>::ref_from_bytes(source)
            {
                Ok(entries) => entries,
                Err(error) => {
                    bail!(Other, "invalid buffer memory layout: {error}")
                }
            };

            // enqueue
            for &entry in entries {
                // validate capacity
                if *filled == capacity {
                    bail!(Other, "too many NVMe commands")
                }

                // SAFETY: the queue must not be full
                unsafe { queue.push(entry) };
                *filled += 1;
            }

            // submit
            if !entries.is_empty() {
                queue.submit()
            }
        }

        // busy-poll
        requeue().await;

        // yield
        Ok(result)
    }
}
