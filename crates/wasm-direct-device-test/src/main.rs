use std::{task::Poll, time::Instant};

use clap::Parser;
use rand::{Rng, RngExt};
use wasm_direct_core::{
    buf::{BufMut, DMABuf},
    futures::StreamExt,
    main,
    page::PAGE_SIZE,
    primitive::{BigPrimitive, Primitive, ShortPrimitive, U64Primitive},
    result::Result,
    sys::{
        bus::pci::{PciBusAddr, PciDevice},
        device::nvme,
    },
};

use crate::consts::BATCH_SIZES;

mod consts;

/// The command line of the NVMe device bench.
#[derive(Clone, Debug, Parser)]
struct Args {
    /// Seconds each bench case runs.
    #[arg(long, default_value_t = 1)]
    duration_sec: u64,

    /// The PCI address of the NVMe controller.
    pci_addr: PciBusAddr,

    /// The namespace the bench reads and writes.
    #[arg(long, default_value_t = 1)]
    nsid: u32,

    /// The depth of every queue pair the bench creates.
    #[arg(long, default_value_t = 1024)]
    queue_size: u16,
}

#[main]
async fn main() -> Result<()> {
    let Args {
        duration_sec,
        pci_addr,
        nsid,
        queue_size,
    } = Args::parse();

    let device = PciDevice::open(pci_addr).await.unwrap();
    let device = nvme::NvmeDevice::init(device).await.unwrap();
    ::wasm_direct_core::tracing::info!("NvmeDevice::init");

    // Identify the controller
    let identity = device.identify().await.unwrap();
    ::wasm_direct_core::tracing::info!("NvmeDevice::{identity:#?}");

    // Create a queue pair
    let mut queue = device.create_queue(queue_size).await.unwrap();
    queue.alloc_namespace(nsid).await.unwrap();
    ::wasm_direct_core::tracing::info!("NvmeQueue::alloc_namespace");

    // Create a DMA buffer
    let buf = DMABuf::anonymous(PAGE_SIZE)?;
    let mut buf = device.attach_dma_buffer(buf).await.unwrap();

    // Fill
    let src = b"hello world!";
    buf.as_mut_slice()[..src.len()].write_copy_of_slice(src);

    // Write
    queue.write(0, 1, 0, 1, &mut buf).await.unwrap();
    ::wasm_direct_core::tracing::info!("NvmeDevice::write");

    // Read
    //
    // `write` names the `Mmap`-backed buffer and `read` names the erased one,
    // so `into_dyn` hands the same mapping on, forgetting only which backing
    // holds it. It copies nothing and leaves the physical address the
    // controller holds where it stands.
    let mut buf = buf.into_dyn();
    let block = queue.read(0, 1, 0, 1, &mut buf).await.unwrap();
    assert_eq!(&block[..src.len()], src);
    ::wasm_direct_core::tracing::info!("NvmeDevice::read");

    // Close
    drop(buf);
    queue.delete().await;
    drop(queue);
    ::wasm_direct_core::tracing::info!("NvmeQueue::drop");

    // Benchmark
    let bench = async |name, opcode, batch_size: u16| -> Result<()> {
        // Bound the batch size
        assert!(
            batch_size < queue_size,
            "batch size must be less than queue size",
        );
        let queue_mask = batch_size - 1;
        let batch_size = batch_size.to_usize();

        // Fetch the namespace
        let ns = device.namespace(nsid).await.unwrap();
        let total_blocks = ns.namespace_size();

        // Configure
        let bytes = PAGE_SIZE;
        let block_size = ns.block_size().to_usize();
        let blocks_per_op = (bytes / block_size).max(1);
        let nlb = u16::try_from(blocks_per_op)
            .expect("blocks per operation fit one command");
        let duration = ::core::time::Duration::from_secs(duration_sec);

        // Create a queue pair
        let mut queue = device.create_queue(queue_size).await.unwrap();
        queue.alloc_namespace(nsid).await.unwrap();

        // Create a DMA buffer
        let buf = DMABuf::anonymous(batch_size * bytes)?;
        let mut buf = device.attach_dma_buffer(buf).await.unwrap();

        // Fill the buffer with random data
        // SAFETY: `fill_bytes` writes every byte of the slice before any read.
        let mut rng = ::rand::rng();
        rng.fill_bytes(unsafe { buf.as_mut_slice().assume_init_mut() });

        // Select a LBA
        let mut select_lba = {
            let blocks_per_op = blocks_per_op.to_u64();
            let total_blocks = total_blocks / blocks_per_op;
            move || blocks_per_op * rng.random_range(0..total_blocks)
        };

        let begin = Instant::now();
        let mut total_ops = 0;
        {
            let mut running_ops = 0;
            while begin.elapsed() < duration {
                // Handle CQ
                while let Poll::Ready(entry) = queue.peek().try_poll() {
                    entry.value.handle_error().unwrap();
                    running_ops -= 1;
                    total_ops += 1;
                }
                if running_ops == batch_size {
                    queue.peek().await.value.handle_error().unwrap();
                    running_ops -= 1;
                    total_ops += 1;
                }

                // Handle SQ
                // SAFETY: `index` stays under `batch_size`, so the address
                // lies inside the attached buffer, and the queue holds fewer
                // than `queue_size` running commands.
                unsafe {
                    let cid = 0;
                    let lba = select_lba();

                    let index = if queue_mask != 0 {
                        (queue.sq_tail() & queue_mask).to_usize()
                    } else {
                        0
                    };
                    let addr = buf.phy_addr().byte_add(index * bytes);
                    queue.request_io_unchecked(
                        opcode, cid, nsid, lba, nlb, addr,
                    );
                    queue.submit();
                    running_ops += 1;
                }
            }

            // Handle remaining CQs
            if running_ops != 0 {
                queue
                    .peek()
                    .take(running_ops)
                    .for_each(async |cqe| {
                        cqe.value.handle_error().unwrap();
                    })
                    .await;
                total_ops += u64::from_usize(running_ops);
            }
        }

        // Show the summary
        let elapsed = begin.elapsed();
        let iops = total_ops.to_f64_rounded() / elapsed.as_secs_f64();
        ::wasm_direct_core::tracing::info!(
            "[Bench] Op: {name:5} | Batch Size: {batch_size:3} | Elapsed: \
             {elapsed:.06?} | IOPS = {iops:8.0}"
        );

        // Close
        queue.delete().await;
        Ok(())
    };

    for (name, opcode) in [
        ("read", nvme::squeue::NvmeCommandOpcode::Read),
        ("write", nvme::squeue::NvmeCommandOpcode::Write),
    ] {
        for batch_size in BATCH_SIZES {
            bench(name, opcode, batch_size).await.unwrap();
        }
    }

    // Uninit
    assert!(
        !device.controller_status().CFS(),
        "A fatal error occurred while using the NVMe controller",
    );
    drop(device);
    ::wasm_direct_core::tracing::info!("NvmeDevice::uninit");
    Ok(())
}
