//! Measures one NVMe namespace through the wasm-direct-core NVMe driver:
//! one block write and read, then the IOPS of random page reads and writes
//! at every batch size the queue pair holds.

mod consts;

use std::{
    task::Poll,
    time::{Duration, Instant},
};

use clap::Parser;
use rand::{Rng, RngExt};
use wasm_direct_core::{
    RuntimeBuilder,
    buf::{BufMut, DMABuf},
    error::{ErrorKind, bail},
    page::PAGE_SIZE,
    primitive::{BigPrimitive, Primitive, ShortPrimitive, U64Primitive},
    result::Result,
    sys::{
        bus::pci::{PciBusAddr, PciDevice},
        device::nvme,
    },
};

use crate::consts::{
    BATCH_SIZES, DEFAULT_DURATION_SEC, DEFAULT_NSID, DEFAULT_QUEUE_SIZE,
    GREETING,
};

/// The command line of the NVMe device bench.
#[derive(Debug, Parser)]
struct Args {
    /// The device and the bench cases.
    #[command(flatten)]
    settings: Settings,

    /// Log level and export of every event the bench records.
    #[command(flatten)]
    runtime: RuntimeBuilder,
}

/// The device and the bench cases.
#[derive(Debug, clap::Args)]
struct Settings {
    /// Seconds each bench case runs.
    #[arg(long, default_value_t = DEFAULT_DURATION_SEC)]
    duration_sec: u64,

    /// The PCI address of the NVMe controller.
    pci_addr: PciBusAddr,

    /// The namespace the bench reads and writes.
    #[arg(long, default_value_t = DEFAULT_NSID)]
    nsid: u32,

    /// The depth of every queue pair the bench creates.
    #[arg(long, default_value_t = DEFAULT_QUEUE_SIZE)]
    queue_size: u16,
}

/// Runs the bench on the runtime the command line builds, the runtime
/// that also routes every event to the terminal.
fn main() -> Result<()> {
    let Args { settings, runtime } = Args::parse();
    runtime.try_block_on(run(settings))
}

/// Writes and reads one block, then runs every bench case.
async fn run(
    Settings {
        duration_sec,
        pci_addr,
        nsid,
        queue_size,
    }: Settings,
) -> Result<()> {
    let device = PciDevice::open(pci_addr).await?;
    let device = nvme::NvmeDevice::init(device).await?;
    ::wasm_direct_core::tracing::info!("NvmeDevice::init");

    // Identify the controller
    let identity = device.identify().await?;
    ::wasm_direct_core::tracing::info!("NvmeDevice::{identity:#?}");

    // Create a queue pair on the namespace
    let open_queue = async || -> Result<_> {
        let mut queue = device.create_queue(queue_size).await?;
        queue.alloc_namespace(nsid).await?;
        Ok(queue)
    };
    let mut queue = open_queue().await?;
    ::wasm_direct_core::tracing::info!("NvmeQueue::alloc_namespace");

    // Create a DMA buffer
    let buf = DMABuf::anonymous(PAGE_SIZE)?;
    let mut buf = device.attach_dma_buffer(buf).await?;

    // Fill
    buf.as_mut_slice()[..GREETING.len()].write_copy_of_slice(GREETING);

    // Write
    queue.write(0, nsid, 0, 1, &mut buf).await?;
    ::wasm_direct_core::tracing::info!("NvmeDevice::write");

    // Read
    //
    // `write` names the `Mmap`-backed buffer and `read` names the erased one,
    // so `into_dyn` hands the same mapping on, forgetting only which backing
    // holds it. Every byte and the physical address the controller holds
    // stay in place.
    let mut buf = buf.into_dyn();
    queue.read(0, nsid, 0, 1, &mut buf).await?;
    ::wasm_direct_core::tracing::info!("NvmeDevice::read");

    // Close
    drop(buf);
    queue.delete().await;
    drop(queue);
    ::wasm_direct_core::tracing::info!("NvmeQueue::drop");

    // Configure every bench case: one page per command
    let ns = device.namespace(nsid).await.ok_or(ErrorKind::NotFound)?;
    let blocks_per_op = (PAGE_SIZE.to_u64() / ns.block_size()).max(1);
    let nlb = blocks_per_op
        .try_to_u16()
        .expect("blocks per operation fit one command");
    let ops_per_namespace = ns.namespace_size() / blocks_per_op;
    let duration = Duration::from_secs(duration_sec);

    // Benchmark: every batch size below the queue size, the commands one
    // queue pair holds in flight
    let bench = async |name, opcode, batch_size: u16| -> Result<()> {
        let queue_mask = batch_size - 1;
        let batch_size = batch_size.to_usize();

        // Create a queue pair on the namespace
        let mut queue = open_queue().await?;

        // Create a DMA buffer
        let buf = DMABuf::anonymous(batch_size * PAGE_SIZE)?;
        let mut buf = device.attach_dma_buffer(buf).await?;

        // Fill the buffer with random data
        let mut rng = ::rand::rng();
        // SAFETY: the populated anonymous mapping arrives zero-filled from the
        // kernel, so every byte of the slice holds a value.
        rng.fill_bytes(unsafe { buf.as_mut_slice().assume_init_mut() });

        // Select an LBA past block 0, the range `request_io_unchecked` takes
        let mut select_lba =
            move || blocks_per_op * rng.random_range(1..ops_per_namespace);

        // Count every command at submission: the case ends after the last
        // completion, so the count equals the completed commands
        let begin = Instant::now();
        let mut total_ops = 0;
        let mut running_ops = 0;
        while begin.elapsed() < duration {
            // Handle CQ
            while let Poll::Ready(entry) = queue.peek().try_poll() {
                entry.value.handle_error()?;
                running_ops -= 1;
            }
            if running_ops == batch_size {
                queue.peek().await.value.handle_error()?;
                running_ops -= 1;
            }

            // Handle SQ: fill every free slot, then ring the doorbell once
            // for the whole refill
            for _ in running_ops..batch_size {
                let cid = queue.sq_tail();
                let lba = select_lba();

                let index = (cid & queue_mask).to_usize();
                // SAFETY: `index` stays under `batch_size`, so the address
                // lies inside the attached buffer, and the queue holds
                // `batch_size` running commands at most, fewer than
                // `queue_size`. The SQ slot names the command, so every
                // running command carries its own CID.
                unsafe {
                    let addr = buf.phy_addr().byte_add(index * PAGE_SIZE);
                    queue.request_io_unchecked(
                        opcode, cid, nsid, lba, nlb, addr,
                    );
                }
            }
            queue.submit();
            total_ops += u64::from_usize(batch_size - running_ops);
            running_ops = batch_size;
        }

        // Handle remaining CQs
        for _ in 0..running_ops {
            queue.peek().await.value.handle_error()?;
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
        for batch_size in BATCH_SIZES
            .into_iter()
            .filter(|&batch_size| batch_size < queue_size)
        {
            bench(name, opcode, batch_size).await?;
        }
    }

    // Uninit
    if device.controller_status().CFS() {
        bail!(Other, "the NVMe controller reports a fatal status")
    }
    drop(device);
    ::wasm_direct_core::tracing::info!("NvmeDevice::uninit");
    Ok(())
}
