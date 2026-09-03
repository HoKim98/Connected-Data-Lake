use std::{task::Poll, time::Instant};

use clap::Parser;
use futures::StreamExt;
use rand::{Rng, RngExt};
use wasm_direct_core::{
    buf::{BufMut, DMABuf},
    main,
    page::PAGE_SIZE,
    primitive::{BigPrimitive, Primitive, ShortPrimitive, U64Primitive},
    result::Result,
    sys::{
        bus::pci::{PciBusAddr, PciDevice},
        device::nvme,
    },
};

#[derive(Clone, Debug, Parser)]
struct Args {
    #[arg(long, default_value_t = 1)]
    duration_sec: u64,

    pci_addr: PciBusAddr,

    #[arg(long, default_value_t = 1)]
    nsid: u32,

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
    println!("[OK] NvmeDevice::init");

    // Identify the controller
    println!("[Ok] NVMeDevice::{:#?}", device.identify().await.unwrap());

    // Create a queue pair
    let mut queue = device.create_queue(queue_size).await.unwrap();
    queue.alloc_namespace(nsid).await.unwrap();
    println!("[OK] NvmeDevice::identify");

    // Create a DMA buffer
    let buf = DMABuf::anonymous(PAGE_SIZE)?;
    let mut buf = device.attach_dma_buffer(buf).await.unwrap();

    // Fill
    let src = b"hello world!";
    buf.as_mut_slice()[..src.len()].write_copy_of_slice(src);

    // Write
    queue.write(0, 1, 0, 1, &mut buf).await.unwrap();
    println!("[OK] NvmeDevice::write");

    // Read
    //
    // `write` names the `Mmap`-backed buffer and `read` names the erased one,
    // so the same mapping is handed on by `into_dyn`, which only forgets what
    // the backing was. Nothing is copied and the physical address the
    // controller was given does not move.
    let mut buf = buf.into_dyn();
    let block = queue.read(0, 1, 0, 1, &mut buf).await.unwrap();
    assert_eq!(&block[..src.len()], src);
    println!("[OK] NvmeDevice::read");

    // Close
    drop(buf);
    queue.delete().await;
    drop(queue);
    println!("[OK] NvmeQueue::drop");

    // Benchmark
    let bench = async |name, opcode, batch_size: u16| -> Result<()> {
        // Validate batch size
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
        let duration = ::core::time::Duration::from_secs(duration_sec);

        // Create a queue pair
        let mut queue = device.create_queue(queue_size).await.unwrap();
        queue.alloc_namespace(nsid).await.unwrap();

        // Create a DMA buffer
        let buf = DMABuf::anonymous(batch_size * bytes)?;
        let mut buf = device.attach_dma_buffer(buf).await.unwrap();

        // Fill the buffer with random data
        // SAFETY: This will initialize the data
        let mut rng = ::rand::rng();
        rng.fill_bytes(unsafe { buf.as_mut_slice().assume_init_mut() });

        // Select a LBA
        // let mut index = 0;
        let mut select_lba = {
            // || {
            //     let value = index;
            //     index = (index + blocks_per_op) % host_len(total_blocks);
            //     dma_len(value)
            // }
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
                    // let entry = loop {
                    //     ::core::hint::spin_loop();
                    //     match queue.try_poll() {
                    //         Poll::Pending => continue,
                    //         Poll::Ready(entry) => break
                    // entry.handle_error().unwrap(),     }
                    // };
                    running_ops -= 1;
                    total_ops += 1;
                }

                // Handle SQ
                unsafe {
                    let cid = 0;
                    let lba = select_lba();
                    let nlb = blocks_per_op as _;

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
        println!(
            "[Bench] Op: {name:5} | Batch Size: {batch_size:3} | Elapsed: {elapsed:.06?} | IOPS = {iops:8.0}"
        );

        // Close
        queue.delete().await;
        Ok(())
    };

    bench("read", nvme::squeue::NvmeCommandOpcode::Read, 1)
        .await
        .unwrap();
    bench("read", nvme::squeue::NvmeCommandOpcode::Read, 32)
        .await
        .unwrap();
    bench("read", nvme::squeue::NvmeCommandOpcode::Read, 64)
        .await
        .unwrap();
    bench("read", nvme::squeue::NvmeCommandOpcode::Read, 128)
        .await
        .unwrap();
    bench("read", nvme::squeue::NvmeCommandOpcode::Read, 256)
        .await
        .unwrap();

    bench("write", nvme::squeue::NvmeCommandOpcode::Write, 1)
        .await
        .unwrap();
    bench("write", nvme::squeue::NvmeCommandOpcode::Write, 32)
        .await
        .unwrap();
    bench("write", nvme::squeue::NvmeCommandOpcode::Write, 64)
        .await
        .unwrap();
    bench("write", nvme::squeue::NvmeCommandOpcode::Write, 128)
        .await
        .unwrap();
    bench("write", nvme::squeue::NvmeCommandOpcode::Write, 256)
        .await
        .unwrap();

    // Uninit
    assert!(
        !device.controller_status().CFS(),
        "A fatal error occurred while using the NVMe controller",
    );
    drop(device);
    println!("[OK] NvmeDevice::uninit");
    Ok(())
}
