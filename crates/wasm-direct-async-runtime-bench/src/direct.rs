use std::{path::PathBuf, time::Instant};

use clap::Parser;
use rand::{RngCore, rng};
use wasm_direct_async_runtime::{buf::PagedBytesMut, fd::IntoAnyFd, fs, ops};
use wasm_direct_utils::{
    file::{is_block, is_file},
    host_len,
};

#[derive(Clone, Debug, Parser)]
#[group(skip)]
pub(super) struct Args {
    /// A path of block device
    device: PathBuf,

    /// Whether to use `O_DIRECT` on both sides
    #[arg(long)]
    direct: bool,

    /// The number of opcodes on each operation
    #[arg(long, default_value_t = 1)]
    iodepth: u32,

    /// The number of operations on each task
    #[arg(long, default_value_t = 1_000)]
    num_iter: u32,

    /// A sample object data size
    #[arg(long, default_value_t = 4 * 1024 * 1024)]
    object_size: u64,
}

impl Args {
    pub(super) async fn run(self) {
        let Self {
            device,
            direct,
            iodepth,
            num_iter,
            object_size,
        } = self;

        // Validate the block device
        let path = &device;
        {
            let metadata = ops::statx(path)
                .await
                .expect("Failed to statx of given block device");
            let mode = metadata.mode;
            if !is_block(mode) && !is_file(mode) {
                panic!("Neither a block device nor a regular file");
            }
        }

        // Create a file option filter
        let build_options = || {
            let mut options = fs::FileOptions::default().direct();
            if direct {
                options = options.direct()
            }
            options
        };

        // Create a temp file
        let options = build_options().create().write_only();
        let file = ops::open_file(&path, options)
            .await
            .expect("Failed to create a file");

        // Create a data filled with random data
        let buf = {
            let len = host_len(object_size);
            let mut buf = PagedBytesMut::new(len);
            {
                let mut rng = rng();
                rng.fill_bytes(&mut buf);
            }
            buf
        };

        // Fill it with random data
        {
            let src = &buf[..];
            let dst = file.into_any_fd();
            let len = object_size;

            let instant = Instant::now();
            for index in 0..(num_iter / iodepth) {
                if iodepth == 1 {
                    let offset = (index as i64) * (len as i64);
                    ops::write(src, dst, offset, len)
                        .await
                        .expect("Failed to write bytes");
                } else {
                    let mut futures = Vec::with_capacity(iodepth as usize);
                    for depth in 0..iodepth {
                        let offset = (((index * iodepth) + depth) as i64) * (len as i64);
                        let future = ops::spawn_local(ops::write(src, dst, offset, len));
                        futures.push(future);
                    }
                    for future in futures {
                        future.await.expect("Failed to write bytes");
                    }
                }
            }
            ops::fsync(dst).await.expect("Failed to fsync");
            dbg!(instant.elapsed());

            ops::close(dst).await.expect("Failed to close a file")
        }

        // Reopen the file
        let options = build_options().read_only();
        let file = ops::open_file(&path, options)
            .await
            .expect("Failed to open a file");

        // Read the data
        let mut bufs = vec![Vec::with_capacity(buf.len()); iodepth as _];
        {
            let src = file.into_any_fd();
            let len = object_size;

            let instant = Instant::now();
            for index in 0..num_iter {
                if iodepth == 1 {
                    let dst = &mut bufs[0];
                    let offset = (index as i64) * (len as i64);
                    ops::read(src, offset, dst, len)
                        .await
                        .expect("Failed to read bytes");
                } else {
                    let mut futures = Vec::with_capacity(iodepth as usize);
                    for depth in 0..iodepth {
                        let dst = &mut bufs[depth as usize];
                        let offset = (((index * iodepth) + depth) as i64) * (len as i64);
                        let future = ops::spawn_local(ops::read(src, offset, dst, len));
                        futures.push(future);
                    }
                    for future in futures {
                        future.await.expect("Failed to read bytes");
                    }
                }
                for buf in &mut bufs {
                    buf.clear();
                }
            }
            dbg!(instant.elapsed());

            ops::close(src).await.expect("Failed to close a file")
        }
    }
}
