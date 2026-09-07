#![cfg(all(feature = "builtins-fs", feature = "runtime", feature = "std"))]
#![cfg(not(miri))]

extern crate std;

use std::{
    alloc::Layout,
    io::{self, Seek, Write},
};

use futures::TryStreamExt;
use rand::{Rng, rng};
use ring::digest::{Context, SHA256};
use tempfile::tempdir;
use wasm_direct_core::{
    builtins,
    fd::{AsRawFd, IntoRawFd},
    fs::{FileOptions, FileType},
    path::PathBuf,
    primitive::{ShortPrimitive, U64Primitive, UnsignedPrimitive},
};

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_builtins_fs_open() {
    ::wasm_direct_core::block_on(async move {
        // Create a temp directory
        let dir = tempdir().unwrap();

        // Create a temp file
        let path = dir.path().join("file");
        let name = path.file_name().unwrap().to_str().unwrap();
        let mut file = ::std::fs::File::create_new(&path).unwrap();

        // Create a data filled with random data
        let size = wasm_direct_core::page::PAGE_SIZE.to_usize();
        let buf = {
            let mut buf = vec![0; size];
            {
                let mut rng = rng();
                rng.fill_bytes(&mut buf);
            }
            buf
        };

        // Fill it with random data
        let offset = 0;
        {
            file.write_all(&buf).unwrap();
            file.flush().unwrap();
            file.seek(io::SeekFrom::Start(offset)).unwrap();
        }

        // Calculate the file hash
        let mut context = Context::new(&SHA256);
        context.update(&buf);
        let hash = context.finish();

        // Close the file
        drop(file);

        // Listdir
        let dir_path =
            PathBuf::try_from(dir.path().to_string_lossy().into_owned())?;
        let listdir = builtins::fs_stream::listdir(&dir_path).await.unwrap();

        // Find the file
        assert!(
            listdir
                .try_any(|entry| async move {
                    entry.name().unwrap().to_str().unwrap() == name
                        && matches!(entry.ty(), FileType::File)
                })
                .await?
        );

        // Reopen the file
        let path = PathBuf::try_from(path)?;
        let options = FileOptions::default().direct().read_only();
        let file = builtins::fs::open_file_with_statx(&path, options)
            .await
            .unwrap();

        // Prepare a paged buffer
        let mut buf: Vec<u8> = unsafe {
            let align = size;
            let layout = Layout::from_size_align(size, align).unwrap();
            let ptr = std::alloc::alloc(layout);
            let length = 0;
            let capacity = size;
            Vec::from_raw_parts(ptr, length, capacity)
        };

        // Read the data from the buffer
        let src = file.fd.as_raw_fd();
        let src_offset = offset.to_signed();
        let dst = &mut buf;
        let count = size.to_u64();
        let nonblock = false;
        let filled =
            builtins::pipe::pread(src, src_offset, dst, count, nonblock)
                .await
                .unwrap();

        // Regard the buffer as filled
        unsafe { buf.set_len(filled.to_usize()) };

        // Validate the data with hash
        let mut context = Context::new(&SHA256);
        context.update(&buf);
        let buf_hash = context.finish();
        assert_eq!(hash.as_ref(), buf_hash.as_ref());

        // Close the file
        builtins::pipe::close(file.fd.into_raw_fd()).await.unwrap();

        // Close the directory
        dir.close().unwrap();
        Ok(())
    })
}
