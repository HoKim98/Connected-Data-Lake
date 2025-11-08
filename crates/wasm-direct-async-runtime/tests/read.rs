mod common;

use std::io::{self, Seek, Write};

use rand::{RngCore, rng};
use sha2::{Digest, Sha256};
use tempfile::{tempdir, tempfile};
use wasm_direct_async_runtime::{
    fd::{AsAnyFd, IntoAnyFd},
    fs, ops,
};

use crate::common::rt::block_on_scope_async;

#[test]
fn test_ops_read_fn_4k() {
    block_on_scope_async(async {
        // Create a temp directory
        let dir = tempdir().unwrap();

        // Create a temp file
        let path = dir.path().join("file");
        let mut file = ::std::fs::File::create_new(&path).unwrap();

        // Create a data filled with random data
        let size = 4_096;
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
            file.write(&buf).unwrap();
            file.flush().unwrap();
            file.seek(io::SeekFrom::Start(offset)).unwrap();
        }

        // Calculate the file hash
        let hash = Sha256::digest(&buf);

        // Close the file
        drop(file);

        // Reopen the file
        let options = fs::FileOptions::default().direct().read_only();
        let file = ops::open_file(&path, options).await.unwrap();

        // Prepare a buffer
        let mut buf = Vec::new();

        // Read the data from the buffer
        let src = file.as_any_fd();
        let src_offset = offset as _;
        let dst = &mut buf;
        let len = size as _;
        let filled = ops::read_vec(src, src_offset, dst, len).await.unwrap();
        assert_eq!(len, filled);

        // Validate the data with hash
        let buf_hash = Sha256::digest(&buf);
        assert_eq!(hash, buf_hash);

        // Close the file
        ops::close(file.into_any_fd()).await.unwrap();

        // Close the directory
        dir.close().unwrap();
    });
}

#[test]
fn test_ops_read_fn_10mb() {
    block_on_scope_async(async {
        // Create a temp file
        let mut file = tempfile().unwrap();

        // Create a data filled with random data
        let size = 10_485_760;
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
            file.write(&buf).unwrap();
            file.flush().unwrap();
            file.seek(io::SeekFrom::Start(offset)).unwrap();
        }

        // Calculate the file hash
        let hash = Sha256::digest(&buf);

        // Prepare a buffer
        let mut buf = Vec::new();

        // Read the data from the buffer
        let src = file.as_any_fd();
        let src_offset = offset as _;
        let dst = &mut buf;
        let len = size as _;
        let filled = ops::read_vec(src, src_offset, dst, len).await.unwrap();
        assert_eq!(len, filled);

        // Validate the data with hash
        let buf_hash = Sha256::digest(&buf);
        assert_eq!(hash, buf_hash);

        // Close the file
        drop(file);
    });
}

#[test]
fn test_ops_read_write_fn_4k() {
    block_on_scope_async(async {
        // Create a temp directory
        let dir = tempdir().unwrap();

        // Create a temp file
        let path = dir.path().join("file");
        let options = fs::FileOptions::default().create().direct().write_only();
        let file = ops::open_file_with_statx(&path, options).await.unwrap();
        let fd = file.fd.into_any_fd();

        // Create a data filled with random data
        let size = 4_096;
        let buf = {
            let mut buf = vec![0; size];
            {
                let mut rng = rng();
                rng.fill_bytes(&mut buf);
            }
            buf
        };

        // Fill it with random data
        let len = size as _;
        let offset = 0;
        let filled = {
            let src = &buf;
            let dst = fd;
            let dst_offset = offset;
            ops::write(src, dst, dst_offset, len).await.unwrap()
        };
        assert_eq!(len, filled);
        ops::fsync(fd).await.unwrap();

        // Calculate the file hash
        let hash = Sha256::digest(&buf);

        // Close the file
        ops::close(fd).await.unwrap();

        // Reopen the file
        let options = fs::FileOptions::default().direct().read_only();
        let file = ops::open_file(&path, options).await.unwrap();

        // Prepare a buffer
        let mut buf = Vec::new();

        // Read the data from the buffer
        let filled = {
            let src = file.as_any_fd();
            let src_offset = offset as _;
            let dst = &mut buf;
            ops::read_vec(src, src_offset, dst, len).await.unwrap()
        };
        assert_eq!(len, filled);

        // Validate the data with hash
        let buf_hash = Sha256::digest(&buf);
        assert_eq!(hash, buf_hash);

        // Close the file
        ops::close(file.into_any_fd()).await.unwrap();

        // Close the directory
        dir.close().unwrap();
    });
}
