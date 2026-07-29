#![cfg(all(feature = "builtins-pipe", feature = "runtime", feature = "std"))]
#![cfg(not(miri))]

use wasm_direct_core::{builtins, pipe::Pipe2, primitive::U64Primitive};

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_builtins_pipe_simple() {
    ::wasm_direct_core::block_on(async move {
        // Create a pipe pair
        let Pipe2 { rx, tx } = builtins::pipe::pipe2(10).await.unwrap();

        // Send
        let msg = "hello world";
        tx.send(String::from(msg)).await.unwrap();

        // Receive
        let next = rx.next().await.unwrap();
        assert_eq!(next, msg);
        Ok(())
    })
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_builtins_pipe_double() {
    ::wasm_direct_core::block_on(async move {
        // Create pipe pairs
        let pipe1 = builtins::pipe::pipe2_raw(0).await.unwrap();
        let pipe2 = builtins::pipe::pipe2_raw(0).await.unwrap();

        // Send
        let msg = "hello world";

        let src = msg.as_bytes();
        let dst = pipe1.tx;
        let count = src.len().to_u64();
        let nonblock = false;
        builtins::pipe::write(src, dst, count, nonblock)
            .await
            .unwrap();

        // Splice
        let src = pipe1.rx;
        let src_offset = -1;
        let dst = pipe2.tx;
        let dst_offset = -1;
        let count = msg.len().to_u64();
        builtins::pipe::copy_piped(src, src_offset, dst, dst_offset, count)
            .await
            .unwrap();

        // Receive
        let mut buf = Vec::with_capacity(msg.len());

        let src = pipe2.rx;
        let dst = &mut buf;
        let count = msg.as_bytes().len().to_u64();
        let nonblock = false;
        builtins::pipe::read(src, dst, count, nonblock)
            .await
            .unwrap();

        let next = String::from_utf8(buf).unwrap();
        assert_eq!(next, msg);

        // Close
        builtins::pipe::close(pipe1.tx).await.unwrap();
        builtins::pipe::close(pipe1.rx).await.unwrap();
        builtins::pipe::close(pipe2.tx).await.unwrap();
        builtins::pipe::close(pipe2.rx).await.unwrap();
        Ok(())
    })
}
