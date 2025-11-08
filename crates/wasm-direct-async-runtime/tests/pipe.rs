mod common;

use futures::StreamExt;
use wasm_direct_async_runtime::{ops, pipe};

use crate::common::{Message, rt::block_on_scope_async_single_thread};

#[should_panic(expected = "Cannot send zero-sized data")]
#[test]
fn test_pipe_zero_sized() {
    let _ = pipe::typed_pipe2::<()>(None);
}

#[test]
fn test_pipe_single() {
    block_on_scope_async_single_thread(async move {
        let count = 1000;
        let num_pipes = 42;

        // Build pipe pairs
        let size = Some(count);
        let mut txs = Vec::with_capacity(num_pipes);
        let mut rxs = Vec::with_capacity(num_pipes);
        for _ in 0..num_pipes {
            let (tx, rx) = pipe::typed_pipe2(size);
            txs.push(tx);
            rxs.push(rx);
        }

        // Send messages
        let msg = Message::sample();
        for tx in txs {
            let sent = msg.clone();
            ops::spawn_local_anonymous(async move {
                for _ in 0..count {
                    tx.send(sent.clone()).await.expect("Cannot send a message")
                }
            })
        }

        // Receive messages
        for rx in rxs {
            for _ in 0..count {
                let recv = rx.next().await.expect("Cannot receive a message");
                assert_eq!(msg, recv)
            }
        }
    })
}

#[test]
fn test_pipe_multishot() {
    block_on_scope_async_single_thread(async move {
        let buf_size = 2; // small buffer size
        let count = 1000;
        let num_pipes = 42;

        // Build pipe pairs
        let size = Some(count);
        let mut txs = Vec::with_capacity(num_pipes);
        let mut rxs = Vec::with_capacity(num_pipes);
        for _ in 0..num_pipes {
            let (tx, rx) = pipe::typed_pipe2(size);
            txs.push(tx);
            rxs.push(rx);
        }

        // Send messages
        let msg = Message::sample();
        for tx in txs {
            let sent = msg.clone();
            ops::spawn_local_anonymous(async move {
                for _ in 0..count {
                    tx.send(sent.clone()).await.expect("Cannot send a message")
                }
            })
        }

        // Receive messages
        for rx in rxs {
            let mut stream = rx.to_stream(buf_size);
            for _ in 0..count {
                let recv = stream
                    .next()
                    .await
                    .expect("Broken rx channel")
                    .expect("Cannot receive a message");
                assert_eq!(msg, recv)
            }
        }
    })
}

#[should_panic(expected = "The buffer capacity should be greater than 1")]
#[test]
fn test_pipe_multishot_zero_sized() {
    let buf_size = 0;
    let (_, rx) = pipe::typed_pipe2::<Message>(None);
    let _ = rx.to_stream(buf_size);
}

#[should_panic(expected = "The buffer capacity should be greater than 1")]
#[test]
fn test_pipe_multishot_one_sized() {
    let buf_size = 1;
    let (_, rx) = pipe::typed_pipe2::<Message>(None);
    let _ = rx.to_stream(buf_size);
}
