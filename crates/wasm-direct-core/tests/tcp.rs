#![cfg(all(feature = "builtins-socket", feature = "runtime", feature = "std"))]
#![cfg(not(miri))]
#![feature(future_join)]

use std::{future::join, net, str::FromStr, sync::Mutex};

use futures::TryStreamExt;
use rand::{Rng, rng};
use ring::digest::{Context, SHA256};
use wasm_direct_core::{
    builtins::{
        pipe::close,
        socket::{accept, bind_tcp, connect_tcp, listen, recv, send},
        socket_stream::accept_multishot,
    },
    fd::{AsRawFd, IntoRawFd},
    primitive::U64Primitive,
};

static MUTEX: Mutex<()> = Mutex::new(());

#[test]
#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
fn test_builtins_tcp_pingpong_small() {
    // Lock
    let guard = MUTEX.lock().unwrap();

    ::wasm_direct_core::block_on(async {
        // Create a server
        let addr = net::SocketAddr::from_str("127.0.0.1:9090").unwrap();
        let serverfd = bind_tcp(addr).await.unwrap().into_raw_fd();

        // Start listening
        let backlog = 128;
        listen(serverfd, backlog).await.unwrap();

        // Connect to the server
        let capacity = 3;
        let mut clientfds = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let fd = connect_tcp(addr).await.unwrap();
            clientfds.push(fd);
        }

        // Accept the client
        let mut clientfds_accepted = Vec::with_capacity(capacity);
        for _ in 0..clientfds.len() {
            let fd = accept(serverfd).await.unwrap();
            clientfds_accepted.push(fd);
        }

        // Send a message
        let msg = b"hello world!";
        for clientfd in &clientfds {
            let src = msg;
            let dst = clientfd.as_raw_fd();
            let count = msg.len().to_u64();
            let nonblock = false;
            let sent = send(src, dst, count, nonblock).await.unwrap();
            assert_eq!(count, sent);
        }

        // Receive the message
        let mut buf: Vec<u8> = Vec::with_capacity(msg.len());
        for clientfd_accepted in &clientfds_accepted {
            let src = clientfd_accepted.as_raw_fd();
            let dst = &mut buf;
            let count = msg.len().to_u64();
            let nonblock = false;
            let recv = recv(src, dst, count, nonblock).await.unwrap();
            assert_eq!(count, recv);

            // Validate the outputs
            assert_eq!(msg, buf.as_slice());
            buf.clear();
        }
        drop(buf);

        // Close all
        let close_client = async {
            for clientfd in clientfds {
                let fd = clientfd.into_raw_fd();
                close(fd).await.unwrap()
            }
        };
        let close_client_accepted = async {
            for clientfd_accepted in clientfds_accepted {
                let fd = clientfd_accepted.into_raw_fd();
                close(fd).await.unwrap()
            }
        };
        let close_server = async {
            let fd = serverfd;
            close(fd).await.unwrap()
        };
        let ((), (), ()) =
            join!(close_client, close_client_accepted, close_server).await;
        Ok(())
    });

    // Release
    drop(guard);
}

#[test]
#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
fn test_builtins_tcp_pingpong_10mb() {
    // Lock
    let guard = MUTEX.lock().unwrap();

    ::wasm_direct_core::block_on(async {
        // Create a server
        let addr = net::SocketAddr::from_str("127.0.0.1:9090").unwrap();
        let serverfd = bind_tcp(addr).await.unwrap().into_raw_fd();

        // Start listening
        let backlog = 128;
        listen(serverfd, backlog).await.unwrap();

        // Connect to the server
        let capacity = 3;
        let mut clientfds = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let fd = connect_tcp(addr).await.unwrap();
            clientfds.push(fd);
        }

        // Accept the client
        let mut clientfds_accepted = Vec::with_capacity(capacity);
        for _ in 0..clientfds.len() {
            let fd = accept(serverfd).await.unwrap();
            clientfds_accepted.push(fd);
        }

        // Create a message
        let size = 10_485_760;
        let msg = {
            let mut buf = vec![0; size];
            let mut rng = rng();
            rng.fill_bytes(&mut buf);
            buf
        };

        // Calculate the message hash
        let mut context = Context::new(&SHA256);
        context.update(&msg);
        let hash = context.finish();

        // Send & Receive a message
        let mut buf = Vec::with_capacity(msg.len());
        for (clientfd, clientfd_accepted) in
            clientfds.iter().zip(&clientfds_accepted)
        {
            let send = async {
                let src = &msg;
                let dst = clientfd.as_raw_fd();
                let count = msg.len().to_u64();
                let nonblock = false;
                let sent = send(src, dst, count, nonblock).await.unwrap();
                assert_eq!(count, sent);
            };
            let recv = async {
                let src = clientfd_accepted.as_raw_fd();
                let dst = &mut buf;
                let count = msg.len().to_u64();
                let nonblock = false;
                let recv = recv(src, dst, count, nonblock).await.unwrap();
                assert_eq!(count, recv);
            };
            let ((), ()) = join!(send, recv).await;
            assert_eq!(buf.len(), msg.len());

            // Validate the outputs with hash
            let mut context = Context::new(&SHA256);
            context.update(&buf);
            let buf_hash = context.finish();
            assert_eq!(hash.as_ref(), buf_hash.as_ref());
            buf.clear();
        }
        drop(buf);

        // Close all
        let close_client = async {
            for clientfd in clientfds {
                let fd = clientfd.into_raw_fd();
                close(fd).await.unwrap()
            }
        };
        let close_client_accepted = async {
            for clientfd_accepted in clientfds_accepted {
                let fd = clientfd_accepted.into_raw_fd();
                close(fd).await.unwrap()
            }
        };
        let close_server = async {
            let fd = serverfd;
            close(fd).await.unwrap()
        };
        let ((), (), ()) =
            join!(close_client, close_client_accepted, close_server).await;
        Ok(())
    });

    // Release
    drop(guard);
}

#[test]
#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
fn test_builtins_tcp_pingpong_multishot() {
    // Lock
    let guard = MUTEX.lock().unwrap();

    ::wasm_direct_core::block_on(async {
        // Create a server
        let addr = net::SocketAddr::from_str("127.0.0.1:9090").unwrap();
        let serverfd = bind_tcp(addr).await.unwrap().into_raw_fd();

        // Start listening
        let backlog = 128;
        listen(serverfd, backlog).await.unwrap();

        // Connect to the server
        let capacity = 3;
        let mut clientfds = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let fd = connect_tcp(addr).await.unwrap();
            clientfds.push(fd);
        }

        // Accept the client
        let mut clientfds_accepted_stream =
            accept_multishot(serverfd).await.unwrap();
        let mut clientfds_accepted = Vec::with_capacity(capacity);
        for _ in 0..clientfds.len() {
            let fd =
                clientfds_accepted_stream.try_next().await.unwrap().unwrap();
            clientfds_accepted.push(fd);
        }
        drop(clientfds_accepted_stream);

        // Send a message
        let msg = b"hello world!";
        for clientfd in &clientfds {
            let src = msg;
            let dst = clientfd.as_raw_fd();
            let count = msg.len().to_u64();
            let nonblock = false;
            let sent = send(src, dst, count, nonblock).await.unwrap();
            assert_eq!(count, sent);
        }

        // Receive the message
        let mut buf: Vec<u8> = Vec::with_capacity(msg.len());
        for clientfd_accepted in &clientfds_accepted {
            let src = clientfd_accepted.as_raw_fd();
            let dst = &mut buf;
            let count = msg.len().to_u64();
            let nonblock = false;
            let recv = recv(src, dst, count, nonblock).await.unwrap();
            assert_eq!(count, recv);

            // Validate the outputs
            assert_eq!(msg, buf.as_slice());
            buf.clear();
        }
        drop(buf);

        // Close all
        let close_client = async {
            for clientfd in clientfds {
                let fd = clientfd.into_raw_fd();
                close(fd).await.unwrap()
            }
        };
        let close_client_accepted = async {
            for clientfd_accepted in clientfds_accepted {
                let fd = clientfd_accepted.into_raw_fd();
                close(fd).await.unwrap()
            }
        };
        let close_server = async {
            let fd = serverfd;
            close(fd).await.unwrap()
        };
        let ((), (), ()) =
            join!(close_client, close_client_accepted, close_server).await;
        Ok(())
    });

    // Release
    drop(guard);
}
