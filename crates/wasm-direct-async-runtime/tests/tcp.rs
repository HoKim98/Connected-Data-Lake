#![feature(future_join)]

mod common;

use std::{future::join, net, str::FromStr};

use futures::TryStreamExt;
use rand::{RngCore, rng};
use sha2::{Digest, Sha256};
use wasm_direct_async_runtime::{
    fd::{AsAnyFd, IntoAnyFd},
    ops,
};

use crate::common::rt::block_on_scope_async;

#[test]
fn test_ops_tcp_pingpong() {
    block_on_scope_async(async {
        // Create a server
        let addr = net::SocketAddr::from_str("127.0.0.1:9090").unwrap();
        let serverfd = ops::socket_bind_tcp(addr).await.unwrap().into_any_fd();

        // Start listening
        let backlog = 128;
        ops::socket_listen(serverfd, backlog).await.unwrap();

        // Connect to the server
        let capacity = 3;
        let mut clientfds = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let fd = ops::socket_connect_tcp(addr).await.unwrap();
            clientfds.push(fd);
        }

        // Accept the client
        let mut clientfds_accepted = Vec::with_capacity(capacity);
        for _ in 0..clientfds.len() {
            let fd = ops::socket_accept(serverfd).await.unwrap();
            clientfds_accepted.push(fd);
        }

        // Send a message
        let msg = b"hello world!";
        for clientfd in &clientfds {
            let src = msg;
            let dst = clientfd.as_any_fd();
            let dst_offset = -1;
            let len = msg.len() as _;
            let sent = ops::write(src, dst, dst_offset, len).await.unwrap();
            assert_eq!(len, sent);
        }

        // Receive the message
        let mut buf = Vec::with_capacity(msg.len());
        for clientfd_accepted in &clientfds_accepted {
            let src = clientfd_accepted.as_any_fd();
            let src_offset = -1;
            let dst = &mut buf;
            let len = msg.len() as _;
            let recv = ops::read_vec(src, src_offset, dst, len).await.unwrap();
            assert_eq!(len, recv);

            // Validate the outputs
            assert_eq!(msg, buf.as_slice());
            buf.clear();
        }
        drop(buf);

        // Close all
        let close_client = async {
            for clientfd in clientfds {
                let fd = clientfd.into_any_fd();
                ops::close(fd).await.unwrap()
            }
        };
        let close_client_accepted = async {
            for clientfd_accepted in clientfds_accepted {
                let fd = clientfd_accepted.into_any_fd();
                ops::close(fd).await.unwrap()
            }
        };
        let close_server = async {
            let fd = serverfd;
            ops::close(fd).await.unwrap()
        };
        let ((), (), ()) = join!(close_client, close_client_accepted, close_server).await;
    });
}

#[test]
fn test_ops_tcp_pingpong_10mb() {
    block_on_scope_async(async {
        // Create a server
        let addr = net::SocketAddr::from_str("127.0.0.1:9090").unwrap();
        let serverfd = ops::socket_bind_tcp(addr).await.unwrap().into_any_fd();

        // Start listening
        let backlog = 128;
        ops::socket_listen(serverfd, backlog).await.unwrap();

        // Connect to the server
        let capacity = 3;
        let mut clientfds = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let fd = ops::socket_connect_tcp(addr).await.unwrap();
            clientfds.push(fd);
        }

        // Accept the client
        let mut clientfds_accepted = Vec::with_capacity(capacity);
        for _ in 0..clientfds.len() {
            let fd = ops::socket_accept(serverfd).await.unwrap();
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
        let hash = Sha256::digest(&msg);

        // Send & Receive a message
        let mut buf = Vec::with_capacity(msg.len());
        for (clientfd, clientfd_accepted) in clientfds.iter().zip(&clientfds_accepted) {
            let send = async {
                let src = &msg;
                let dst = clientfd.as_any_fd();
                let len = msg.len() as _;
                let zero_copy = true;
                let sent = ops::socket_send(src, dst, len, zero_copy).await.unwrap();
                assert_eq!(len, sent);
            };
            let recv = async {
                let src = clientfd_accepted.as_any_fd();
                let dst = &mut buf;
                let len = msg.len() as _;
                let nonblock = false;
                let recv = ops::socket_recv_vec(src, dst, len, nonblock).await.unwrap();
                assert_eq!(len, recv);
            };
            let ((), ()) = join!(send, recv).await;
            assert_eq!(buf.len(), msg.len());

            // Validate the outputs with hash
            let buf_hash = Sha256::digest(&buf);
            assert_eq!(hash, buf_hash);
            buf.clear();
        }
        drop(buf);

        // Close all
        let close_client = async {
            for clientfd in clientfds {
                let fd = clientfd.into_any_fd();
                ops::close(fd).await.unwrap()
            }
        };
        let close_client_accepted = async {
            for clientfd_accepted in clientfds_accepted {
                let fd = clientfd_accepted.into_any_fd();
                ops::close(fd).await.unwrap()
            }
        };
        let close_server = async {
            let fd = serverfd;
            ops::close(fd).await.unwrap()
        };
        let ((), (), ()) = join!(close_client, close_client_accepted, close_server).await;
    });
}

#[test]
fn test_ops_tcp_pingpong_multishot() {
    block_on_scope_async(async {
        // Create a server
        let addr = net::SocketAddr::from_str("127.0.0.1:9090").unwrap();
        let serverfd = ops::socket_bind_tcp(addr).await.unwrap().into_any_fd();

        // Start listening
        let backlog = 128;
        ops::socket_listen(serverfd, backlog).await.unwrap();

        // Connect to the server
        let capacity = 3;
        let mut clientfds = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let fd = ops::socket_connect_tcp(addr).await.unwrap();
            clientfds.push(fd);
        }

        // Accept the client
        let mut clientfds_accepted_stream = ops::socket_accept_multishot(serverfd);
        let mut clientfds_accepted = Vec::with_capacity(capacity);
        for _ in 0..clientfds.len() {
            let fd = clientfds_accepted_stream.try_next().await.unwrap().unwrap();
            clientfds_accepted.push(fd);
        }
        drop(clientfds_accepted_stream);

        // Send a message
        let msg = b"hello world!";
        for clientfd in &clientfds {
            let src = msg;
            let dst = clientfd.as_any_fd();
            let dst_offset = -1;
            let len = msg.len() as _;
            let sent = ops::write(src, dst, dst_offset, len).await.unwrap();
            assert_eq!(len, sent);
        }

        // Receive the message
        let mut buf = Vec::with_capacity(msg.len());
        for clientfd_accepted in &clientfds_accepted {
            let src = clientfd_accepted.as_any_fd();
            let src_offset = -1;
            let dst = &mut buf;
            let len = msg.len() as _;
            let recv = ops::read_vec(src, src_offset, dst, len).await.unwrap();
            assert_eq!(len, recv);

            // Validate the outputs
            assert_eq!(msg, buf.as_slice());
            buf.clear();
        }
        drop(buf);

        // Close all
        let close_client = async {
            for clientfd in clientfds {
                let fd = clientfd.into_any_fd();
                ops::close(fd).await.unwrap()
            }
        };
        let close_client_accepted = async {
            for clientfd_accepted in clientfds_accepted {
                let fd = clientfd_accepted.into_any_fd();
                ops::close(fd).await.unwrap()
            }
        };
        let close_server = async {
            let fd = serverfd;
            ops::close(fd).await.unwrap()
        };
        let ((), (), ()) = join!(close_client, close_client_accepted, close_server).await;
    });
}
