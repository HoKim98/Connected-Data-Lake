#![cfg(all(
    feature = "builtins-socket",
    feature = "runtime",
    feature = "std",
    unix
))]
#![cfg(not(miri))]
#![feature(future_join)]

use std::{future::join, sync::Mutex};

use tempfile::tempdir;
use wasm_direct_core::{
    builtins::{
        pipe::close,
        socket::{accept, bind_unix, connect_unix, listen, recv, send},
    },
    fd::{AsRawFd, IntoRawFd},
    path::PathBuf,
    primitive::U64Primitive,
};

static MUTEX: Mutex<()> = Mutex::new(());

#[test]
#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
fn test_builtins_unix_pingpong_small() {
    // Lock
    let guard = MUTEX.lock().unwrap();

    ::wasm_direct_core::block_on(async {
        // Create a server
        let dir = tempdir().unwrap();
        let path = dir.path().join("socket");
        let path = PathBuf::try_from(path.to_string_lossy().into_owned())?;
        let serverfd = bind_unix(&path).await.unwrap().into_raw_fd();

        // Start listening
        let backlog = 128;
        listen(serverfd, backlog).await.unwrap();

        // Connect to the server
        let capacity = 3;
        let mut clientfds = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let fd = connect_unix(&path).await.unwrap();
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
