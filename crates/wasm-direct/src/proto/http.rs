use std::{io, rc::Rc};

use wasm_direct_async_runtime::{fd::IntoAnyFd, net, ops};
use wasm_direct_fs::sdk::file::SocketFd;
use wasm_direct_runtime_wasmtime::{Runtime, StateMap};

use crate::worker::WorkerState;

#[derive(Debug)]
pub(crate) enum HttpEvent {
    Accept(net::TcpStream),
}

/// A thread-local HTTP handler.
///
#[derive(Clone, Debug)]
pub(crate) struct HttpHandler<S>
where
    S: StateMap,
{
    rt: Runtime<S>,
    state: Rc<WorkerState>,
}

impl<S> HttpHandler<S>
where
    S: StateMap,
{
    /// Create a new [HttpHandler].
    ///
    #[inline]
    pub(crate) const fn new(rt: Runtime<S>, state: Rc<WorkerState>) -> Self {
        Self { rt, state }
    }
}

impl<S> super::Handler for HttpHandler<S>
where
    S: StateMap,
{
    type Event = HttpEvent;

    async fn handle(self, event: Self::Event) {
        let Self { rt, state } = self;

        let HttpEvent::Accept(stream) = event;

        // Don't close this socket when dropped.
        let fd = stream.into_any_fd();

        // HTTP/1.1: KEEP-AWAIT
        let request = SocketFd(fd);
        let response = SocketFd(fd);
        while !state.is_terminating() {
            match rt.http(request, response).await {
                Ok(Some(_)) => continue,
                Ok(None) => break, // EOF
                Err(error) => {
                    #[cfg(feature = "tracing")]
                    {
                        ::tracing::info!("{error}");
                    }
                    match error.kind() {
                        io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::FileTooLarge
                        | io::ErrorKind::NetworkDown
                        | io::ErrorKind::NetworkUnreachable
                        | io::ErrorKind::OutOfMemory
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::UnexpectedEof => break,
                        _ => continue,
                    }
                }
            }
        }

        // Shutdown the socket
        let how = net::Shutdown::Both;
        let _ = ops::socket_shutdown(fd, how).await;
        let _ = ops::close(fd).await;
    }
}
