//! A borrowed endpoint keeps each resident owner behind its original code.

use super::consts;
use crate::Settings;
use crate::task::LocalJoinHandle;
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, FromRawFd, RawFd},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_fs::Filesystem;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2"
// These envelopes contain only owned bytes, a completion pipe and an immutable
// root owned for the process lifetime. They contain no controller state layout.
#[repr(C)]
struct Request {
    bytes: Vec<u8>,
    complete: TypedTx<Result<Reply>>,
}

#[repr(C)]
struct Reply {
    bytes: Vec<u8>,
    root: Option<&'static str>,
}

#[derive(Clone)]
pub struct Native {
    requests: TypedTx<Option<Request>, RawFd>,
}

#[derive(Deserialize, Serialize)]
pub(crate) enum Operation {
    Root(Option<String>),
    #[cfg(feature = "desktop")]
    Snapshot,
    #[cfg(feature = "desktop")]
    Lease {
        subject: String,
        kind: String,
        id: String,
    },
    #[cfg(feature = "desktop")]
    Poll {
        subject: String,
        previous: Option<String>,
    },
    #[cfg(feature = "desktop")]
    Set {
        subject: String,
        previous: Option<String>,
        value: crate::desktop::input::Clipboard,
    },
    #[cfg(feature = "desktop")]
    Export {
        subject: String,
        id: String,
        root: String,
    },
}

impl Native {
    pub(crate) async fn open(
        settings: Settings,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let (requests, work) =
            crate::task::owner(consts::REQUESTS, move |requests| {
                run(settings, requests)
            })
            .await?;
        Ok((Self { requests }, work))
    }

    pub(crate) fn descriptor(&self) -> RawFd {
        self.requests.as_raw_fd()
    }

    pub(super) fn borrowed(descriptor: RawFd) -> Result<Self> {
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
        // 끊기지 않게 하는 것을 포함한다."
        // The caller retains both pipe ends until the implementation returns.
        Ok(Self {
            requests: unsafe { TypedTx::from_raw_fd(descriptor)? },
        })
    }

    async fn request(&self, operation: Operation) -> Result<Reply> {
        let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
        let bytes = serde_json::to_vec(&operation)?;
        let answer = match self
            .requests
            .send(Some(Request {
                bytes,
                complete: reply.tx,
            }))
            .await
        {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer??;
        closed?;
        Ok(answer)
    }

    pub(crate) async fn store(
        &self,
        root: Option<String>,
    ) -> Result<Filesystem> {
        let reply = self.request(Operation::Root(root)).await?;
        Ok(Filesystem::new(reply.root.ok_or(ErrorKind::InvalidData)?))
    }

    pub(crate) async fn call<T: DeserializeOwned>(
        &self,
        operation: Operation,
    ) -> Result<T> {
        let reply = self.request(operation).await?;
        Ok(serde_json::from_slice(&reply.bytes)?)
    }

    pub(crate) async fn close(&self) -> Result<()> {
        self.requests.send(None).await
    }
}

async fn run(
    settings: Settings,
    requests: TypedPipe2<Option<Request>>,
) -> Result<()> {
    let result = async {
        while let Some(request) = requests.rx.next().await? {
            let answer = execute(&settings, &request.bytes).await;
            let _ = request.complete.send(answer).await;
            let _ = request.complete.close().await;
        }
        Ok(())
    }
    .await;
    let read = requests.rx.close().await;
    let write = requests.tx.close().await;
    result.and(read).and(write)
}

async fn execute(settings: &Settings, bytes: &[u8]) -> Result<Reply> {
    let operation: Operation = serde_json::from_slice(bytes)?;
    let bytes = match operation {
        Operation::Root(root) => {
            let filesystem = match root {
                Some(root) => {
                    settings
                        .file_roots
                        .as_ref()
                        .ok_or(ErrorKind::NotConnected)?
                        .store(root)
                        .await?
                }
                None => settings.filesystem,
            };
            return Ok(Reply {
                bytes: Vec::new(),
                root: Some(filesystem.root()),
            });
        }
        #[cfg(feature = "desktop")]
        Operation::Snapshot => {
            serde_json::to_vec(&crate::clipboard::snapshot(settings).await?)?
        }
        #[cfg(feature = "desktop")]
        Operation::Lease { subject, kind, id } => {
            crate::clipboard::lease(settings, &subject, &kind, &id).await?;
            serde_json::to_vec(&())?
        }
        #[cfg(feature = "desktop")]
        Operation::Poll { subject, previous } => serde_json::to_vec(
            &crate::clipboard::poll(settings, &subject, previous.as_deref())
                .await?,
        )?,
        #[cfg(feature = "desktop")]
        Operation::Set {
            subject,
            previous,
            value,
        } => serde_json::to_vec(
            &crate::clipboard::set(
                settings,
                &subject,
                previous.as_deref(),
                value,
            )
            .await?,
        )?,
        #[cfg(feature = "desktop")]
        Operation::Export { subject, id, root } => {
            let store = settings
                .file_roots
                .as_ref()
                .ok_or(ErrorKind::NotConnected)?
                .store(root)
                .await?;
            serde_json::to_vec(
                &crate::clipboard::export(settings, &subject, &id, store)
                    .await?,
            )?
        }
    };
    Ok(Reply { bytes, root: None })
}
