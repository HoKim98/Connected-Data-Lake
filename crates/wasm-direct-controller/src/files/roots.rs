//! One task owns the immutable store roots used by filesystem requests.
mod consts;

use alloc::{boxed::Box, collections::BTreeMap, string::String};
use consts::*;
use wasm_direct_core::{
    builtins,
    fd::RawFd,
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_fs::Filesystem;

#[derive(Debug)]
struct Request {
    root: String,
    complete: TypedTx<Filesystem>,
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
#[derive(Clone, Debug)]
pub struct Roots {
    requests: TypedTx<Option<Request>, RawFd>,
}

impl Roots {
    pub async fn open(
        runtime: String,
    ) -> Result<(Self, LocalJoinHandle<Result<()>>)> {
        let requests = builtins::pipe::pipe2(REQUEST_DEPTH).await?;
        let owner = Self {
            requests: requests.tx.detach(),
        };
        let work = spawn_local(run(requests, runtime));
        Ok((owner, work))
    }

    pub(crate) async fn store(&self, root: String) -> Result<Filesystem> {
        let reply = builtins::pipe::pipe2(REPLY_DEPTH).await?;
        let sent = self
            .requests
            .send(Some(Request {
                root,
                complete: reply.tx,
            }))
            .await;
        let result = match sent {
            Ok(()) => reply.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let store = result?;
        closed?;
        Ok(store)
    }

    pub async fn close(&self) -> Result<()> {
        self.requests.send(None).await
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이
// 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
async fn run(
    requests: TypedPipe2<Option<Request>>,
    runtime: String,
) -> Result<()> {
    let mut roots = BTreeMap::<String, &'static str>::new();
    let mut memory = alloc::vec::Vec::new();
    let result = async {
        // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
        while let Some(request) = requests.rx.next().await? {
            let root = match roots.get(&request.root) {
                Some(root) => *root,
                None => {
                    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과
                    // 작은 로그 파일밖에 없어야 한다."
                    let root = if cfg!(windows)
                        && request.root.starts_with(&runtime)
                    {
                        let (filesystem, work) = Filesystem::memory().await?;
                        memory.push((filesystem, work));
                        filesystem.root()
                    } else {
                        Box::leak(request.root.clone().into_boxed_str())
                    };
                    roots.insert(request.root, root);
                    root
                }
            };
            let _ = request.complete.send(Filesystem::new(root)).await;
            request.complete.close().await?;
        }
        Ok::<(), wasm_direct_core::error::Error>(())
    }
    .await;
    let read = requests.rx.close().await;
    let write = requests.tx.close().await;
    for (filesystem, work) in memory {
        filesystem.close_memory().await?;
        work.await?;
    }
    result?;
    read?;
    write
}
