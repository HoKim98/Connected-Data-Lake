//! Release preparation keeps native package and loader calls off serving work.

use super::{Prepared, consts};
use core::future::Future;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    pipe::TypedTx,
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};

struct Request<F> {
    operation: F,
    complete: TypedTx<Result<Prepared>>,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Preparation uses the controller's Clap-selected runtime. Its completion
// transfers a ready generation; original connections keep their own owners.
pub(super) async fn prepare<F, W>(
    runtime: RuntimeBuilder,
    operation: F,
) -> Result<Prepared>
where
    F: FnOnce() -> W + Send + Unpin + 'static,
    W: Future<Output = Result<Prepared>> + 'static,
{
    let complete = builtins::pipe::pipe2(consts::REPLIES).await?;
    let workers = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: consts::WORKERS,
        rt: runtime,
    }
    .build(run::<F, W>)
    .await?;
    workers
        .send(Request {
            operation,
            complete: complete.tx,
        })
        .await?;
    let result = crate::task::receive(&complete.rx).await;
    let closed = complete.rx.close().await;
    drop(workers);
    let result = result??;
    closed?;
    Ok(result)
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn run<F, W>(args: ThreadArgs<Request<F>>) -> Result<()>
where
    F: FnOnce() -> W + Send + Unpin + 'static,
    W: Future<Output = Result<Prepared>> + 'static,
{
    let request = args.signal.next().await?;
    args.signal.close().await?;
    let result = crate::task::run((request.operation)()).await;
    let sent = request.complete.send(result).await;
    let closed = request.complete.close().await;
    sent.and(closed)
}
