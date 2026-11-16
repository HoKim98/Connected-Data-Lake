//! Release workers own native package, module load and retirement calls.

use super::consts;
use core::future::Future;
use wasm_direct_controller_engine::package::Retirement;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    pipe::TypedTx,
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};

struct Request<T, F> {
    operation: F,
    complete: TypedTx<(Result<T>, Result<Retirement>)>,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Preparation uses the controller's Clap-selected runtime. Its completion
// transfers a ready generation; original connections keep their own owners.
pub(super) async fn submit<T, F, W>(
    runtime: RuntimeBuilder,
    operation: F,
) -> Result<T>
where
    T: Send + Unpin + 'static,
    F: FnOnce() -> W + Send + Unpin + 'static,
    W: Future<Output = Result<T>> + 'static,
{
    let complete = builtins::pipe::pipe2(consts::REPLIES).await?;
    let workers = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: consts::WORKERS,
        rt: runtime,
    }
    .build(run::<T, F, W>)
    .await?;
    workers
        .send(Request {
            operation,
            complete: complete.tx,
        })
        .await?;
    let result = crate::task::receive(&complete.rx).await;
    let closed = complete.rx.close().await;
    let (result, retirement) = result?;
    let finished = match retirement {
        Ok(retirement) => retirement.wait().await,
        Err(error) => Err(error),
    };
    drop(workers);
    let result = result?;
    closed?;
    finished?;
    Ok(result)
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn run<T, F, W>(args: ThreadArgs<Request<T, F>>) -> Result<()>
where
    T: Send + Unpin + 'static,
    F: FnOnce() -> W + Send + Unpin + 'static,
    W: Future<Output = Result<T>> + 'static,
{
    let request = args.signal.next().await?;
    args.signal.close().await?;
    let retirement = Retirement::current();
    let result = crate::task::run((request.operation)()).await;
    let sent = request.complete.send((result, retirement)).await;
    let closed = request.complete.close().await;
    sent.and(closed)
}
