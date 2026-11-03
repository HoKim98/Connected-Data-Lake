//! A core worker owns native package deployment and its completion queue.

use super::{Result, Retirement, consts};
use alloc::{string::String, vec::Vec};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    default::TryDefault,
    fd::AsRawFd,
    pipe::TypedTx,
    thread::pool::{PoolBuilder, ThreadArgs},
};

struct Request {
    path: String,
    allow_unsigned: bool,
    defer_registration: bool,
    recover: bool,
    complete:
        TypedTx<(Result<()>, wasm_direct_core::result::Result<Retirement>)>,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The selected module keeps this worker joined before its package call ends.
// Its caller retains the generation and the resident's original connections.
pub(super) async fn deploy(
    path: &str,
    allow_unsigned: bool,
    defer_registration: bool,
    recover: bool,
) -> Result<()> {
    let complete = builtins::pipe::pipe2(consts::REPLIES).await?;
    let workers = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: consts::WORKERS,
        rt: RuntimeBuilder::try_default()?,
    }
    .build(run)
    .await?;
    workers
        .send(Request {
            path: path.into(),
            allow_unsigned,
            defer_registration,
            recover,
            complete: complete.tx,
        })
        .await?;
    let result = complete.rx.next().await;
    let mut end = Vec::<u8>::new();
    let retired = builtins::pipe::read(
        complete.rx.as_raw_fd(),
        &mut end,
        consts::COMPLETION_END_BYTES,
        false,
    )
    .await;
    let closed = complete.rx.close().await;
    let (result, retirement) = result?;
    let finished = match retirement {
        Ok(retirement) => retirement.wait().await,
        Err(error) => Err(error),
    };
    drop(workers);
    result?;
    retired?;
    closed?;
    finished?;
    Ok(())
}

// 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
async fn run(
    args: ThreadArgs<Request>,
) -> wasm_direct_core::result::Result<()> {
    let request = args.signal.next().await?;
    args.signal.close().await?;
    let retirement = Retirement::current();
    let result = super::deploy_native(
        &request.path,
        request.allow_unsigned,
        request.defer_registration,
        request.recover,
    )
    .await;
    let sent = request.complete.send((result, retirement)).await;
    let closed = request.complete.close().await;
    sent.and(closed)
}
