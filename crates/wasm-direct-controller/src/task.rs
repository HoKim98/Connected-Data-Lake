//! Resident task completion is delivered through its eDMA receive queue.

use core::future::Future;
use wasm_direct_core::{builtins, future::spawn_local, result::Result};

// 교시: "오류 등 중요 진단 정보만 포함해야 한다."
// A delayed owner keeps its admitted request and eDMA storage while the
// resident records the operation awaiting its completion.
pub(crate) async fn observe<F, T>(
    diagnostics: Option<&crate::platform::Diagnostics>,
    operation: &str,
    future: F,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    use core::{pin::pin, time::Duration};
    use wasm_direct_core::futures::future::{Either, select};

    let future = pin!(future);
    let deadline = pin!(builtins::time::sleep(Duration::from_secs(
        crate::consts::REQUEST_WAIT_SECONDS,
    )));
    match select(future, deadline).await {
        Either::Left((result, _)) => result,
        Either::Right((_, future)) => {
            if let Some(diagnostics) = diagnostics {
                let _ = diagnostics
                    .write(
                        crate::platform::DiagnosticLevel::Error,
                        format_args!(
                            "controller response awaiting {operation}"
                        ),
                    )
                    .await;
            }
            future.await
        }
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// Await the completion pipe before joining the finished task. Polling a live
// LocalJoinHandle continuously keeps its caller runnable while the task waits.
pub(crate) async fn run<F, T>(future: F) -> Result<T>
where
    F: Future<Output = Result<T>> + 'static,
    T: Send + Unpin + 'static,
{
    let completion =
        builtins::pipe::pipe2(crate::consts::TASK_COMPLETIONS).await?;
    let work = spawn_local(async move {
        let result = future.await;
        let sent = completion.tx.send(result).await;
        let closed = completion.tx.close().await;
        sent.and(closed)
    });
    let result = completion.rx.next().await;
    let closed = completion.rx.close().await;
    let joined = work.await;
    let value = result??;
    closed?;
    joined?;
    Ok(value)
}
