use core::{
    future::{Future, poll_fn},
    pin::Pin,
    task::Poll,
    time::Duration,
};
use wasm_direct_core::{
    builtins, futures::future::FusedFuture, result::Result,
};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다."
pub(crate) async fn sleep(duration: Duration) -> Result<()> {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The timer retains its eDMA submission through completion when a
    // request finishes first. Core wakes the parent after its child retires.
    // The caller holds only the join, so dropping a deadline cannot cancel
    // a submitted receive or release its completion storage.
    let mut work = crate::task::spawn_local(async move {
        builtins::time::sleep(duration).await
    });
    poll_fn(move |context| {
        if work.is_terminated() {
            Pin::new(&mut work).poll(context)
        } else {
            Poll::Pending
        }
    })
    .await
}
