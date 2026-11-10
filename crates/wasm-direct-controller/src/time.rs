use core::{future::poll_fn, task::Poll, time::Duration};
use wasm_direct_core::{builtins, result::Result};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다."
pub(crate) async fn sleep(duration: Duration) -> Result<()> {
    cfg_select! {
        target_os = "macos" => delay(duration).await,
        _ => {
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // The timer retains its eDMA submission through completion when
            // a request finishes first. Core wakes the parent after its child
            // retires. The caller holds only the join, so dropping a deadline
            // cannot cancel a submitted receive or release its completion
            // storage.
            let mut work = crate::task::spawn_local(async move {
                builtins::time::sleep(duration).await
            });
            poll_fn(move |context| {
                if wasm_direct_core::futures::future::FusedFuture::is_terminated(
                    &work,
                ) {
                    Future::poll(core::pin::Pin::new(&mut work), context)
                } else {
                    Poll::Pending
                }
            })
            .await
        }
    }
}

// 교시: "니놈 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
pub(crate) async fn delay(duration: Duration) -> Result<()> {
    cfg_select! {
        target_os = "macos" => {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고, 여러
            // 작업이 동시에 닥쳐 바쁠 땐 스케줄러가 자동으로 busy-poll 을
            // 하므로"
            // The Darwin eDMA kind resumes every idle work through its waker,
            // the way its descriptor receives do, so the deadline reads the
            // wall clock on each turn and hands the local thread to the other
            // works until the deadline passes.
            let deadline = builtins::clock::wall_clock_now()
                .await?
                .as_nanosecond()
                .saturating_add(
                    i128::try_from(duration.as_nanos()).unwrap_or(i128::MAX),
                );
            while builtins::clock::wall_clock_now().await?.as_nanosecond()
                < deadline
            {
                let mut turn = true;
                poll_fn(|context| {
                    if core::mem::take(&mut turn) {
                        context.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
            }
            Ok(())
        }
        _ => builtins::time::sleep(duration).await,
    }
}
