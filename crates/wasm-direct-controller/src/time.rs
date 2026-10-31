use core::time::Duration;
use wasm_direct_core::{builtins, result::Result};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다."
pub(crate) async fn sleep(duration: Duration) -> Result<()> {
    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The timer keeps its owner until completion; callers await the eDMA
    // completion pipe before joining it.
    crate::task::run(async move { builtins::time::sleep(duration).await }).await
}
