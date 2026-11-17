//! The root owner of the controller: the queue every subsystem owner hands
//! its outcome to.

mod consts;

use wasm_direct_core::{
    builtins::pipe,
    fd::RawFd,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};

use self::consts::QUEUE;

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core
// task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를
// 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야
// 한다." and "아무런 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는
// 아무것도 하지 않고 무한히 대기만 하는 상태가 된다."
/// The root owner of the controller: it waits on the eDMA recv of its pipe
/// for the outcome the first subsystem owner hands it through a sending end
/// of [`Root::sender`], and the controller ends with that outcome. With zero
/// subsystem features nothing writes into the pipe, so the root owner waits
/// forever and the scheduler gives it zero CPU.
pub struct Root {
    queue: TypedPipe2<Result<()>>,
}

impl Root {
    /// Opens the pipe of the root owner through one eDMA work.
    pub async fn new() -> Result<Self> {
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Self { queue })
    }

    /// A sending end of the pipe for a subsystem owner; the root owner holds
    /// the owning end for its whole life, so this end closes nothing when it
    /// drops.
    #[inline]
    pub fn sender(&self) -> TypedTx<Result<()>, RawFd> {
        self.queue.tx.detach()
    }

    /// Waits on the eDMA recv of the pipe and answers the first outcome a
    /// subsystem owner hands it; the pipe stays open while the root owner
    /// lives, so a later outcome lands in the pipe and goes nowhere else.
    pub async fn run(&self) -> Result<()> {
        self.queue.rx.next().await?
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// Closes both ends of the pipe through one eDMA work each, so the root
    /// owner ends with zero descriptors of its own left to a drop.
    pub async fn close(self) -> Result<()> {
        let closed = self.queue.rx.close().await;
        closed.and(self.queue.tx.close().await)
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder, default::TryDefault, error::ErrorKind,
        futures::future::join,
    };

    use super::Root;

    /// The root owner waits on its pipe until an outcome arrives, then ends
    /// with that outcome: `Ok` for a stop, the error kind for a failure.
    #[test]
    fn outcome_ends_the_root() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let root = Root::new().await.unwrap();
            let tx = root.sender();
            let (outcome, sent) = join(root.run(), tx.send(Ok(()))).await;
            sent.unwrap();
            assert!(outcome.is_ok());
            root.close().await.unwrap();

            let root = Root::new().await.unwrap();
            let tx = root.sender();
            let failure = Err(ErrorKind::TimedOut.into());
            let (outcome, sent) = join(root.run(), tx.send(failure)).await;
            sent.unwrap();
            assert_eq!(*outcome.unwrap_err().kind(), ErrorKind::TimedOut);
            root.close().await.unwrap();
        })
    }
}
