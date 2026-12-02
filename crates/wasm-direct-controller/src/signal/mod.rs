//! The signal owner of the controller: the stop a service manager sends.

mod consts;

use core::pin::pin;

use wasm_direct_core::{
    builtins::pipe,
    fd::RawFd,
    futures::future::{Either, join3, select},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    signal::SignalFd,
};

use self::consts::QUEUE;

// 교시: "제거 과정엔 종료 과정이 당연히 포함된다." and "수동 업데이트와 삭제는
// 패키지 관리자에 의해 기능하므로, 별도로 구현할 필요가 없다."
/// The signal owner of the controller: it waits on the eDMA read of the
/// signal descriptor of wasm-direct-core for SIGINT, SIGQUIT or SIGTERM, the
/// stop of a service manager and of a package removal or upgrade, and hands
/// the root owner `Ok(())`, so the controller ends through the stop of every
/// subsystem owner and every drive leaves with it.
pub struct Signal {
    queue: TypedPipe2<Option<()>>,
    signals: SignalFd,
}

impl Signal {
    /// Takes SIGINT, SIGQUIT and SIGTERM of the controller into the signal
    /// descriptor of wasm-direct-core and opens the pipe of its stop.
    pub async fn open() -> Result<Self> {
        let signals = SignalFd::new()?;
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Self { queue, signals })
    }

    /// The stop of the signal owner, for the end of the controller through
    /// another stop.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(None).await }
    }

    /// Waits on the eDMA reads of the signal descriptor and of the pipe of
    /// its stop: a signal hands the root owner its outcome and the owner
    /// waits on for its stop; then both descriptors close through one eDMA
    /// work each.
    pub async fn run(self, root: TypedTx<Result<()>, RawFd>) -> Result<()> {
        let stopped = {
            let signaled = pin!(self.signals.next());
            let stopped = pin!(self.queue.rx.next());
            match select(signaled, stopped).await {
                Either::Left((signal, stopped)) => {
                    let sent = root.send(signal.map(|_| ())).await;
                    sent.and(stopped.await.map(drop))
                }
                Either::Right((stopped, _)) => stopped.map(drop),
            }
        };
        // The three descriptors close independently, so their eDMA works run
        // at once rather than one after another.
        let (signals, rx, tx) = join3(
            self.signals.close(),
            self.queue.rx.close(),
            self.queue.tx.close(),
        )
        .await;
        stopped.and(signals).and(rx).and(tx)
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::{
        RuntimeBuilder, builtins::pipe, default::TryDefault, error::ErrorKind,
        futures::future::join, pipe::TypedPipe2, result::Result,
    };

    use super::Signal;

    /// The stop of the controller through another owner ends the signal
    /// owner and closes its descriptors; a second signal owner of the process
    /// answers `AlreadyExists` while the first one stands, and a new one
    /// opens once the first one closes.
    #[test]
    fn stop_ends_the_signal_owner() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            for _ in 0..2 {
                let signal = Signal::open().await.unwrap();
                let second = Signal::open().await.map(|_| ()).unwrap_err();
                assert_eq!(*second.kind(), ErrorKind::AlreadyExists);
                let stop = signal.stop();
                let (ended, stopped) =
                    join(signal.run(root.tx.detach()), stop).await;
                ended.unwrap();
                stopped.unwrap();
            }
            root.rx.close().await.unwrap();
            root.tx.close().await.unwrap();
        })
    }
}
