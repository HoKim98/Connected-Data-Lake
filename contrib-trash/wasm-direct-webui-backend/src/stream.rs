// 교시: "VPN 홀펀칭 외 목적의 중계란 없다."
//! Deadlines for controller rendezvous metadata.
use core::{future::Future, pin::pin, time::Duration};
use wasm_direct_core::{
    builtins,
    error::bail,
    futures::future::{Either, select},
    result::Result,
};

pub async fn bounded<T>(
    seconds: u64,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let work = pin!(work);
    let deadline = pin!(async {
        wasm_direct_core::future::yield_now().await;
        builtins::time::sleep(Duration::from_secs(seconds)).await
    });
    match select(work, deadline).await {
        Either::Left((answer, _)) => answer,
        Either::Right((answer, _)) => {
            answer?;
            bail!(TimedOut, "the stream connection timed out");
        }
    }
}
