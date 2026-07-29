#![cfg(all(feature = "builtins-time", feature = "runtime", feature = "std"))]

use std::time::Duration;

use wasm_direct_core::builtins;

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_builtins_time_sleep_once() {
    ::wasm_direct_core::block_on(async move {
        let duration = Duration::from_millis(10);
        builtins::time::sleep(duration).await.unwrap();
        Ok(())
    })
}

#[cfg(all(any(feature = "edma-io-uring", feature = "edma-tokio"), not(miri)))]
#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_builtins_time_sleep_parallel() {
    use std::time::Instant;

    use futures::{TryStreamExt, stream::FuturesUnordered};

    // Define
    let duration = Duration::from_millis(10);
    let num_batches = 10;

    ::wasm_direct_core::block_on(async move {
        // Join
        let futures = FuturesUnordered::new();
        let instant = Instant::now();
        for _ in 0..num_batches {
            let future = builtins::time::sleep(duration);
            futures.push(future)
        }
        futures.try_collect::<()>().await.unwrap();

        // Validate
        assert!(instant.elapsed() >= duration);
        assert!(instant.elapsed() < 2 * duration);
        Ok(())
    })
}
