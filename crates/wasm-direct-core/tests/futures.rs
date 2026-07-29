#![cfg(all(feature = "builtins-time", feature = "runtime", feature = "std"))]

use std::{sync::Arc, time::Duration};

use futures::{
    FutureExt, StreamExt, channel::oneshot, join, lock::Mutex,
    stream::FuturesUnordered,
};
use wasm_direct_core::{builtins::time::sleep, runtime::spawn_local};

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_futures_mutex() {
    ::wasm_direct_core::block_on(async move {
        let mutex = Arc::new(Mutex::new(0));

        let f1 = {
            let mutex = mutex.clone();
            async move {
                sleep(Duration::from_millis(200)).await.unwrap();
                *mutex.lock().await += 1;
            }
        };
        let f2 = {
            let mutex = mutex.clone();
            async move {
                *mutex.lock().await += 1;
            }
        };

        join!(f1, f2);

        assert_eq!(*mutex.lock().await, 2);
        Ok(())
    })
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_futures_oneshot() {
    ::wasm_direct_core::block_on(async move {
        let (tx, rx) = oneshot::channel();

        let data = "hello world";
        let send = async move {
            sleep(Duration::from_millis(200)).await.unwrap();
            let _ = tx.send(data.to_owned()).unwrap();
        };
        let recv = async move {
            let data = rx.map(|result| result.unwrap()).await;
            assert_eq!(data.as_str(), data);
        };

        join!(send, recv);
        Ok(())
    })
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_futures_oneshot_spawned() {
    ::wasm_direct_core::block_on(async move {
        let (tx, rx) = oneshot::channel();

        let data = "hello world";
        let send = spawn_local(async move {
            sleep(Duration::from_millis(200)).await.unwrap();
            let _ = tx.send(data.to_owned()).unwrap();
        });
        let recv = spawn_local(async move {
            let data = rx.map(|result| result.unwrap()).await;
            assert_eq!(data.as_str(), data);
        });

        join!(send, recv);
        Ok(())
    })
}

#[cfg_attr(not(miri), ::serial_test::file_serial(block_on))]
#[test]
fn test_futures_unordered() {
    ::wasm_direct_core::block_on(async move {
        let mutex = Arc::new(Mutex::new(0));

        let f1 = {
            let mutex = mutex.clone();
            async move {
                sleep(Duration::from_millis(200)).await.unwrap();
                *mutex.lock().await += 1;
            }
        };
        let f2 = {
            let mutex = mutex.clone();
            async move {
                *mutex.lock().await += 1;
            }
        };

        let futures = vec![f1.boxed(), f2.boxed()];
        futures
            .into_iter()
            .collect::<FuturesUnordered<_>>()
            .collect::<()>()
            .await;

        assert_eq!(*mutex.lock().await, 2);
        Ok(())
    })
}
