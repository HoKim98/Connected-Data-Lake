mod common;

use std::{sync::Arc, time::Duration};

use futures::{
    FutureExt, StreamExt, channel::oneshot, join, lock::Mutex, stream::FuturesUnordered, try_join,
};
use wasm_direct_async_runtime::ops::{self, spawn};

use crate::common::rt::block_on_scope_async;

#[test]
fn test_futures_mutex() {
    block_on_scope_async(async move {
        let mutex = Arc::new(Mutex::new(0));

        let f1 = {
            let mutex = mutex.clone();
            async move {
                ops::sleep(Duration::from_millis(200)).await;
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
    })
}

#[test]
fn test_futures_oneshot() {
    block_on_scope_async(async move {
        let (tx, rx) = oneshot::channel();

        let data = "hello world";
        let send = async move {
            ops::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(data.to_owned()).unwrap();
        };
        let recv = async move {
            let data = rx.map(|result| result.unwrap()).await;
            assert_eq!(data.as_str(), data);
        };

        join!(send, recv);
    })
}

#[test]
fn test_futures_oneshot_spawned() {
    block_on_scope_async(async move {
        let (tx, rx) = oneshot::channel();

        let data = "hello world";
        let send = spawn(async move {
            ops::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(data.to_owned()).unwrap();
        });
        let recv = spawn(async move {
            let data = rx.map(|result| result.unwrap()).await;
            assert_eq!(data.as_str(), data);
        });

        try_join!(send, recv).unwrap();
    })
}

#[test]
fn test_futures_unordered() {
    block_on_scope_async(async move {
        let mutex = Arc::new(Mutex::new(0));

        let f1 = {
            let mutex = mutex.clone();
            async move {
                ops::sleep(Duration::from_millis(200)).await;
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
    })
}
