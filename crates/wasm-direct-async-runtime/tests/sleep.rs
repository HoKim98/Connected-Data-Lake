#![feature(future_join)]

mod common;

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use wasm_direct_async_runtime::{
    dma::DMATask,
    ops::{self, DMAClient},
};

use crate::common::rt::block_on_scope;

struct Sleep {
    completed: bool,
    output: Option<()>,
    seconds: usize,
    task: Option<DMATask>,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        assert!(!self.completed);
        if self.task.is_none() {
            self.sleep(cx)
        } else {
            match self.output.take() {
                Some(()) => self.sleep(cx),
                None => Poll::Pending,
            }
        }
    }
}

impl Sleep {
    fn sleep(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.seconds == 0 {
            self.completed = true;
            return Poll::Ready(());
        }
        self.seconds -= 1;

        let ret = &mut self.output;
        self.task = cx.sleep(Duration::from_millis(100), ret);
        Poll::Pending
    }
}

#[test]
fn test_ops_sleep() {
    block_on_scope(move |rt| {
        let fut = Sleep {
            completed: false,
            output: None,
            seconds: 2,
            task: None,
        };

        let instant = Instant::now();
        {
            rt.block_on(fut);
        }
        let elapsed = instant.elapsed();
        drop(rt);

        assert!(elapsed > Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(300), "{elapsed:?}");
    })
}

#[test]
fn test_ops_sleep_local() {
    block_on_scope(move |rt| {
        let fut = Sleep {
            completed: false,
            output: None,
            seconds: 2,
            task: None,
        };

        let rt = rt.local();
        let instant = Instant::now();
        {
            rt.block_on(fut);
        }
        let elapsed = instant.elapsed();
        drop(rt);

        assert!(elapsed > Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(300), "{elapsed:?}");
    })
}

#[test]
fn test_ops_sleep_join() {
    block_on_scope(move |rt| {
        let fut1 = Sleep {
            completed: false,
            output: None,
            seconds: 2,
            task: None,
        };
        let fut2 = Sleep {
            completed: false,
            output: None,
            seconds: 1,
            task: None,
        };
        let fut_join = ::std::future::join!(fut1, fut2);

        let instant = Instant::now();
        {
            rt.block_on(fut_join);
        }
        let elapsed = instant.elapsed();
        drop(rt);

        assert!(elapsed > Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(300), "{elapsed:?}");
    })
}

#[test]
fn test_ops_sleep_fn() {
    block_on_scope(move |rt| {
        let fut = ops::sleep(Duration::from_millis(200));

        let instant = Instant::now();
        {
            rt.block_on(fut);
        }
        let elapsed = instant.elapsed();
        drop(rt);

        assert!(elapsed > Duration::from_millis(200), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(300), "{elapsed:?}");
    })
}
