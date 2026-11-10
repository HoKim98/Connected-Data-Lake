//! Local ownership across eDMA completions, following the TLS writer lock.

use alloc::vec::Vec;
use core::{
    cell::{Cell, RefCell},
    ops::{Deref, DerefMut},
    task::{Poll, Waker},
};

use wasm_direct_core::futures::future::poll_fn;

#[derive(Default)]
pub struct Signal {
    generation: Cell<u64>,
    next: Cell<u64>,
    waiting: RefCell<Vec<(u64, Waker)>>,
}

// Like the core MutexGuard, a registration owns its release. A timer/select
// can drop a waiting future without a notification ever arriving afterwards.
struct Registration<'a> {
    signal: &'a Signal,
    id: u64,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.signal
            .waiting
            .borrow_mut()
            .retain(|(id, _)| *id != self.id);
    }
}

impl Signal {
    pub fn generation(&self) -> u64 {
        self.generation.get()
    }

    pub fn notify(&self) {
        self.generation.set(self.generation.get().wrapping_add(1));
        for (_, waker) in core::mem::take(&mut *self.waiting.borrow_mut()) {
            waker.wake();
        }
    }

    pub async fn changed(&self, generation: u64) {
        let id = self.next.get();
        self.next.set(id.wrapping_add(1));
        let _registration = Registration { signal: self, id };
        poll_fn(|cx| {
            if self.generation.get() != generation {
                return Poll::Ready(());
            }
            let mut waiting = self.waiting.borrow_mut();
            if let Some((_, waker)) =
                waiting.iter_mut().find(|(key, _)| *key == id)
            {
                waker.clone_from(cx.waker());
            } else {
                waiting.push((id, cx.waker().clone()));
            }
            Poll::Pending
        })
        .await
    }
}

pub struct Lock<T> {
    value: RefCell<Option<T>>,
    signal: Signal,
}

impl<T> Lock<T> {
    pub fn new(value: T) -> Self {
        Self {
            value: RefCell::new(Some(value)),
            signal: Signal::default(),
        }
    }

    pub async fn lock(&self) -> Guard<'_, T> {
        loop {
            let generation = self.signal.generation();
            if let Some(value) = self.value.borrow_mut().take() {
                return Guard {
                    lock: self,
                    value: Some(value),
                };
            }
            self.signal.changed(generation).await;
        }
    }
}

pub struct Guard<'a, T> {
    lock: &'a Lock<T>,
    value: Option<T>,
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value.as_ref().unwrap()
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value.as_mut().unwrap()
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        *self.lock.value.borrow_mut() = self.value.take();
        self.lock.signal.notify();
    }
}
