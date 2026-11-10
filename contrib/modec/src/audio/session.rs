//! Original during_call cancellation over the existing local Signal.

use alloc::{rc::Rc, string::String};
use core::{
    cell::{Cell, RefCell},
    future::Future,
    pin::pin,
};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use wasm_direct_core::futures::future::{Either, select};

use crate::sync::Signal;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Call {
    pub sender: String,
    pub session: String,
}

struct State {
    value: RefCell<Option<Call>>,
    senders: Cell<usize>,
    signal: Signal,
}

pub struct CallSender(Rc<State>);

#[derive(Clone)]
pub struct Calls(Rc<State>);

pub fn calls() -> (CallSender, Calls) {
    let shared = Rc::new(State {
        value: RefCell::new(None),
        senders: Cell::new(1),
        signal: Signal::default(),
    });
    (CallSender(shared.clone()), Calls(shared))
}

impl Clone for CallSender {
    fn clone(&self) -> Self {
        self.0.senders.set(self.0.senders.get() + 1);
        Self(self.0.clone())
    }
}

impl CallSender {
    pub fn set(&self, call: Option<Call>) {
        *self.0.value.borrow_mut() = call;
        self.0.signal.notify();
    }
}

impl Drop for CallSender {
    fn drop(&mut self) {
        let senders = self.0.senders.get() - 1;
        self.0.senders.set(senders);
        if senders == 0 {
            self.0.signal.notify();
        }
    }
}

impl Calls {
    pub fn current(&self) -> Option<Call> {
        self.0.value.borrow().clone()
    }

    pub fn closed(&self) -> bool {
        self.0.senders.get() == 0
    }
}

pub async fn during_call<T>(
    calls: &Calls,
    expected: &Call,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    ensure!(
        calls.current().as_ref() == Some(expected),
        "Audio input belongs to an expired call"
    );
    let work = pin!(work);
    let mut work = work;
    loop {
        let generation = calls.0.signal.generation();
        ensure!(!calls.closed(), "Call state actor stopped");
        ensure!(
            calls.current().as_ref() == Some(expected),
            "Audio work canceled because its call ended"
        );
        let changed = pin!(calls.0.signal.changed(generation));
        match select(changed, work.as_mut()).await {
            Either::Left(_) => {}
            Either::Right((result, _)) => return result,
        }
    }
}
