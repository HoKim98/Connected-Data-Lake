//! process::Shared's local FIFO and Signal, with the original PCM queue bound.

use alloc::{collections::VecDeque, rc::Rc};
use core::cell::{Cell, RefCell};

use crate::sync::Signal;

struct Shared<T> {
    capacity: usize,
    senders: Cell<usize>,
    receiver: Cell<bool>,
    values: RefCell<VecDeque<T>>,
    signal: Signal,
}

pub struct Sender<T>(Rc<Shared<T>>);
pub struct Receiver<T>(Rc<Shared<T>>);

#[derive(Debug)]
pub enum SendError<T> {
    Full(T),
    Closed(T),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TryRecvError {
    Empty,
    Closed,
}

pub fn channel<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
    let shared = Rc::new(Shared {
        capacity,
        senders: Cell::new(1),
        receiver: Cell::new(true),
        values: RefCell::new(VecDeque::new()),
        signal: Signal::default(),
    });
    (Sender(shared.clone()), Receiver(shared))
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        self.0.senders.set(self.0.senders.get() + 1);
        Self(self.0.clone())
    }
}

impl<T> Sender<T> {
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity
    }

    pub fn try_send(&self, value: T) -> Result<(), SendError<T>> {
        if !self.0.receiver.get() {
            return Err(SendError::Closed(value));
        }
        let mut values = self.0.values.borrow_mut();
        if values.len() >= self.0.capacity {
            return Err(SendError::Full(value));
        }
        values.push_back(value);
        drop(values);
        self.0.signal.notify();
        Ok(())
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let senders = self.0.senders.get() - 1;
        self.0.senders.set(senders);
        if senders == 0 {
            self.0.signal.notify();
        }
    }
}

impl<T> Receiver<T> {
    pub fn try_recv(&self) -> Result<T, TryRecvError> {
        if let Some(value) = self.0.values.borrow_mut().pop_front() {
            Ok(value)
        } else if self.0.senders.get() == 0 {
            Err(TryRecvError::Closed)
        } else {
            Err(TryRecvError::Empty)
        }
    }

    pub async fn receive(&self) -> Option<T> {
        loop {
            let generation = self.0.signal.generation();
            match self.try_recv() {
                Ok(value) => return Some(value),
                Err(TryRecvError::Closed) => return None,
                Err(TryRecvError::Empty) => {
                    self.0.signal.changed(generation).await;
                }
            }
        }
    }
}

impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        self.0.receiver.set(false);
        self.0.values.borrow_mut().clear();
    }
}
