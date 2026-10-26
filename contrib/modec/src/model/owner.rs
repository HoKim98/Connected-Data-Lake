//! process::Manager ownership applied to model sockets. A canceled request
//! remains owned until its eDMA receive is retired and close completes.

use alloc::{
    boxed::Box,
    collections::VecDeque,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use anyhow::{Result, ensure};
use core::{
    cell::{Cell, RefCell},
    pin::pin,
};
use serde_json::Value;
use wasm_direct_core::{
    error::ErrorKind,
    future::DynFuture,
    futures::{StreamExt, future::select, stream::FuturesUnordered},
};

use super::{Budget, Request, Transport};
use crate::{config::Stage, process, response::Model, sync::Signal};

struct Job {
    endpoint: String,
    method: String,
    path: String,
    body: Option<Value>,
    stream_json: bool,
    budget: Budget,
    cancelled: Cell<bool>,
    result: RefCell<Option<wasm_direct_core::result::Result<Value>>>,
    signal: Signal,
}

impl Job {
    fn cancel(&self) {
        self.cancelled.set(true);
        self.signal.notify();
    }

    async fn stopped(&self) {
        loop {
            let generation = self.signal.generation();
            if self.cancelled.get() {
                return;
            }
            self.signal.changed(generation).await;
        }
    }
}

#[derive(Default)]
struct Shared {
    closed: Cell<bool>,
    pending: RefCell<VecDeque<Rc<Job>>>,
    active: RefCell<Vec<Rc<Job>>>,
    cleanup_errors: RefCell<Vec<String>>,
    signal: Signal,
}

struct Pending(Rc<Job>, Rc<Shared>);
impl Drop for Pending {
    fn drop(&mut self) {
        self.0.cancel();
        self.1.signal.notify();
    }
}

#[derive(Clone)]
pub struct Client(Rc<Shared>);

impl Client {
    async fn request(
        &self,
        stage: &Stage,
        method: &str,
        path: &str,
        body: Option<Value>,
        budget: Budget,
    ) -> Result<Value> {
        ensure!(!self.0.closed.get(), "Model request owner is closed");
        budget.remaining().await?;
        ensure!(!self.0.closed.get(), "Model request owner is closed");
        let job = Rc::new(Job {
            endpoint: stage.endpoint.clone(),
            method: method.into(),
            path: path.into(),
            body,
            stream_json: stage
                .parameters
                .get("stream_json")
                .and_then(Value::as_bool)
                == Some(true),
            budget,
            cancelled: Cell::new(false),
            result: RefCell::new(None),
            signal: Signal::default(),
        });
        let _pending = Pending(job.clone(), self.0.clone());
        self.0.active.borrow_mut().push(job.clone());
        self.0.pending.borrow_mut().push_back(job.clone());
        self.0.signal.notify();
        loop {
            let generation = job.signal.generation();
            if let Some(result) = job.result.borrow_mut().take() {
                return Ok(result?);
            }
            job.signal.changed(generation).await;
        }
    }

    pub fn close(&self) {
        self.0.closed.set(true);
        for job in self.0.active.borrow().iter() {
            job.cancel();
        }
        self.0.signal.notify();
    }
}

pub struct Manager(Rc<Shared>);
impl Manager {
    pub fn new() -> (Self, Client) {
        let shared = Rc::new(Shared::default());
        (Self(shared.clone()), Client(shared))
    }

    /// Drive alongside its consumers; close the client and await this owner
    /// before the service returns. Stage budgets retain their original values.
    pub async fn serve(self) -> Result<()> {
        let mut running = FuturesUnordered::<DynFuture<'static, ()>>::new();
        loop {
            let generation = self.0.signal.generation();
            while let Some(job) = self.0.pending.borrow_mut().pop_front() {
                let shared = self.0.clone();
                running.push(Box::pin(async move {
                    let result = if job.cancelled.get() {
                        Err(ErrorKind::Interrupted.into())
                    } else {
                        let (result, closed) = Request {
                            endpoint: &job.endpoint,
                            method: &job.method,
                            path: &job.path,
                            body: job.body.as_ref(),
                            stream_json: job.stream_json,
                        }
                        .owned(job.budget, job.stopped())
                        .await;
                        if let Err(error) = &closed {
                            shared
                                .cleanup_errors
                                .borrow_mut()
                                .push(error.to_string());
                        }
                        result.and_then(|value| closed.map(|()| value))
                    };
                    *job.result.borrow_mut() = Some(result);
                    shared
                        .active
                        .borrow_mut()
                        .retain(|other| !Rc::ptr_eq(other, &job));
                    job.signal.notify();
                }));
            }
            if running.is_empty() {
                if self.0.closed.get() {
                    break;
                }
                self.0.signal.changed(generation).await;
            } else {
                let changed = pin!(self.0.signal.changed(generation));
                let next = pin!(running.next());
                let _ = select(next, changed).await;
            }
        }
        let errors = self.0.cleanup_errors.borrow();
        ensure!(
            errors.is_empty(),
            "Model socket cleanup failed: {}",
            errors.join("; ")
        );
        Ok(())
    }
}

pub struct Session<'a> {
    pub requests: &'a Client,
    pub processes: &'a process::Client,
    pub directory: &'a str,
}

impl Model for Session<'_> {
    async fn http(
        &self,
        stage: &Stage,
        method: &str,
        path: &str,
        body: Option<Value>,
        deadline: Budget,
    ) -> Result<Value> {
        // GUI adapters already retain their child in process::Manager.
        if stage
            .parameters
            .get("gui_adapter")
            .and_then(Value::as_str)
            .is_some()
        {
            Transport {
                processes: self.processes,
                directory: self.directory,
            }
            .http(stage, method, path, body, deadline)
            .await
        } else {
            self.requests
                .request(stage, method, path, body, deadline)
                .await
        }
    }
}
