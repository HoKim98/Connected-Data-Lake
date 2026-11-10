//! Original run_device order, intervals and command deadlines over eDMA.

use alloc::{
    format,
    rc::Rc,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    pin::pin,
    sync::atomic::AtomicBool,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    futures::{
        channel::oneshot,
        future::{Either, select},
    },
};

use crate::{
    Journal, Request,
    audio::{
        self, Binding, Call, CallSender, Port, Receiver, Sender, TryRecvError,
    },
    channel::Content,
    model::Budget,
    modem::{Modem, ok},
    network::now_ms,
    sync::Signal,
};

use super::{messages, voice_call};

type Reply = oneshot::Sender<core::result::Result<Value, String>>;
enum Job {
    At(String, Reply),
    Send(String, String, Reply),
}

struct State {
    account: String,
    journal: Journal,
    stopped: Cell<bool>,
    ready: Cell<bool>,
    failure: RefCell<Option<String>>,
    changed: Signal,
}

/// The original AT and SMS job sender. Its device has one operation owner.
#[derive(Clone)]
pub struct Client {
    jobs: Sender<Job>,
    state: Rc<State>,
}

impl Client {
    pub fn account(&self) -> &str {
        &self.state.account
    }

    pub(crate) fn journal(&self) -> &Journal {
        &self.state.journal
    }

    pub(crate) fn generation(&self) -> u64 {
        self.state.changed.generation()
    }

    pub(crate) async fn changed(&self, generation: u64) {
        self.state.changed.changed(generation).await;
    }

    pub(crate) fn notify(&self) {
        self.state.changed.notify();
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.state.stopped.get()
    }

    pub async fn stopped(&self) {
        loop {
            let generation = self.generation();
            if self.is_stopped() {
                return;
            }
            self.changed(generation).await;
        }
    }

    pub fn stop(&self) {
        self.state.stopped.set(true);
        self.state.changed.notify();
    }

    pub fn ready(&self) -> bool {
        self.state.ready.get() && !self.state.stopped.get()
    }

    pub async fn started(&self) -> Result<()> {
        if self.ready() {
            return Ok(());
        }
        // The original service allows 30 seconds for device initialization.
        Budget::after(30_000)
            .await?
            .run(async {
                loop {
                    let generation = self.state.changed.generation();
                    if self.state.stopped.get() {
                        return Err(ErrorKind::BrokenPipe.into());
                    }
                    if self.state.ready.get() {
                        return Ok(());
                    }
                    self.state.changed.changed(generation).await;
                }
            })
            .await
            .with_context(|| {
                self.state
                    .failure
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| "Device startup failed".into())
            })
    }

    fn submit(&self, job: Job) -> Result<()> {
        ensure!(!self.state.stopped.get(), "Device actor stopped");
        self.jobs
            .try_send(job)
            .map_err(|_| anyhow::anyhow!("Device actor stopped"))
    }

    pub async fn at(&self, command: &str) -> Result<Value> {
        let (reply, received) = oneshot::channel();
        self.submit(Job::At(command.into(), reply))?;
        received
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .map_err(anyhow::Error::msg)
    }

    pub async fn send_sms(&self, number: &str, text: &str) -> Result<Value> {
        let (reply, received) = oneshot::channel();
        self.submit(Job::Send(number.into(), text.into(), reply))?;
        received
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .map_err(anyhow::Error::msg)
    }
}

/// The Host supplies an exclusively opened AT port. The PCM worker receives
/// the same call sender and flow flag; no serial I/O leaves the eDMA engine.
pub struct Device<P: Port> {
    account: String,
    modem: Option<Modem<P>>,
    journal: Journal,
    jobs: Receiver<Job>,
    state: Rc<State>,
    calls: CallSender,
    flow: Arc<AtomicBool>,
    audio: Binding,
}

impl<P: Port> Drop for Device<P> {
    fn drop(&mut self) {
        self.state.ready.set(false);
        self.state.stopped.set(true);
        self.state.changed.notify();
        self.calls.set(None);
    }
}

impl<P: Port> Device<P> {
    pub fn new(
        account: String,
        journal: Journal,
        audio: Binding,
        calls: CallSender,
        flow: Arc<AtomicBool>,
        port: P,
    ) -> Result<(Client, Self)> {
        ensure!(!account.is_empty(), "Device account is required");
        audio.validate()?;
        Ok(Self::prepared(account, journal, audio, calls, flow, port))
    }

    pub(crate) fn prepared(
        account: String,
        journal: Journal,
        audio: Binding,
        calls: CallSender,
        flow: Arc<AtomicBool>,
        port: P,
    ) -> (Client, Self) {
        // std::mpsc::channel in the original actor has no capacity bound.
        let (jobs, received) = audio::channel(usize::MAX);
        let state = Rc::new(State {
            account: account.clone(),
            journal: journal.clone(),
            stopped: Cell::new(false),
            ready: Cell::new(false),
            failure: RefCell::new(None),
            changed: Signal::default(),
        });
        (
            Client {
                jobs,
                state: state.clone(),
            },
            Self {
                account,
                modem: Some(Modem::new(port)),
                journal,
                jobs: received,
                state,
                calls,
                flow,
                audio,
            },
        )
    }

    /// Close a prepared port if its paired PCM worker cannot start.
    pub async fn close(mut self) -> Result<()> {
        self.modem
            .take()
            .context("Device port absent")?
            .close()
            .await
    }

    pub async fn run(mut self) -> Result<()> {
        let mut modem = self.modem.take().context("Device port absent")?;
        let result = {
            let work = pin!(self.run_device(&mut modem));
            let stopped = pin!(async {
                loop {
                    let generation = self.state.changed.generation();
                    if self.state.stopped.get() {
                        return;
                    }
                    self.state.changed.changed(generation).await;
                }
            });
            match select(work, stopped).await {
                Either::Left((result, _)) => result,
                Either::Right(_) => Ok(()),
            }
        };
        if let Err(error) = &result {
            *self.state.failure.borrow_mut() = Some(error.to_string());
        }
        self.state.ready.set(false);
        self.state.stopped.set(true);
        self.state.changed.notify();
        self.calls.set(None);
        let closed = modem.close().await;
        result.and(closed)
    }

    async fn run_device(&self, modem: &mut Modem<P>) -> Result<()> {
        modem.drain().await?;
        for command in [
            "AT",
            "ATE0",
            "AT+CMEE=2",
            "AT+CLIP=1",
            "AT+CMGF=1",
            "AT+CSCS=\"GSM\"",
            "AT+CNMI=2,1,0,0,0",
        ] {
            let response = modem.cmd(command, Duration::from_secs(3)).await?;
            audio::update_flow(&response, &self.flow);
            ensure!(ok(&response), "Device initialization failed: {command}");
        }
        for command in &self.audio.initialization {
            let response = modem.cmd(command, Duration::from_secs(3)).await?;
            audio::update_flow(&response, &self.flow);
            ensure!(
                ok(&response),
                "Native PCM initialization failed: {command}: {response}"
            );
        }
        let baseline =
            modem.cmd("AT+CMGL=\"ALL\"", Duration::from_secs(3)).await?;
        audio::update_flow(&baseline, &self.flow);
        ensure!(ok(&baseline), "Initial message inbox read failed");
        self.journal
            .prime_transport(
                &self.account,
                &messages(&baseline)
                    .into_iter()
                    .map(|(sender, id, _)| format!("{sender}:{id}"))
                    .collect::<Vec<_>>(),
            )
            .await
            .context("Persist initial modem inbox baseline")?;
        self.state.ready.set(true);
        self.state.changed.notify();

        let mut active: Option<Call> = None;
        let mut active_index = None;
        let mut sms_due = now_ms().await?;
        let mut calls_due = sms_due;
        loop {
            loop {
                match self.jobs.try_recv() {
                    Ok(Job::At(command, reply)) => {
                        let result = modem
                            .cmd(&command, Duration::from_secs(10))
                            .await
                            .map(|response| {
                                audio::update_flow(&response, &self.flow);
                                json!({"command":command,"response":response})
                            })
                            .map_err(|error| error.to_string());
                        if reply.send(result).is_err() {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to answer a device request"
                            );
                        }
                    }
                    Ok(Job::Send(number, text, reply)) => {
                        let result = modem
                            .send_sms(&number, &text)
                            .await
                            .map(|response| {
                                audio::update_flow(&response, &self.flow);
                                json!({"modem_response":response})
                            })
                            .map_err(|error| error.to_string());
                        if reply.send(result).is_err() {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to answer a device request"
                            );
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Closed) => return Ok(()),
                }
            }
            if now_ms().await? >= calls_due {
                calls_due = now_ms().await?.saturating_add(500);
                let response =
                    modem.cmd("AT+CLCC", Duration::from_secs(2)).await?;
                audio::update_flow(&response, &self.flow);
                ensure!(ok(&response), "Call state query failed");
                match voice_call(&response) {
                    Some((index, sender, state)) => {
                        if matches!(state, 4 | 5) {
                            let answer = modem
                                .cmd("ATA", Duration::from_secs(3))
                                .await?;
                            audio::update_flow(&answer, &self.flow);
                            ensure!(
                                ok(&answer),
                                "Incoming call could not be answered"
                            );
                        }
                        if active_index != Some(index)
                            || active
                                .as_ref()
                                .is_none_or(|call| call.sender != sender)
                        {
                            let session = builtins::clock::wall_clock_now()
                                .await?
                                .as_nanosecond()
                                .to_string();
                            active = Some(Call { sender, session });
                            active_index = Some(index);
                            self.calls.set(active.clone());
                        }
                    }
                    None => {
                        active_index = None;
                        if active.take().is_some() {
                            self.calls.set(None);
                        }
                    }
                }
            }
            if now_ms().await? >= sms_due {
                sms_due = now_ms().await?.saturating_add(3000);
                let response = modem
                    .cmd("AT+CMGL=\"ALL\"", Duration::from_secs(3))
                    .await?;
                audio::update_flow(&response, &self.flow);
                ensure!(ok(&response), "Message inbox query failed");
                for (sender, id, text) in messages(&response) {
                    if !text.trim().is_empty() {
                        let key = format!("{sender}:{id}");
                        let request = Request {
                            transport: "sms".into(),
                            account: self.account.clone(),
                            conversation: self.account.clone(),
                            sender,
                            message_id: id,
                            text,
                            result_schema: None,
                            read_only: false,
                        };
                        if self
                            .journal
                            .incoming(&self.account, &key, &request)
                            .await?
                        {
                            self.journal
                                .describe(
                                    &request,
                                    &Content {
                                        text: request.text.clone(),
                                        files: Vec::new(),
                                    },
                                )
                                .await?;
                            self.state.changed.notify();
                        }
                    }
                }
            }
            builtins::time::sleep(Duration::from_millis(20)).await?;
        }
    }
}
