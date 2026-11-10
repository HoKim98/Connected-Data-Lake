//! Desktop/modec/src/service.rs::serve over the existing eDMA workers.
//! Port, call and process owners are joined before the service returns.

use alloc::{
    rc::Rc,
    string::{String, ToString},
    sync::Arc,
};
use core::{pin::pin, sync::atomic::AtomicBool, time::Duration};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    futures::{
        channel::oneshot,
        future::{Either, join, select},
    },
};
use wasm_direct_fs::Filesystem;

use crate::{
    Journal,
    audio::{self, Calls, Playback, Port, Receiver, Sender, Utterance},
    model::{self, Budget, Session},
    policy::Policy,
    process::{self, Manager},
    settings::Settings,
};

use super::{Device, Handler};

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub device: String,
    pub speech_endpoint: String,
    pub directory: String,
    pub scratch: String,
    pub concurrency: usize,
    pub poll_ms: u64,
}

pub struct Service<P: Port, Q: Port> {
    fs: Filesystem,
    bindings: Bindings,
    handler: Rc<Handler>,
    device: Device<P>,
    pcm: Q,
    audio: audio::Binding,
    calls: Calls,
    flow: Arc<AtomicBool>,
    playback: Sender<Playback>,
    playback_jobs: Receiver<Playback>,
    incoming: Receiver<Utterance>,
    events: Sender<Utterance>,
    processes: process::Client,
    manager: Manager,
    models: model::Client,
    model_owner: model::Manager,
}

pub(super) struct Prepared {
    pub audio: audio::Binding,
    journal: Journal,
    manager: Manager,
    processes: process::Client,
}

pub(super) async fn prepare(
    fs: Filesystem,
    subject: &str,
    bindings: &Bindings,
) -> Result<Prepared> {
    ensure!(!bindings.device.is_empty(), "Device account is required");
    // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
    diagnostic(json!({"channel":"sms","opening":"settings"})).await?;
    let config = Settings::read(fs, subject)
        .await?
        .config
        .context("Response configuration absent")?;
    diagnostic(json!({"channel":"sms","opening":"policy"})).await?;
    Policy::compile(&config).await?;
    diagnostic(json!({"channel":"sms","opening":"audio"})).await?;
    let audio: audio::Binding = serde_json::from_value(
        config
            .routing
            .response
            .parameters
            .get("audio_input")
            .cloned()
            .context("Native PCM input binding required")?,
    )?;
    audio.validate()?;
    let journal = Journal::open(fs, subject).await?;
    let (manager, processes) = Manager::new(
        bindings.scratch.clone(),
        bindings.concurrency,
        Duration::from_millis(bindings.poll_ms),
    )?;
    Ok(Prepared {
        audio,
        journal,
        manager,
        processes,
    })
}

pub(super) async fn diagnostic(value: Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let count =
            builtins::pipe::write(rest, 2, rest.len() as u64, false).await?;
        ensure!(count > 0, "Service diagnostic output closed");
        rest = &rest[count as usize..];
    }
    Ok(())
}

impl<P: Port, Q: Port> Service<P, Q> {
    /// The Host provides its exclusively opened AT and PCM ports. Settings
    /// are read from wasm-direct-fs; no private socket or listener is exposed.
    pub async fn new(
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
        at: P,
        pcm: Q,
    ) -> Result<Self> {
        let prepared = match prepare(fs, subject, &bindings).await {
            Ok(prepared) => prepared,
            Err(error) => {
                let closed = join(at.close(), pcm.close()).await;
                for error in
                    [closed.0.err(), closed.1.err()].into_iter().flatten()
                {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close a port: {error}"
                    );
                }
                return Err(error);
            }
        };
        Self::prepared(fs, subject, bindings, prepared, at, pcm).await
    }

    pub(super) async fn prepared(
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
        prepared: Prepared,
        at: P,
        pcm: Q,
    ) -> Result<Self> {
        let Prepared {
            audio,
            journal,
            manager,
            processes,
        } = prepared;
        let (calls, current) = audio::calls();
        let flow = Arc::new(AtomicBool::new(true));
        let (client, device) = Device::prepared(
            bindings.device.clone(),
            journal,
            audio.clone(),
            calls,
            flow.clone(),
            at,
        );
        let handler = match Handler::new(subject, client) {
            Ok(handler) => Rc::new(handler),
            Err(error) => {
                let (device, pcm) = join(device.close(), pcm.close()).await;
                if let Err(error) = device {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close the device: {error}"
                    );
                }
                if let Err(error) = pcm {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close the PCM port: {error}"
                    );
                }
                return Err(error);
            }
        };
        // Original playback sender is unbounded; captured utterances use
        // the explicitly configured bound.
        let (playback, playback_jobs) = audio::channel(usize::MAX);
        let (events, incoming) = audio::channel(audio.maximum_queue);
        let (model_owner, models) = model::Manager::new();
        Ok(Self {
            fs,
            bindings,
            handler,
            device,
            pcm,
            audio,
            calls: current,
            flow,
            playback,
            playback_jobs,
            incoming,
            events,
            processes,
            manager,
            models,
            model_owner,
        })
    }

    pub fn handler(&self) -> Rc<Handler> {
        self.handler.clone()
    }

    pub fn processes(&self) -> process::Client {
        self.processes.clone()
    }

    pub fn models(&self) -> model::Client {
        self.models.clone()
    }

    pub(super) fn bindings(&self) -> &Bindings {
        &self.bindings
    }

    /// Stop through handler.device().stop(), then await this future. A
    /// request cancellation cannot leave a serial or process owner detached.
    pub async fn serve(self) -> Result<()> {
        let Self {
            fs,
            bindings,
            handler,
            device,
            pcm,
            audio,
            calls,
            flow,
            playback,
            playback_jobs,
            incoming,
            events,
            processes,
            manager,
            models,
            model_owner,
        } = self;
        let client = handler.device();
        let (pcm_ready, pcm_started) = oneshot::channel();
        let pcm_work = async {
            let result = audio::run(
                audio,
                calls.clone(),
                flow,
                playback_jobs,
                events,
                pcm_ready,
                pcm,
            )
            .await;
            client.stop();
            result
        };
        let at_work = async {
            let startup = async {
                Budget::after(5_000)
                    .await?
                    .run(async {
                        pcm_started
                            .await
                            .map_err(|_| ErrorKind::BrokenPipe.into())
                    })
                    .await
                    .context("PCM port startup failed")
            };
            let started =
                match select(pin!(startup), pin!(client.stopped())).await {
                    Either::Left((result, _)) => result,
                    Either::Right(_) => return device.close().await,
                };
            if let Err(error) = started {
                client.stop();
                if let Err(error) = device.close().await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close the device: {error}"
                    );
                }
                return Err(error);
            }
            // The original 30-second AT deadline begins after PCM startup.
            let (result, started) = join(device.run(), async {
                let result = client.started().await;
                if result.is_err() {
                    client.stop();
                }
                result
            })
            .await;
            result.and(started)
        };
        let requests = async {
            let work = async {
                while !client.ready() {
                    let generation = client.generation();
                    if client.is_stopped() {
                        return Ok(());
                    }
                    client.changed(generation).await;
                }
                let model = Session {
                    requests: &models,
                    processes: &processes,
                    directory: &bindings.directory,
                };
                let messages = async {
                    loop {
                        let generation = handler.changed.generation();
                        if let Err(error) = handler
                            .pending(&model, &processes, &bindings.directory)
                            .await
                        {
                            diagnostic(json!({"transport_failure":error.to_string(),"pending_retained":true})).await?;
                        }
                        // Match Discord's explicit wake while retaining the
                        // original provider scan and failure retry interval.
                        let changed = pin!(handler.changed.changed(generation));
                        let sleep =
                            pin!(builtins::time::sleep(Duration::from_secs(2)));
                        match select(changed, sleep).await {
                            Either::Left(_) => {}
                            Either::Right((result, _)) => result?,
                        }
                    }
                    #[allow(unreachable_code)]
                    Ok::<_, anyhow::Error>(())
                };
                let voice = async {
                    while let Some(event) = incoming.receive().await {
                        let expected = event.call.clone();
                        let result = handler
                            .utterance(
                                &model,
                                &processes,
                                &bindings.directory,
                                &bindings.speech_endpoint,
                                &calls,
                                &playback,
                                event,
                            )
                            .await;
                        diagnostic(match result {
                            Ok(value) => value,
                            Err(error) => json!({"request_failure":error.to_string(),"session":expected.session}),
                        }).await?;
                    }
                    Ok::<_, anyhow::Error>(())
                };
                match select(pin!(messages), pin!(voice)).await {
                    Either::Left((result, _)) | Either::Right((result, _)) => {
                        result
                    }
                }
            };
            let result = match select(pin!(work), pin!(client.stopped())).await
            {
                Either::Left((result, _)) => result,
                Either::Right(_) => Ok(()),
            };
            client.stop();
            result
        };
        let (result, (cleanup, closed)) = join(
            async {
                let ((at, pcm), requests) =
                    join(join(at_work, pcm_work), requests).await;
                processes.close();
                models.close();
                // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
                if at.is_err() || pcm.is_err() || requests.is_err() {
                    diagnostic(json!({
                        "modem":at.as_ref().err().map(|error| alloc::format!("{error:#}")),
                        "audio":pcm.as_ref().err().map(|error| alloc::format!("{error:#}")),
                        "requests":requests.as_ref().err().map(|error| alloc::format!("{error:#}")),
                    })).await?;
                }
                at.context("AT service")
                    .and(pcm.context("PCM service"))
                    .and(requests.context("Channel requests"))
            },
            join(manager.serve(), model_owner.serve()),
        )
        .await;
        let flushed = fs.flush().await;
        result
            .and(cleanup)
            .and(closed)
            .and(flushed.map_err(Into::into))
    }
}
