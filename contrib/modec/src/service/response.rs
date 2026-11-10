//! Desktop/modec/src/service.rs::handle and its call-scoped speech route.
//! Configuration and receipts share the opened device's owner journal.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use serde_json::{Value, json};
use wasm_direct_core::futures::channel::oneshot;

use crate::{
    Journal, Outcome, Request,
    audio::{self, Calls, Playback, Sender, Utterance},
    channel::{Channel, Outgoing},
    config::Config,
    journal::QueueStatus,
    model::Budget,
    policy::Policy,
    process,
    response::Model,
    router::Router,
    settings::Settings,
    storage,
};

use super::{Client, Control, Sms};

pub struct Handler {
    subject: String,
    device: Client,
    sms: Sms,
    pub(super) changed: crate::sync::Signal,
}

/// Original private-control acknowledgement, shared by the modem and Host
/// command entrypoints. The authenticated consumer confirms a completed result.
pub async fn acknowledge(
    journal: &Journal,
    request: &Request,
) -> Result<Value> {
    let outcome = journal
        .outcome(request)
        .await?
        .context("No completed private-control result")?;
    let Outcome::Completed { text, .. } = outcome else {
        bail!("Private-control result was not completed");
    };
    if let Some(receipt) = journal.receipt(request).await? {
        return Ok(receipt);
    }
    let receipt = json!({"transport":"private_control",
        "consumer_acknowledgment":true,"request_id":request.id()});
    journal.delivered(request, &text, &receipt).await?;
    Ok(receipt)
}

impl Handler {
    /// Bind only to the subject whose journal already owns this device.
    pub fn new(subject: &str, device: Client) -> Result<Self> {
        let root = storage::owner_root(subject)?;
        ensure!(
            device
                .journal()
                .directory()
                .starts_with(&format!("{root}/journals/")),
            "Device belongs to another response owner"
        );
        Ok(Self {
            subject: subject.into(),
            sms: Sms::new(device.clone()),
            device,
            changed: crate::sync::Signal::default(),
        })
    }

    pub fn device(&self) -> &Client {
        &self.device
    }

    async fn configuration(&self) -> Result<Config> {
        Settings::read(self.device.journal().filesystem(), &self.subject)
            .await?
            .config
            .context("Response configuration absent")
    }

    /// The Host authenticates the caller before exposing this private control
    /// operation. It drives the process manager alongside the handler.
    pub async fn control(
        &self,
        model: &impl Model,
        processes: &process::Client,
        directory: &str,
        operation: Control,
    ) -> Result<Value> {
        match operation {
            Control::At { command } => self.device.at(&command).await,
            Control::Send { number, text } => {
                self.device.send_sms(&number, &text).await
            }
            Control::Submit { request, deliver } => {
                self.submit(model, processes, directory, &request, deliver)
                    .await
            }
            Control::Acknowledge { request } => {
                acknowledge(self.device.journal(), &request).await
            }
        }
    }

    async fn submit(
        &self,
        model: &impl Model,
        processes: &process::Client,
        directory: &str,
        request: &Request,
        deliver: bool,
    ) -> Result<Value> {
        // Validate
        request.validate()?;
        if deliver {
            ensure!(
                request.transport == "sms",
                "SMS delivery requires the SMS transport"
            );
            ensure!(
                request.account == self.device.account()
                    && request.conversation == self.device.account(),
                "SMS request belongs to another device"
            );
            ensure!(!request.read_only, "Read-only request cannot deliver SMS");
        }
        let config = self.configuration().await?;
        let policy = Policy::compile(&config).await?;
        let journal = self.device.journal();
        let router = Router {
            policy: &policy,
            journal,
            model,
            processes,
            directory,
        };

        // Dispatch
        let outcome = router.route(request).await?;
        let mut response = json!({"request_id":request.id(),"outcome":outcome,"delivered":false});
        if deliver {
            if let Some(receipt) = journal.receipt(request).await? {
                response["delivered"] = json!(true);
                response["receipt"] = receipt;
                response["duplicate"] = json!(true);
                return Ok(response);
            }
            match &outcome {
                Outcome::Completed { text, .. } => {
                    let receipt = self.sms.send(&Outgoing {
                        request_id: request.id(),
                        recipient: request.sender.clone(),
                        conversation: request.conversation.clone(),
                        text: text.clone(),
                        files: Vec::new(),
                    }).await?;
                    response["delivered"] = json!(true);
                    response["receipt"] = serde_json::to_value(receipt)?;
                }
                Outcome::Unable { .. } => match router.notify(request).await {
                    Ok(receipt) => response["contact_receipt"] = receipt,
                    Err(error) => journal.event(request,
                        json!({"contact_delivered":false,"contact_failure":error.to_string()})
                    ).await?,
                },
                Outcome::Silent | Outcome::Tool { .. } => {}
            }
        }
        Ok(response)
    }

    /// Original inbox traversal and terminal states. The owning service keeps
    /// the original two-second response interval and retains failures.
    pub async fn pending(
        &self,
        model: &impl Model,
        processes: &process::Client,
        directory: &str,
    ) -> Result<()> {
        let journal = self.device.journal();
        for request in journal.pending(self.device.account()).await? {
            let result = self
                .submit(model, processes, directory, &request, true)
                .await?;
            let status = match result["outcome"]["status"].as_str() {
                Some("completed") if result["delivered"] == true => {
                    QueueStatus::Delivered
                }
                Some("silent") => QueueStatus::Silent,
                Some("unable") => QueueStatus::ContactRequired,
                _ => bail!(
                    "Transport result has no terminal receipt or failure state"
                ),
            };
            journal.settle(&request.id(), status).await?;
        }
        Ok(())
    }

    /// Retain the original STT -> route -> TTS -> paced PCM receipt sequence.
    /// Completion proves writes; it does not assert remote audibility.
    pub async fn utterance(
        &self,
        model: &impl Model,
        processes: &process::Client,
        directory: &str,
        speech_endpoint: &str,
        calls: &Calls,
        playback: &Sender<Playback>,
        event: Utterance,
    ) -> Result<Value> {
        let expected = event.call.clone();
        audio::during_call(calls, &expected, async {
            let Utterance { call, sequence, wav } = event;
            let config = self.configuration().await?;
            let mut speech = config.routing.response.clone();
            speech.endpoint = speech_endpoint.into();
            let recognition = model.http(&speech, "POST", "/stt",
                Some(json!({"audio":base64::engine::general_purpose::STANDARD.encode(wav)})),
                Budget::after(30_000).await?).await?;
            let text = recognition["segments"].as_array()
                .context("No transcription segments")?.iter()
                .filter_map(|segment| segment["text"].as_str())
                .collect::<Vec<_>>().join(" ");
            if text.trim().is_empty() {
                return Ok(json!({"silent_audio":true}));
            }
            let request = Request {
                transport: "voice".into(), account: self.device.account().into(),
                sender: call.sender.clone(), conversation: call.session.clone(),
                message_id: sequence.to_string(), text, result_schema: None, read_only: false,
            };
            let journal = self.device.journal();
            let policy = Policy::compile(&config).await?;
            let router = Router { policy: &policy, journal, model, processes, directory };
            let outcome = router.route(&request).await?;
            if let Outcome::Completed { text, .. } = &outcome {
                let audio = model.http(&speech, "POST", "/tts", Some(json!({"text":text})),
                    Budget::after(30_000).await?).await?;
                let wav = base64::engine::general_purpose::STANDARD.decode(
                    audio["bytes"].as_str().context("No synthesized WAV")?)
                    .map_err(|error| anyhow::anyhow!("{error}"))?;
                let (reply, received) = oneshot::channel();
                playback.try_send(Playback { call, wav, reply })
                    .map_err(|_| anyhow::anyhow!("PCM playback actor stopped"))?;
                let receipt = received.await.map_err(|error| anyhow::anyhow!("{error}"))?
                    .map_err(anyhow::Error::msg)?;
                journal.delivered(&request, text,
                    &json!({"transport":"usb_pcm","receipt":receipt,"audibility_verified":false})
                ).await?;
                journal.event(&request,
                    json!({"pcm_write_receipt":receipt,"audibility_verified":false})
                ).await?;
                return Ok(json!({"outcome":outcome,"pcm_written":true,"audibility_verified":false}));
            }
            if matches!(&outcome, Outcome::Unable { .. }) {
                if let Err(error) = router.notify(&request).await {
                    journal.event(&request,
                        json!({"contact_delivered":false,"contact_failure":error.to_string()})
                    ).await?;
                }
            }
            Ok(json!({"outcome":outcome}))
        }).await
    }
}
