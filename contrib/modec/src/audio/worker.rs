//! Original PCM worker: one playback owner, call validation and paced packets.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    futures::{
        channel::oneshot,
        future::{Either, select},
    },
    result::Result as IoResult,
};

use crate::{model::Budget, network::now_ms};

use super::{
    Binding, Call, Calls, Receiver, Segmenter, SendError, Sender, TryRecvError,
    during_call, pcm_from_wav,
};

/// A device owner provides the already configured full-duplex PCM endpoint.
/// The worker owns close and uses eDMA timers for read and playback deadlines.
#[expect(
    async_fn_in_trait,
    reason = "the eDMA work and its port have one local owner"
)]
pub trait Port {
    async fn read(&self, bytes: &mut Vec<u8>, count: u64) -> IoResult<u64>;
    async fn write(&self, bytes: &[u8]) -> IoResult<()>;
    async fn clear_input(&self) -> IoResult<()>;
    async fn close(self) -> IoResult<()>;
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Utterance {
    pub call: Call,
    pub sequence: u64,
    pub wav: Vec<u8>,
}

pub struct Playback {
    pub call: Call,
    pub wav: Vec<u8>,
    pub reply: oneshot::Sender<core::result::Result<Value, String>>,
}

struct PendingPlayback {
    job: Playback,
    pcm: Vec<u8>,
    cursor: usize,
    due: u64,
    budget: Budget,
}

/// Desktop/modec/src/lib.rs::wav_8k_mono, retaining the exact PCM wire format.
pub fn wav_8k_mono(samples: &[i16]) -> Result<Vec<u8>> {
    let data_len = u32::try_from(
        samples.len().checked_mul(2).context("WAV size overflow")?,
    )?;
    let size = data_len.checked_add(36).context("WAV size overflow")?;
    let capacity = usize::try_from(size)?
        .checked_add(8)
        .context("WAV size overflow")?;
    let mut output = Vec::with_capacity(capacity);
    output.extend_from_slice(b"RIFF");
    output.extend_from_slice(&size.to_le_bytes());
    output.extend_from_slice(b"WAVEfmt ");
    output.extend_from_slice(&16_u32.to_le_bytes());
    output.extend_from_slice(&1_u16.to_le_bytes());
    output.extend_from_slice(&1_u16.to_le_bytes());
    output.extend_from_slice(&8000_u32.to_le_bytes());
    output.extend_from_slice(&16000_u32.to_le_bytes());
    output.extend_from_slice(&2_u16.to_le_bytes());
    output.extend_from_slice(&16_u16.to_le_bytes());
    output.extend_from_slice(b"data");
    output.extend_from_slice(&data_len.to_le_bytes());
    for sample in samples {
        output.extend_from_slice(&sample.to_le_bytes());
    }
    Ok(output)
}

async fn rejected(event: Utterance) -> Result<()> {
    let mut bytes = serde_json::to_vec(&json!({
        "audio_input_rejected":"bounded utterance queue is full",
        "session":event.call.session,"sequence":event.sequence,
    }))?;
    bytes.push(b'\n');
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let count =
            builtins::pipe::write(rest, 2, rest.len() as u64, false).await?;
        ensure!(count > 0, "Audio diagnostic output closed");
        rest = &rest[count as usize..];
    }
    Ok(())
}

async fn receive<P: Port>(port: &P) -> IoResult<Vec<u8>> {
    let mut bytes = Vec::with_capacity(4096);
    if port.read(&mut bytes, 4096).await? == 0 {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(bytes)
}

pub async fn run<P: Port>(
    binding: Binding,
    calls: Calls,
    flow: Arc<AtomicBool>,
    jobs: Receiver<Playback>,
    events: Sender<Utterance>,
    ready: oneshot::Sender<()>,
    port: P,
) -> Result<()> {
    let mut tick = None;
    let result = async {
        // Validate
        binding.validate()?;
        ensure!(
            events.capacity() == binding.maximum_queue,
            "PCM input queue must match its configured bound"
        );
        let mut segmenter = Segmenter::new(binding.segmenter.clone())?;
        let mut current = None;
        let mut sequence = 0_u64;
        let mut playback: Option<PendingPlayback> = None;
        let mut input = Box::pin(receive(&port));
        tick = Some(Box::pin(builtins::time::sleep(Duration::from_millis(
            binding.read_timeout_ms,
        ))));
        if ready.send(()).is_err() {
            ::wasm_direct_core::tracing::warn!(
                "failed to report the audio worker ready"
            );
        }

        loop {
            if calls.closed() {
                return Ok(());
            }

            // Call
            let latest = calls.current();
            if latest != current {
                segmenter.reset();
                sequence = 0;
                current = latest;
                // Retire the old call's read before flushing the device.
                drop(input);
                port.clear_input().await?;
                input = Box::pin(receive(&port));
                if let Some(pending) = playback.take() {
                    if pending
                        .job
                        .reply
                        .send(Err(
                            "Audio reply belongs to an expired call".into(),
                        ))
                        .is_err()
                    {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to answer an audio job"
                        );
                    }
                }
            }

            // Playback
            if playback.is_none() {
                match jobs.try_recv() {
                    Ok(job) if current.as_ref() != Some(&job.call) => {
                        if job
                            .reply
                            .send(Err(
                                "Audio reply belongs to an expired call".into(),
                            ))
                            .is_err()
                        {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to answer an audio job"
                            );
                        }
                    }
                    Ok(job) => match pcm_from_wav(&job.wav) {
                        Ok(pcm) => {
                            let pcm = pcm.to_vec();
                            if binding.gate_capture_during_playback {
                                segmenter.reset();
                            }
                            playback = Some(PendingPlayback {
                                job,
                                pcm,
                                cursor: 0,
                                due: now_ms().await?,
                                budget: Budget::after(
                                    binding.playback_timeout_ms,
                                )
                                .await?,
                            });
                        }
                        Err(error) => {
                            if job.reply.send(Err(error.to_string())).is_err()
                            {
                                ::wasm_direct_core::tracing::warn!(
                                    "failed to answer an audio job"
                                );
                            }
                        }
                    },
                    Err(TryRecvError::Closed) => return Ok(()),
                    Err(TryRecvError::Empty) => {}
                }
            }
            if let Some(pending) = playback.as_ref() {
                match pending.budget.remaining().await {
                    Ok(_) => {}
                    Err(error) if *error.kind() == ErrorKind::TimedOut => {
                        let pending = playback.take().unwrap();
                        if pending
                            .job
                            .reply
                            .send(Err(
                                "PCM playback write deadline exceeded".into(),
                            ))
                            .is_err()
                        {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to answer an audio job"
                            );
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            if let Some(pending) = playback.as_mut()
                && pending.cursor < pending.pcm.len()
                && flow.load(Ordering::SeqCst)
                && now_ms().await? >= pending.due
            {
                let packet_bytes = binding.playback_packet_ms * 8 * 2;
                let end =
                    (pending.cursor + packet_bytes).min(pending.pcm.len());
                let mut packet = vec![0_u8; packet_bytes];
                packet[..end - pending.cursor]
                    .copy_from_slice(&pending.pcm[pending.cursor..end]);
                let result = during_call(&calls, &pending.job.call, async {
                    Ok(pending.budget.run(port.write(&packet)).await?)
                })
                .await;
                match result {
                    Ok(()) => {
                        pending.cursor = end;
                        pending.due = now_ms()
                            .await?
                            .saturating_add(binding.playback_packet_ms as u64);
                    }
                    Err(error)
                        if calls.closed()
                            || calls.current().as_ref()
                                != Some(&pending.job.call)
                            || error
                                .downcast_ref::<wasm_direct_core::error::Error>(
                                )
                                .is_some_and(|error| {
                                    *error.kind() == ErrorKind::TimedOut
                                }) =>
                    {
                        let pending = playback.take().unwrap();
                        if pending
                            .job
                            .reply
                            .send(Err(error.to_string()))
                            .is_err()
                        {
                            ::wasm_direct_core::tracing::warn!(
                                "failed to answer an audio job"
                            );
                        }
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }

            // Drain the downlink during playback. A pacing tick leaves the
            // submitted read alive: canceling it can discard bytes which the
            // device has already transferred at that boundary.
            // network::Deadline retains its timer while receive is ready.
            // Keep the same ownership here instead of canceling a timer for
            // each downlink packet and reusing its completion slot.
            let read =
                match select(input.as_mut(), tick.as_mut().unwrap().as_mut())
                    .await
                {
                    Either::Left((result, _)) => {
                        input = Box::pin(receive(&port));
                        Some(result)
                    }
                    Either::Right((result, _)) => {
                        tick = None;
                        result?;
                        tick = Some(Box::pin(builtins::time::sleep(
                            Duration::from_millis(binding.read_timeout_ms),
                        )));
                        None
                    }
                };
            // A completed read may have yielded to the call owner. Discard
            // that call's bytes before publishing an utterance or receipt.
            if calls.closed() || calls.current() != current {
                continue;
            }
            match read {
                Some(Ok(bytes))
                    if current.is_some()
                        && (!binding.gate_capture_during_playback
                            || playback.is_none()) =>
                {
                    for samples in segmenter.push(&bytes) {
                        sequence = sequence
                            .checked_add(1)
                            .context("PCM sequence overflow")?;
                        let event = Utterance {
                            call: current.clone().unwrap(),
                            sequence,
                            wav: wav_8k_mono(&samples)?,
                        };
                        match events.try_send(event) {
                            Ok(()) => {}
                            Err(SendError::Full(event)) => {
                                rejected(event).await?
                            }
                            Err(SendError::Closed(_)) => return Ok(()),
                        }
                    }
                }
                Some(Ok(_)) | None => {}
                Some(Err(error)) if *error.kind() == ErrorKind::TimedOut => {}
                Some(Err(error)) => return Err(error.into()),
            }

            // Receipt covers writes and packet pacing, never remote audibility.
            if let Some(pending) = playback.as_ref()
                && pending.cursor == pending.pcm.len()
                && now_ms().await? >= pending.due
            {
                let pending = playback.take().unwrap();
                if pending
                    .job
                    .reply
                    .send(Ok(json!({
                        "transport":"usb_pcm", "call":pending.job.call.session,
                        "pcm_bytes_written":pending.pcm.len(), "sample_rate":8000,
                        "audibility_verified":false,
                    })))
                    .is_err()
                {
                    ::wasm_direct_core::tracing::warn!("failed to answer an audio job");
                }
            }
        }
    }
    .await;

    // Finish the submitted timer before its owner and port are released.
    let timer = match tick {
        Some(tick) => tick.await,
        None => Ok(()),
    };
    let closed = port.close().await;
    result
        .and(timer.map_err(Into::into))
        .and(closed.map_err(Into::into))
}
