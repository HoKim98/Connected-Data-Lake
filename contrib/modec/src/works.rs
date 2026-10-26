use alloc::string::String;
use core::pin::pin;

use serde::Deserialize;
use wasm_direct_core::{
    error::ErrorKind,
    export,
    futures::future::{Either, select},
    result::Result,
};
use wasm_direct_fs::Filesystem;

// 교시: "마이그레이션은 모두 일회성으로 실시하고, 코드를 남기지 않는다."
use crate::commands::write;
use crate::{
    discord::{Bindings, Service},
    safe_tools::Frames,
};

mod commands;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscordService {
    root: String,
    subject: String,
    credential: String,
    intents: Option<u64>,
    directory: String,
    scratch: String,
    concurrency: usize,
    poll_ms: u64,
}


#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum ServiceControl {
    Status,
    Stop,
}

/// Run the configured channel without a browser. Its private credential is
/// read from the owner's wasm-direct-fs, never from an environment variable.
/// Input starts with a binding line; a stop line or EOF closes the service.
#[export(namespace = "modec", name = "discord")]
pub async fn discord_service() -> Result<()> {
    let mut frames = Frames::new(0);
    let first = frames
        .read()
        .await
        .map_err(|error| {
            wasm_direct_core::error::error!(InvalidInput, "{error}")
        })?
        .ok_or(ErrorKind::UnexpectedEof)?;
    let input: DiscordService = serde_json::from_slice(&first)?;
    let fs = Filesystem::new(input.root.leak());
    let bindings = Bindings {
        credential: input.credential,
        intents: input.intents,
        directory: input.directory,
        scratch: input.scratch,
        concurrency: input.concurrency,
        poll_ms: input.poll_ms,
    };
    let service = Service::open(fs, &input.subject, bindings).await?;
    let control = async {
        while let Some(line) = frames.read().await? {
            match serde_json::from_slice::<ServiceControl>(&line)? {
                ServiceControl::Status => {
                    let mut bytes = serde_json::to_vec(&service.status())?;
                    bytes.push(b'\n');
                    write(&bytes).await?;
                }
                ServiceControl::Stop => break,
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let result = {
        let running = pin!(service.serve());
        let control = pin!(control);
        match select(running, control).await {
            Either::Left((result, _)) => result,
            Either::Right((result, running)) => {
                service.stop();
                let closed = running.await;
                result.and(closed)
            }
        }
    };
    result.map_err(|error| wasm_direct_core::error::error!(Other, "{error}"))
}

