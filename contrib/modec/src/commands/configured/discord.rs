//! works::discord_service with the original configured CLI arguments.
//! Credentials and the journal retain their explicit wasm-direct-fs owner.

use core::pin::pin;

use wasm_direct_core::futures::future::{Either, select};

use crate::discord::{Bindings, Service};

use super::*;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Control {
    Status,
    Stop,
}

pub(super) async fn run(
    arguments: &[String],
    directory: &str,
    scratch: &str,
    poll: Duration,
) -> Result<()> {
    // Parse
    let journal = arguments.get(2).context("Journal binding required")?;
    let credential = arguments
        .get(3)
        .context("Private credential path required")?;
    let mut probe = false;
    let mut controlled = false;
    let mut intents = None;
    let mut options = arguments[4..].iter();
    while let Some(option) = options.next() {
        match Flag::of(option) {
            Some(Flag::Probe) if !probe => probe = true,
            Some(Flag::ControlStdin) if !controlled => controlled = true,
            Some(Flag::Intents) if intents.is_none() => {
                intents = Some(
                    options
                        .next()
                        .context("Gateway intents required")?
                        .parse()?,
                );
            }
            _ => anyhow::bail!("Invalid Discord command arguments"),
        }
    }
    anyhow::ensure!(
        !probe || !controlled,
        "Probe does not accept service control"
    );

    // Open
    let fd = builtins::fs::open_file(
        &PathBuf::try_from(journal.as_str())?,
        FileOptions::default().read_only(),
    )
    .await?;
    let store: Store =
        serde_json::from_slice(&read_owned(fd.into_raw_fd()).await?)?;
    let fs = Filesystem::new(store.root.leak());
    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
    let service = Service::open(
        fs,
        &store.subject,
        Bindings {
            credential: credential.clone(),
            intents,
            directory: directory.into(),
            scratch: scratch.into(),
            concurrency: 1,
            poll_ms: poll.as_millis().try_into()?,
        },
    )
    .await?;
    if probe {
        service.probe().await?;
        return line(&json!({
            "at":builtins::clock::wall_clock_now().await?.to_string(),
            "connected":true,"account":service.status().identity.account,
            "heartbeat_ack":true,"outbound_messages":0,
        }))
        .await;
    }
    if !controlled {
        return service.serve().await;
    }

    // Serve
    // Like works::discord_service, this explicit control channel owns stop
    // and EOF. Without --control-stdin, stdin never controls the service.
    let mut frames = Frames::new(0);
    let control = async {
        while let Some(bytes) = frames.read().await? {
            match serde_json::from_slice::<Control>(&bytes)? {
                Control::Status => line(&service.status()).await?,
                Control::Stop => break,
            }
        }
        Ok::<_, anyhow::Error>(())
    };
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
}

/// An option of the Discord command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Flag {
    Probe,
    ControlStdin,
    Intents,
}

impl Flag {
    /// The option `option` names.
    fn of(option: &str) -> Option<Self> {
        match option {
            "--probe" => Some(Self::Probe),
            "--control-stdin" => Some(Self::ControlStdin),
            "--intents" => Some(Self::Intents),
            _ => None,
        }
    }
}
