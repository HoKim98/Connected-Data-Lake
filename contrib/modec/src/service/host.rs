//! discord::Service ownership applied to the original AT/PCM service.
//! A resident Host retains the workers after its initiating request returns.

use alloc::{rc::Rc, string::String};
use core::cell::{Cell, RefCell};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{audio::Port, channel::Identity, model, process};

use super::{Bindings, Control, Handler, Service};

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SerialBindings {
    pub service: Bindings,
    pub baud: u32,
}

pub struct Status {
    pub identity: Identity,
    pub running: bool,
    pub connected: bool,
}

pub struct Host<P: Port, Q: Port> {
    service: RefCell<Option<Service<P, Q>>>,
    handler: Rc<Handler>,
    directory: String,
    processes: process::Client,
    models: model::Client,
    running: Cell<bool>,
}

impl<P: Port, Q: Port> Host<P, Q> {
    pub fn new(service: Service<P, Q>) -> Self {
        Self {
            handler: service.handler(),
            directory: service.bindings().directory.clone(),
            processes: service.processes(),
            models: service.models(),
            service: RefCell::new(Some(service)),
            running: Cell::new(false),
        }
    }

    pub fn status(&self) -> Status {
        Status {
            identity: Identity {
                transport: "sms".into(),
                account: self.handler.device().account().into(),
            },
            running: self.running.get(),
            connected: self.handler.device().ready(),
        }
    }

    pub fn stop(&self) {
        self.handler.device().stop();
    }

    pub fn wake(&self) {
        self.handler.changed.notify();
    }

    pub async fn serve(&self) -> Result<()> {
        let service = self
            .service
            .borrow_mut()
            .take()
            .context("Modem service already started")?;
        struct Running<'a>(&'a Cell<bool>);
        impl Drop for Running<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        self.running.set(true);
        let _running = Running(&self.running);
        service.serve().await
    }

    pub async fn control(&self, command: Control) -> Result<Value> {
        ensure!(self.running.get(), "Modem service is not running");
        self.handler.device().started().await?;
        let model = model::Session {
            requests: &self.models,
            processes: &self.processes,
            directory: &self.directory,
        };
        self.handler
            .control(&model, &self.processes, &self.directory, command)
            .await
    }
}

#[cfg(any(
    all(
        not(any(target_arch = "powerpc", target_arch = "powerpc64")),
        target_os = "linux"
    ),
    target_os = "macos",
    windows
))]
impl Host<crate::audio::Serial, crate::audio::Serial> {
    pub async fn open(
        fs: wasm_direct_fs::Filesystem,
        subject: &str,
        bindings: SerialBindings,
    ) -> Result<Self> {
        use crate::audio::Serial;

        // One settings read binds both the configured ports and their workers.
        // Validate the response policy before taking either device from the OS.
        let prepared =
            super::runtime::prepare(fs, subject, &bindings.service).await?;
        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
        super::runtime::diagnostic(
            serde_json::json!({"channel":"sms","opening":"at"}),
        )
        .await?;
        let at = Serial::open_device(&bindings.service.device, bindings.baud)
            .await?;
        super::runtime::diagnostic(
            serde_json::json!({"channel":"sms","opening":"pcm"}),
        )
        .await?;
        let pcm = match Serial::open(&prepared.audio).await {
            Ok(pcm) => pcm,
            Err(error) => {
                if let Err(error) = at.close().await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to close the AT port: {error}"
                    );
                }
                return Err(error);
            }
        };
        let service =
            Service::prepared(fs, subject, bindings.service, prepared, at, pcm)
                .await?;
        super::runtime::diagnostic(
            serde_json::json!({"channel":"sms","opening":"ready"}),
        )
        .await?;
        Ok(Self::new(service))
    }
}
