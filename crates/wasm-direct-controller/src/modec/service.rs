//! Provider bindings for the existing resident session owner.

use ::modec::{channel::Identity, discord, email, service::SerialBindings};
use alloc::string::String;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{
    error::{bail, error},
    result::Result,
};
use wasm_direct_fs::Filesystem;

#[cfg(target_os = "linux")]
pub(crate) mod subsystem;

// Preserve the saved Discord bindings and the existing start request shape.
// Serial services carry the original device/baud and response-worker binding.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Bindings {
    Discord(discord::Bindings),
    Email(email::Bindings),
    Serial(SerialBindings),
}

impl Bindings {
    pub(super) fn credential(&mut self) -> Option<&mut String> {
        match self {
            Self::Discord(binding) => Some(&mut binding.credential),
            Self::Email(binding) => Some(&mut binding.credential),
            Self::Serial(_) => None,
        }
    }

    pub(super) fn validate(&self) -> Result<()> {
        let (scratch, concurrency, poll_ms) = match self {
            Self::Discord(binding) => {
                (&binding.scratch, binding.concurrency, binding.poll_ms)
            }
            Self::Email(binding) => {
                (&binding.scratch, binding.concurrency, binding.poll_ms)
            }
            Self::Serial(binding) => {
                if binding.baud == 0 || binding.service.device.is_empty() {
                    bail!(InvalidInput, "serial device and baud rate required");
                }
                (
                    &binding.service.scratch,
                    binding.service.concurrency,
                    binding.service.poll_ms,
                )
            }
        };
        ::modec::process::Manager::new(
            scratch.clone(),
            concurrency,
            core::time::Duration::from_millis(poll_ms),
        )
        .map_err(|cause| error!(InvalidInput, "{cause}"))?;
        Ok(())
    }

    pub(super) fn identity(&self) -> Option<Identity> {
        match self {
            Self::Discord(_) => None,
            Self::Email(binding) => Some(Identity {
                transport: "email".into(),
                account: binding.email.mail.address.clone(),
            }),
            Self::Serial(binding) => Some(Identity {
                transport: "sms".into(),
                account: binding.service.device.clone(),
            }),
        }
    }
}

pub(super) enum Service {
    Discord(discord::Service),
    Email(email::Service),
    #[cfg(any(
        windows,
        target_os = "macos",
        all(
            target_os = "linux",
            not(any(target_arch = "powerpc", target_arch = "powerpc64"))
        )
    ))]
    Serial(
        ::modec::service::Host<::modec::audio::Serial, ::modec::audio::Serial>,
    ),
}

impl Service {
    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
    pub(super) async fn open_managed(
        settings: &crate::Settings,
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
    ) -> Result<Self> {
        // 교시: "추가 교시하기 전까지 WSL 는 컨트롤러 관여 금지다."
        let _ = settings;
        Self::open(fs, subject, bindings).await
    }

    pub(super) fn providers() -> &'static [&'static str] {
        if cfg!(any(
            windows,
            target_os = "macos",
            all(
                target_os = "linux",
                not(any(target_arch = "powerpc", target_arch = "powerpc64"))
            )
        )) {
            &["discord", "email", "modem"]
        } else {
            &["discord", "email"]
        }
    }

    pub(super) async fn open(
        fs: Filesystem,
        subject: &str,
        bindings: Bindings,
    ) -> Result<Self> {
        match bindings {
            Bindings::Discord(binding) => {
                discord::Service::open(fs, subject, binding)
                    .await
                    .map(Self::Discord)
            }
            Bindings::Email(binding) => {
                email::Service::open(fs, subject, binding)
                    .await
                    .map(Self::Email)
            }
            Bindings::Serial(binding) => {
                #[cfg(any(
                    windows,
                    target_os = "macos",
                    all(
                        target_os = "linux",
                        not(any(
                            target_arch = "powerpc",
                            target_arch = "powerpc64"
                        ))
                    )
                ))]
                return ::modec::service::Host::open(fs, subject, binding)
                    .await
                    .map(Self::Serial)
                    .map_err(|cause| error!(Other, "{cause:#}"));
                #[cfg(not(any(
                    windows,
                    target_os = "macos",
                    all(
                        target_os = "linux",
                        not(any(
                            target_arch = "powerpc",
                            target_arch = "powerpc64"
                        ))
                    )
                )))]
                {
                    let _ = binding;
                    bail!(
                        Unsupported,
                        "native serial service requires a serial Host adapter"
                    );
                }
            }
        }
    }

    pub(super) fn status(&self) -> discord::Status {
        match self {
            Self::Discord(service) => service.status(),
            Self::Email(service) => {
                let status = service.status();
                discord::Status {
                    identity: status.identity,
                    running: status.running,
                    connected: status.connected,
                }
            }
            #[cfg(any(
                windows,
                target_os = "macos",
                all(
                    target_os = "linux",
                    not(any(
                        target_arch = "powerpc",
                        target_arch = "powerpc64"
                    ))
                )
            ))]
            Self::Serial(service) => {
                let status = service.status();
                discord::Status {
                    identity: status.identity,
                    running: status.running,
                    connected: status.connected,
                }
            }
        }
    }

    pub(super) fn stop(&self) {
        match self {
            Self::Discord(service) => service.stop(),
            Self::Email(service) => service.stop(),
            #[cfg(any(
                windows,
                target_os = "macos",
                all(
                    target_os = "linux",
                    not(any(
                        target_arch = "powerpc",
                        target_arch = "powerpc64"
                    ))
                )
            ))]
            Self::Serial(service) => service.stop(),
        }
    }

    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
    pub(super) async fn discard(self) {}

    pub(super) fn wake(&self) {
        match self {
            Self::Discord(service) => service.wake(),
            Self::Email(service) => service.wake(),
            #[cfg(any(
                windows,
                target_os = "macos",
                all(
                    target_os = "linux",
                    not(any(
                        target_arch = "powerpc",
                        target_arch = "powerpc64"
                    ))
                )
            ))]
            Self::Serial(service) => service.wake(),
        }
    }

    pub(super) async fn serve(&self) -> anyhow::Result<()> {
        match self {
            Self::Discord(service) => service.serve().await,
            Self::Email(service) => service.serve().await,
            #[cfg(any(
                windows,
                target_os = "macos",
                all(
                    target_os = "linux",
                    not(any(
                        target_arch = "powerpc",
                        target_arch = "powerpc64"
                    ))
                )
            ))]
            Self::Serial(service) => service.serve().await,
        }
    }

    pub(super) async fn control(
        &self,
        command: ::modec::service::Control,
    ) -> Result<Value> {
        match self {
            #[cfg(any(
                windows,
                target_os = "macos",
                all(
                    target_os = "linux",
                    not(any(
                        target_arch = "powerpc",
                        target_arch = "powerpc64"
                    ))
                )
            ))]
            Self::Serial(service) => service
                .control(command)
                .await
                .map_err(|cause| error!(Other, "{cause:#}")),
            Self::Discord(_) | Self::Email(_) => {
                let _ = command;
                bail!(InvalidInput, "modem control requires a modem service");
            }
        }
    }
}
