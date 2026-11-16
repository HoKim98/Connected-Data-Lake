//! Session-owned audio capture, with native cleanup before socket teardown.
use crate::Settings;
#[cfg(not(target_os = "macos"))]
use wasm_direct_core::error::bail;
use wasm_direct_core::result::Result;

pub(super) struct Capture {
    #[cfg(target_os = "macos")]
    native: super::macos_audio::Capture,
    #[cfg(not(target_os = "macos"))]
    process: u64,
    #[cfg(not(target_os = "macos"))]
    processes: crate::process::Processes,
    #[cfg(windows)]
    stop: super::control::Signal,
}

impl Capture {
    pub(super) async fn new(
        settings: &Settings,
        launch: &str,
        source: &str,
        port: u16,
        name: &str,
        stop: &super::control::Signal,
        #[cfg(target_os = "macos")] sessions: &super::Sessions,
    ) -> Result<Option<Self>> {
        cfg_select! {
            target_os = "macos" => {
                let _ = (settings, source, name);
                let stopped = super::stopping(settings, stop).await?;
                let source = sessions.audio().await?;
                Ok(super::macos_audio::Capture::new(
                    launch,
                    &source,
                    port,
                    || stopped,
                )
                .await?
                .map(|native| Self { native }))
            }
            not(target_os = "macos") => {
                let args = super::gstreamer::arguments(
                    launch,
                    &super::gstreamer::audio_args(source, port),
                )
                .await?;
                Ok(super::process(settings, launch, &args, name, stop)
                    .await?
                    .map(|process| Self {
                        process,
                        processes: settings.processes.clone(),
                        #[cfg(windows)]
                        stop: stop.clone(),
                    }))
            }
        }
    }

    pub(super) async fn check(&self) -> Result<()> {
        cfg_select! {
            target_os = "macos" => {
                self.native.check()
            }
            not(target_os = "macos") => {
                if self.processes.status(self.process).await? != -1 {
                    bail!(
                        Other,
                        "audio capture stopped; inspect the capture permission and audio device logs"
                    );
                }
                Ok(())
            }
        }
    }

    pub(super) async fn stop(&self) {
        cfg_select! {
            target_os = "macos" => {
                self.native.stop();
            }
            not(target_os = "macos") => {
                let _ = self.processes.terminate(self.process).await;
            }
        }
    }

    pub(super) async fn close(self) {
        self.stop().await;
        #[cfg(windows)]
        let _ = self.stop.detach(self.process).await;
        #[cfg(not(target_os = "macos"))]
        {
            let _ = self.processes.release(self.process).await;
        }
    }
}
