//! Bounded timing records owned by one task until the session joins.

macro_rules! measure {
    ($trace:ident, $stage:expr, $bytes:expr, $pts:expr, $work:expr) => {{
        #[cfg(feature = "desktop-trace")]
        let started = $trace.at();
        let result = $work.await;
        #[cfg(feature = "desktop-trace")]
        $trace.record($stage, started, $bytes, $pts).await?;
        result
    }};
}
pub(super) use measure;

#[cfg(feature = "desktop-trace")]
mod enabled {
    use super::super::consts::{REPLY_MESSAGES, TRACE_RECORDS, TRACE_REQUESTS};
    use crate::task::LocalJoinHandle;
    use alloc::{collections::VecDeque, format, string::String};
    use wasm_direct_console::storage;
    use wasm_direct_core::{
        builtins,
        error::ErrorKind,
        fd::RawFd,
        pipe::{TypedPipe2, TypedTx},
        result::Result,
    };
    use wasm_direct_fs::Filesystem;

    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    pub(crate) struct Trace {
        commands: TypedTx<Command, RawFd>,
        origin: u64,
    }

    enum Command {
        Record([u64; 5]),
        Save(Filesystem, String, TypedTx<Result<()>>),
    }

    impl Trace {
        pub async fn open() -> Result<(Self, LocalJoinHandle<Result<()>>)> {
            let wall_ms =
                builtins::clock::wall_clock_now().await?.as_millisecond();
            let origin = crate::telemetry::now().ok_or(ErrorKind::Other)?;
            let (commands, work) =
                crate::task::owner(TRACE_REQUESTS, move |commands| {
                    run(commands, wall_ms)
                })
                .await?;
            let trace = Self { commands, origin };
            Ok((trace, work))
        }

        pub fn at(&self) -> u64 {
            crate::telemetry::now()
                .unwrap_or(self.origin)
                .saturating_sub(self.origin)
                / 1000
        }

        pub async fn record(
            &self,
            stage: u64,
            started: u64,
            bytes: u64,
            pts: u64,
        ) -> Result<()> {
            self.commands
                .send(Command::Record([stage, started, self.at(), bytes, pts]))
                .await
        }

        pub async fn save(&self, fs: Filesystem, id: &str) -> Result<()> {
            let response = builtins::pipe::pipe2(REPLY_MESSAGES).await?;
            let answer = match self
                .commands
                .send(Command::Save(fs, id.into(), response.tx))
                .await
            {
                Ok(()) => crate::task::receive(&response.rx).await,
                Err(error) => Err(error),
            };
            let closed = response.rx.close().await;
            answer??;
            closed
        }
    }

    async fn run(commands: TypedPipe2<Command>, wall_ms: i64) -> Result<()> {
        let mut records = VecDeque::new();
        let mut dropped = 0_u64;
        let answer = loop {
            match commands.rx.next().await {
                Ok(Command::Record(record)) => {
                    if records.len() == TRACE_RECORDS {
                        records.pop_front();
                        dropped += 1;
                    }
                    records.push_back(record);
                }
                Ok(Command::Save(fs, id, reply)) => {
                    let value = serde_json::json!({
                        "wallMs":wall_ms,
                        "unit":"microseconds",
                        "fields":["stage","start","end","bytes","pts"],
                        "stages":{
                            "1":"video-receive","2":"video-parse",
                            "3":"video-send","4":"input",
                            "5":"clipboard-get","6":"clipboard-set",
                            "7":"audio-receive","8":"audio-parse","9":"audio-send",
                        },
                        "dropped":dropped,
                        "records":records,
                    });
                    let result = storage::write(
                        fs,
                        &format!("desktop/{id}/timings.json"),
                        &value,
                        None,
                    )
                    .await;
                    let _ = reply.send(result).await;
                    let _ = reply.close().await;
                    break Ok(());
                }
                Err(error) => break Err(error),
            }
        };
        let read = commands.rx.close().await;
        let write = commands.tx.close().await;
        answer.and(read).and(write)
    }
}

#[cfg(feature = "desktop-trace")]
pub(super) use enabled::Trace;
