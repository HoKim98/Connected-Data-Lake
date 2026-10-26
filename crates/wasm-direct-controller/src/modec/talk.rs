// 교시: "채널에는 응답을 시험할 기능이 존재해야 한다."
// 교시: "물론 동일한 작업을 내가 전화, 문자 등 다른 채널로도 할 수 있어야
// 한다."
use alloc::{format, string::String};
use core::time::Duration;
use modec::{
    Journal, Outcome, Request, model::Transport, policy::Policy,
    process::Manager, router::Router, settings::Settings,
};
use serde_json::{Value, json};
use wasm_direct_console::{control::digest, identity};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail, error},
    futures::future::join,
    path::PathBuf,
    result::Result,
};
use wasm_direct_fs::Filesystem;

pub(super) async fn run(
    settings: &crate::Settings,
    subject: &str,
    text: String,
    message: String,
) -> Result<Value> {
    if text.trim().is_empty() || identity::native(&message).is_none() {
        bail!(InvalidInput, "A channel message and identity are required");
    }
    let result = async {
        let saved = Settings::console(settings.filesystem, subject).await?;
        let config = saved.config.ok_or_else(|| error!(NotFound, "Response configuration is absent"))?;
        let request = Request {
            transport: "console".into(), account: subject.into(), sender: subject.into(),
            conversation: "console".into(), message_id: message, text,
            result_schema: None, read_only: false,
        };
        // 교시: "추가 교시하기 전까지 WSL 는 컨트롤러 관여 금지다."
        let policy = Policy::compile(&config).await?;
        let journal = Journal::open(settings.filesystem, subject).await?;
        let directory = settings.state.join("modec").join(digest(subject.as_bytes())).to_string_lossy().into_owned();
        builtins::fs::mkdir(&PathBuf::try_from(directory.as_str())?, 0o700, true).await?;
        let (manager, client) = Manager::new(format!("{directory}/processes"), 4, Duration::from_millis(25))?;
        let model = Transport { processes: &client, directory: &directory };
        let router = Router { policy: &policy, journal: &journal, model: &model, processes: &client, directory: &directory };
        let (result, cleanup) = join(async {
            let result = router.route(&request).await;
            client.close();
            result
        }, manager.serve()).await;
        let outcome = result?;
        cleanup?;
        settings.filesystem.flush().await?;
        Ok::<_, anyhow::Error>(json!({"id":request.id(),"outcome":outcome,"revision":Settings::read(settings.filesystem, subject).await?.revision}))
    }.await;
    result.map_err(|cause| error!(Other, "{cause:#}"))
}

pub(super) async fn read(
    fs: Filesystem,
    subject: &str,
    message: &str,
) -> Result<Value> {
    let journal = Journal::open(fs, subject).await?;
    let record = journal.record(message).await?.ok_or(ErrorKind::NotFound)?;
    if record.request.transport != "console" || record.request.sender != subject
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    if let Some(Outcome::Completed { text, .. }) = record.outcome {
        journal
            .delivered(
                &record.request,
                &text,
                &json!({"transport":"console","message":message}),
            )
            .await?;
    }
    Ok(json!({"id":message}))
}
