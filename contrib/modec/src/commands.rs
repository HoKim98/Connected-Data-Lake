//! Desktop/modec/src/cli.rs command bodies over saved Settings and eDMA.
//! The trusted host supplies a binding line before any request or RPC lines.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use wasm_direct_core::{
    builtins,
    fd::{IntoRawFd, RawFd},
    fs::FileOptions,
    futures::future::join,
    path::PathBuf,
};
use wasm_direct_fs::Filesystem;

use crate::{
    Journal, Request,
    config::Config,
    model::{Budget, Transport},
    policy::Policy,
    process::Manager,
    response::Model,
    router::Router,
    routing_update::Level,
    safe_tools::{self, Binding, Frames},
    settings::Settings,
};

mod configured;
pub use self::configured::configured;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Store {
    root: String,
    subject: String,
}

impl Store {
    async fn open(self) -> Result<(Filesystem, String, Config)> {
        let fs = Filesystem::new(self.root.leak());
        let config = Settings::read(fs, &self.subject)
            .await?
            .config
            .context("Saved response configuration required")?;
        Ok((fs, self.subject, config))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    store: Store,
    directory: String,
    scratch: String,
    concurrency: usize,
    poll_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SafeServer {
    session: Session,
    binding: Binding,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SafeTool {
    session: Session,
    request: Request,
    name: String,
    arguments: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retry {
    store: Store,
    id: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Acknowledgement {
    store: Store,
    request: Request,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    session: Session,
    binding: crate::registry::Binding,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    session: Session,
    stage: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Files {
    session: Session,
    binding: crate::files::Binding,
    directory: String,
    role: String,
    operation: crate::files::Operation,
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mail {
    session: Session,
    files: crate::files::Binding,
    program: String,
    binding: crate::mail::Binding,
    directory: String,
    role: String,
    input: crate::mail::Input,
    prepare: bool,
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Routing {
    session: Session,
    report: String,
    source: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutingReport {
    store: Store,
    report: String,
}

/// Host and Guest entrypoints select the same saved-session command body.
// 교시: "마이그레이션은 모두 일회성으로 실시하고, 코드를 남기지 않는다."
pub async fn run(
    name: &str,
    files: Option<(&str, &str)>,
) -> wasm_direct_core::result::Result<()> {
    let command = Command::of(name);
    if let Some((session, binding)) = files {
        if matches!(
            command,
            Some(Command::SafeServer | Command::SafeServerInherited)
        ) {
            return safe_server_files(session, binding).await;
        }
        wasm_direct_core::error::bail!(
            InvalidInput,
            "Session and binding files require safe-server"
        );
    }
    let Some(command) = command else {
        wasm_direct_core::error::bail!(
            InvalidInput,
            "Unknown modec command: {name}"
        );
    };
    match command {
        #[cfg(all(any(unix, windows), feature = "archive-host"))]
        Command::ArchiveCodec => crate::archive::serve().await,
        #[cfg(all(any(unix, windows), feature = "archive-host"))]
        Command::FilesCodec => crate::files::serve().await,
        #[cfg(all(feature = "archive-host", windows))]
        Command::FilesRuntimeImport => files_runtime_import().await,
        Command::Files => file_command().await,
        Command::Mail => mail_command().await,
        Command::RouteCheck => route_verify().await,
        Command::RouteUpdate => route_update().await,
        Command::RouteReport => route_report().await,
        Command::ConfigExport => config_export().await,
        Command::Compile => validate().await,
        Command::Route => route().await,
        Command::Acknowledge => acknowledge().await,
        Command::SafeServer => safe_server().await,
        Command::SafeServerInherited => {
            // Open native Windows bindings through eDMA in this process.
            // A parent handle belongs to that parent's completion port.
            cfg_select! {
                windows => {
                    wasm_direct_core::error::bail!(
                        InvalidInput,
                        "Native session and binding files required"
                    );
                }
                _ => safe_server_inherited().await,
            }
        }
        Command::SafeTool => safe_tool().await,
        Command::Retry => retry().await,
        Command::Events => events().await,
        Command::Registry => registry().await,
        Command::Probe => probe().await,
    }
}

/// A modec command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Command {
    #[cfg(all(any(unix, windows), feature = "archive-host"))]
    ArchiveCodec,
    #[cfg(all(any(unix, windows), feature = "archive-host"))]
    FilesCodec,
    #[cfg(all(feature = "archive-host", windows))]
    FilesRuntimeImport,
    Files,
    Mail,
    RouteCheck,
    RouteUpdate,
    RouteReport,
    ConfigExport,
    Compile,
    Route,
    Acknowledge,
    SafeServer,
    SafeServerInherited,
    SafeTool,
    Retry,
    Events,
    Registry,
    Probe,
}

impl Command {
    /// The command `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            #[cfg(all(any(unix, windows), feature = "archive-host"))]
            "archive-codec" => Some(Self::ArchiveCodec),
            #[cfg(all(any(unix, windows), feature = "archive-host"))]
            "files-codec" => Some(Self::FilesCodec),
            #[cfg(all(feature = "archive-host", windows))]
            "files-runtime-import" => Some(Self::FilesRuntimeImport),
            "files" => Some(Self::Files),
            "mail" => Some(Self::Mail),
            "route-verify" => Some(Self::RouteCheck),
            "route-update" => Some(Self::RouteUpdate),
            "route-report" => Some(Self::RouteReport),
            "config-export" => Some(Self::ConfigExport),
            "validate" => Some(Self::Compile),
            "route" => Some(Self::Route),
            "acknowledge" => Some(Self::Acknowledge),
            "safe-server" => Some(Self::SafeServer),
            "safe-server-inherited" => Some(Self::SafeServerInherited),
            "safe-tool" => Some(Self::SafeTool),
            "retry" => Some(Self::Retry),
            "events" => Some(Self::Events),
            "registry" => Some(Self::Registry),
            "probe" => Some(Self::Probe),
            _ => None,
        }
    }
}

#[cfg(all(feature = "archive-host", windows))]
async fn files_runtime_import() -> wasm_direct_core::result::Result<()> {
    async {
        let input = binding(&mut Frames::new(0)).await?;
        let installed = crate::files::runtime::install(input).await?;
        line(&installed).await
    }
    .await
    .map_err(failure)
}

/// Export the saved configuration in the original YAML format. The caller
/// owns the output stream; exporting does not alter settings or native files.
pub async fn config_export() -> wasm_direct_core::result::Result<()> {
    async {
        let input: Store = binding(&mut Frames::new(0)).await?;
        let (fs, _, config) = input.open().await?;
        let bytes = config.to_yaml()?.into_bytes();
        fs.flush().await?;
        write(&bytes).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await
    .map_err(failure)
}

/// Desktop/modec/src/cli.rs::files: resolve the configured directory and role
/// before dispatch. A single Host owns traversal, archives and PDF decoding.
pub async fn file_command() -> wasm_direct_core::result::Result<()> {
    async {
        let input: Files = binding(&mut Frames::new(0)).await?;
        let session = input.session;
        let (fs, _, config) = session.store.open().await?;
        let policy = Policy::compile(&config).await?;
        let root = policy.directory(
            &input.directory,
            &input.role,
            crate::config::Access::Read,
        )?;
        let (manager, client) = Manager::new(
            session.scratch,
            session.concurrency,
            Duration::from_millis(session.poll_ms),
        )?;
        let files = crate::files::Client {
            processes: &client,
            binding: &input.binding,
            directory: &session.directory,
        };
        let work = async {
            file_bytes(
                &files,
                root,
                &input.operation,
                Budget::after(input.timeout_ms).await?,
            )
            .await
        };
        let (result, cleanup) = join(
            async {
                let result = work.await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        cleanup?;
        let bytes = result?;
        fs.flush().await?;
        write(&bytes).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await
    .map_err(failure)
}

/// The saved-session and configured native commands share the exact catalog
/// JSON and raw-file response, including nested archive addresses.
async fn file_bytes(
    files: &crate::files::Client<'_>,
    root: &str,
    operation: &crate::files::Operation,
    budget: Budget,
) -> Result<Vec<u8>> {
    match operation {
        crate::files::Operation::Catalog { query } => {
            let value = files.catalog(root, query.as_deref(), budget).await?;
            let mut bytes = serde_json::to_vec(&value)?;
            bytes.push(b'\n');
            Ok(bytes)
        }
        crate::files::Operation::Read { address } => {
            files.read(root, address, budget).await
        }
    }
}

/// Desktop/modec/src/cli.rs::mail, with the same saved directory/role grant.
pub async fn mail_command() -> wasm_direct_core::result::Result<()> {
    async {
        let input: Mail = binding(&mut Frames::new(0)).await?;
        let session = input.session;
        let (fs, _, config) = session.store.open().await?;
        let policy = Policy::compile(&config).await?;
        let root = policy.directory(
            &input.directory,
            &input.role,
            crate::config::Access::Read,
        )?;
        let (manager, client) = Manager::new(
            session.scratch,
            session.concurrency,
            Duration::from_millis(session.poll_ms),
        )?;
        let files = crate::files::Client {
            processes: &client,
            binding: &input.files,
            directory: &session.directory,
        };
        let work = async {
            let budget = Budget::after(input.timeout_ms).await?;
            let receipt = mail_receipt(
                &files,
                root,
                &input.binding,
                &input.input,
                Some(&input.program),
                input.prepare,
                budget,
            )
            .await?;
            let mut bytes = serde_json::to_vec(&receipt)?;
            bytes.push(b'\n');
            Ok::<_, anyhow::Error>(bytes)
        };
        let (result, cleanup) = join(
            async {
                let result = work.await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        cleanup?;
        let bytes = result?;
        fs.flush().await?;
        write(&bytes).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await
    .map_err(failure)
}

/// Both native argv and saved-session entrypoints retain the same MIME,
/// explicit transport binding and delivery receipt.
async fn mail_receipt(
    files: &crate::files::Client<'_>,
    root: &str,
    binding: &crate::mail::Binding,
    input: &crate::mail::Input,
    program: Option<&str>,
    prepare: bool,
    budget: Budget,
) -> Result<Value> {
    if prepare {
        Ok(crate::mail::prepare(files, root, binding, input, budget)
            .await?
            .receipt)
    } else {
        crate::mail::submit(
            files,
            root,
            program.context("Installed SMTP program required")?,
            binding,
            input,
            budget,
        )
        .await
    }
}

/// Original route-verify and route-update commands share saved policy and
/// the owned process lifetime already used by route and safe-tool.
async fn routing_command(update: bool) -> wasm_direct_core::result::Result<()> {
    async {
        let input: Routing = binding(&mut Frames::new(0)).await?;
        let session = input.session;
        let (fs, subject, config) = session.store.open().await?;
        let policy = Policy::compile(&config).await?;
        let journal = Journal::open(fs, &subject).await?;
        let (manager, client) = Manager::new(
            session.scratch,
            session.concurrency,
            Duration::from_millis(session.poll_ms),
        )?;
        let model = Transport {
            processes: &client,
            directory: &session.directory,
        };
        let route = Router {
            policy: &policy,
            journal: &journal,
            model: &model,
            processes: &client,
            directory: &session.directory,
        };
        let work = async {
            if update {
                let source = input.source.as_deref().context(
                    "Source directory required for the learning write guard",
                )?;
                let cycle = crate::routing_update::Cycle {
                    fs,
                    subject: &subject,
                    model: &model,
                    processes: &client,
                    directory: &session.directory,
                };
                return Ok::<_, anyhow::Error>((
                    cycle.apply(source, &input.report).await?,
                    true,
                ));
            }
            verify_routes(&route, fs, &subject, &input.report).await
        };
        let (result, cleanup) = join(
            async {
                let result = work.await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        cleanup?;
        let (report, passed) = result?;
        fs.flush().await?;
        line(&report).await?;
        anyhow::ensure!(passed, "Routing candidate checks failed");
        Ok::<_, anyhow::Error>(())
    }
    .await
    .map_err(failure)
}

/// Desktop/modec/src/cli.rs::route-verify: both native argv and the saved
/// session use the same checks and owner-bound durable report.
async fn verify_routes(
    route: &Router<'_, impl Model>,
    fs: Filesystem,
    subject: &str,
    report_name: &str,
) -> Result<(Value, bool)> {
    let config = route.policy.config();
    let mut rows = Vec::new();
    for (level, stage) in [
        (Level::Judgment, &config.routing.judgment),
        (Level::Response, &config.routing.response),
    ] {
        for pattern in stage.patterns.iter().filter(|pattern| pattern.verified)
        {
            let result =
                crate::routing_update::verify(route, level, pattern).await;
            rows.push(json!({"stage":level.name(),"id":pattern.id,
                "passed":result.is_ok(),"checks":result.as_ref().ok(),
                "error":result.err().map(|error|error.to_string())}));
        }
    }
    let passed = rows.iter().filter(|row| row["passed"] == true).count();
    let failed = rows.len() - passed;
    let report = json!({"at":builtins::clock::wall_clock_now().await?.to_string(),
        "scope":"actual lower-stage candidate checks with trusted caller journal context",
        "passed":passed,"failed":failed,"results":rows});
    crate::routing_update::save_report(fs, subject, report_name, &report)
        .await?;
    Ok((report, failed == 0))
}

pub async fn route_verify() -> wasm_direct_core::result::Result<()> {
    routing_command(false).await
}

pub async fn route_update() -> wasm_direct_core::result::Result<()> {
    routing_command(true).await
}

/// Read an explicitly named owner report from the same filesystem as settings.
pub async fn route_report() -> wasm_direct_core::result::Result<()> {
    async {
        let input: RoutingReport = binding(&mut Frames::new(0)).await?;
        let (fs, subject, _) = input.store.open().await?;
        let report = crate::routing_update::report(fs, &subject, &input.report)
            .await?
            .context("Routing report is absent")?;
        line(&report).await
    }
    .await
    .map_err(failure)
}

async fn binding<T: DeserializeOwned>(frames: &mut Frames) -> Result<T> {
    let bytes = frames.read().await?.context("Work binding required")?;
    Ok(serde_json::from_slice(&bytes)?)
}

async fn line(value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    write(&bytes).await?;
    Ok(())
}

fn failure(error: anyhow::Error) -> wasm_direct_core::error::Error {
    wasm_direct_core::error::error!(Other, "{error}")
}

/// Validate the saved configuration using the original full policy compiler.
pub async fn validate() -> wasm_direct_core::result::Result<()> {
    async {
        let store: Store = binding(&mut Frames::new(0)).await?;
        let (fs, _, config) = store.open().await?;
        Policy::compile(&config).await?;
        let fields = serde_json::to_value(&config)?
            .as_object()
            .context("Configuration object required")?
            .keys()
            .cloned()
            .collect::<alloc::vec::Vec<_>>();
        fs.flush().await?;
        line(&json!({"valid":true,"top_level":fields,"stages":3,
            "safe_tools":config.safe_tools.len(),
            "directories":config.directories.len()}))
        .await
    }
    .await
    .map_err(failure)
}

/// Route successive request lines. Each reply follows its durable journal
/// update; EOF closes the owned process manager and joins its child cleanup.
pub async fn route() -> wasm_direct_core::result::Result<()> {
    async {
        let mut frames = Frames::new(0);
        let session: Session = binding(&mut frames).await?;
        let (fs, subject, config) = session.store.open().await?;
        let policy = Policy::compile(&config).await?;
        let journal = Journal::open(fs, &subject).await?;
        let (manager, client) = Manager::new(
            session.scratch,
            session.concurrency,
            Duration::from_millis(session.poll_ms),
        )?;
        let model = Transport {
            processes: &client,
            directory: &session.directory,
        };
        let router = Router {
            policy: &policy,
            journal: &journal,
            model: &model,
            processes: &client,
            directory: &session.directory,
        };
        let work = async {
            while let Some(bytes) = frames.read().await? {
                let request: Request = serde_json::from_slice(&bytes)?;
                let outcome = router.route(&request).await?;
                fs.flush().await?;
                line(&outcome).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        let (result, cleanup) = join(
            async {
                let result = work.await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        fs.flush().await?;
        result.and(cleanup)
    }
    .await
    .map_err(failure)
}

/// Record the private consumer's explicit acknowledgement. Reading route
/// output alone does not manufacture a provider delivery receipt.
pub async fn acknowledge() -> wasm_direct_core::result::Result<()> {
    async {
        let input: Acknowledgement = binding(&mut Frames::new(0)).await?;
        let (fs, subject, _) = input.store.open().await?;
        let journal = Journal::open(fs, &subject).await?;
        let receipt =
            crate::service::acknowledge(&journal, &input.request).await?;
        fs.flush().await?;
        line(&receipt).await
    }
    .await
    .map_err(failure)
}

/// Serve the original role-bound MCP protocol after the trusted binding line.
pub async fn safe_server() -> wasm_direct_core::result::Result<()> {
    async {
        let mut frames = Frames::new(0);
        let input: SafeServer = binding(&mut frames).await?;
        serve(input, &mut frames).await
    }
    .await
    .map_err(failure)
}

/// Native form of works.rs::read: each binding is opened and closed by this
/// Host's eDMA runtime before the first MCP request is read from stdin.
async fn safe_server_files(
    session: &str,
    binding: &str,
) -> wasm_direct_core::result::Result<()> {
    async fn read(path: &str) -> wasm_direct_core::result::Result<Vec<u8>> {
        let path = PathBuf::try_new(path)?;
        let options = FileOptions::default().read_only();
        let fd = builtins::fs::open_file(&path, options).await?;
        read_owned(fd.into_raw_fd()).await
    }
    async {
        let (session, binding) = join(read(session), read(binding)).await;
        let input = SafeServer {
            session: serde_json::from_slice(&session?)?,
            binding: serde_json::from_slice(&binding?)?,
        };
        serve(input, &mut Frames::new(0)).await
    }
    .await
    .map_err(failure)
}

/// bin/modec-safe-server opens the session on fd 3 and the original immutable
/// request binding on fd 4. Stdin and stdout contain only MCP messages.
pub async fn safe_server_inherited() -> wasm_direct_core::result::Result<()> {
    safe_server_descriptors(3, 4).await
}

async fn safe_server_descriptors(
    session: RawFd,
    binding: RawFd,
) -> wasm_direct_core::result::Result<()> {
    if session <= 2 || binding <= 2 || session == binding {
        wasm_direct_core::error::bail!(
            InvalidInput,
            "Separate owned session and binding descriptors required"
        );
    }
    async {
        let (session, binding) =
            join(read_owned(session), read_owned(binding)).await;
        let input = SafeServer {
            session: serde_json::from_slice(&session?)?,
            binding: serde_json::from_slice(&binding?)?,
        };
        serve(input, &mut Frames::new(0)).await
    }
    .await
    .map_err(failure)
}

async fn serve(input: SafeServer, frames: &mut Frames) -> Result<()> {
    let session = input.session;
    let (fs, _, config) = session.store.open().await?;
    let policy = Policy::compile(&config).await?;
    let (manager, client) = Manager::new(
        session.scratch,
        session.concurrency,
        Duration::from_millis(session.poll_ms),
    )?;
    let (result, cleanup) = join(
        async {
            let result = safe_tools::serve_frames(
                &policy,
                &input.binding,
                &client,
                frames,
                1,
            )
            .await;
            client.close();
            result
        },
        manager.serve(),
    )
    .await;
    fs.flush().await?;
    result.and(cleanup)
}

/// Execute one registered tool using the original caller and typed arguments.
pub async fn safe_tool() -> wasm_direct_core::result::Result<()> {
    async {
        let input: SafeTool = binding(&mut Frames::new(0)).await?;
        let session = input.session;
        let (fs, _, config) = session.store.open().await?;
        let policy = Policy::compile(&config).await?;
        let (manager, client) = Manager::new(
            session.scratch,
            session.concurrency,
            Duration::from_millis(session.poll_ms),
        )?;
        let (result, cleanup) = join(
            async {
                let result = client
                    .safe_process(
                        &policy,
                        &input.request,
                        &input.name,
                        input.arguments,
                    )
                    .await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        let value = result?;
        cleanup?;
        fs.flush().await?;
        line(&value).await
    }
    .await
    .map_err(failure)
}

/// Schedule only an explicit recovery with a recorded reason. This command
/// does not send a message or retry an unfinished tool on its own.
pub async fn retry() -> wasm_direct_core::result::Result<()> {
    async {
        let input: Retry = binding(&mut Frames::new(0)).await?;
        let (fs, subject, config) = input.store.open().await?;
        Policy::compile(&config).await?;
        let journal = Journal::open(fs, &subject).await?;
        let request = journal.retry(&input.id, &input.reason).await?;
        fs.flush().await?;
        line(&json!({"scheduled":true,"request_id":request.id(),
            "request":request}))
        .await
    }
    .await
    .map_err(failure)
}

/// Read the owner's journal as the original line-oriented events command.
pub async fn events() -> wasm_direct_core::result::Result<()> {
    async {
        let store: Store = binding(&mut Frames::new(0)).await?;
        let (fs, subject, config) = store.open().await?;
        Policy::compile(&config).await?;
        let journal = Journal::open(fs, &subject).await?;
        let events = journal.events().await?;
        fs.flush().await?;
        for event in events {
            line(&event).await?;
        }
        Ok(())
    }
    .await
    .map_err(failure)
}

/// Observe the explicitly bound registry using the original selected probe.
pub async fn registry() -> wasm_direct_core::result::Result<()> {
    async {
        let input: Registry = binding(&mut Frames::new(0)).await?;
        let session = input.session;
        let (fs, _, config) = session.store.open().await?;
        Policy::compile(&config).await?;
        let (manager, client) = Manager::new(
            session.scratch,
            session.concurrency,
            Duration::from_millis(session.poll_ms),
        )?;
        let (result, cleanup) = join(
            async {
                let result = crate::registry::observe(
                    &input.binding,
                    &client,
                    &session.directory,
                )
                .await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        let value = result?;
        cleanup?;
        fs.flush().await?;
        line(&value).await
    }
    .await
    .map_err(failure)
}

/// Desktop/modec/src/cli.rs::probe: keep the selected GUI/direct model
/// transport and its original eight-second diagnostic request deadline.
pub async fn probe() -> wasm_direct_core::result::Result<()> {
    async {
        let input: Probe = binding(&mut Frames::new(0)).await?;
        let session = input.session;
        let (fs, _, config) = session.store.open().await?;
        Policy::compile(&config).await?;
        let stage = match input.stage.as_str() {
            "judgment" => &config.routing.judgment,
            "response" => &config.routing.response,
            _ => anyhow::bail!("Local stage name required"),
        };
        let (manager, client) = Manager::new(
            session.scratch,
            session.concurrency,
            Duration::from_millis(session.poll_ms),
        )?;
        let model = Transport {
            processes: &client,
            directory: &session.directory,
        };
        let work = async {
            model
                .http(
                    stage,
                    "GET",
                    &input.path,
                    None,
                    Budget::after(8000).await?,
                )
                .await
        };
        let (result, cleanup) = join(
            async {
                let result = work.await;
                client.close();
                result
            },
            manager.serve(),
        )
        .await;
        let value = result?;
        cleanup?;
        fs.flush().await?;
        line(&value).await
    }
    .await
    .map_err(failure)
}

/// Consume a host-opened binding file through the existing eDMA file read.
/// Close it on both success and error, before a tool process can inherit it.
pub(crate) async fn read_owned(
    fd: RawFd,
) -> wasm_direct_core::result::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let result = loop {
        let offset = i64::try_from(bytes.len())
            .map_err(|_| wasm_direct_core::error::ErrorKind::InvalidData)?;
        match builtins::pipe::pread(fd, offset, &mut bytes, 65_536, false).await
        {
            Ok(0) => break Ok(()),
            Ok(_) if bytes.len() <= 16 * 1024 * 1024 => {}
            Ok(_) => {
                break Err(
                    wasm_direct_core::error::ErrorKind::InvalidData.into()
                );
            }
            Err(error) => break Err(error),
        }
    };
    let closed = builtins::pipe::close(fd).await;
    result.and(closed)?;
    Ok(bytes)
}

pub(crate) async fn write(
    bytes: &[u8],
) -> wasm_direct_core::result::Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let count = u64::try_from(rest.len())
            .map_err(|_| wasm_direct_core::error::ErrorKind::InvalidData)?;
        let written = builtins::pipe::write(rest, 1, count, false).await?;
        let next = usize::try_from(written)
            .ok()
            .filter(|written| *written > 0)
            .and_then(|written| rest.get(written..))
            .ok_or(wasm_direct_core::error::ErrorKind::WriteZero)?;
        rest = next;
    }
    Ok(())
}
