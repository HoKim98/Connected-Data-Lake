//! Configured native tool arguments from Desktop/modec/src/cli.rs. These
//! commands use the same policy, registry and process owners as
//! the saved-session commands; they do not create another settings store.

use super::*;

mod discord;

/// Explicit installed decoders and the caller's deadline. This is an argv
/// binding supplied by the registered tool, never inferred from a file path.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRuntime {
    binding: crate::files::Binding,
    timeout_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailRuntime {
    files: crate::files::Binding,
    program: Option<String>,
    timeout_ms: u64,
}

/// modec_host::http input ownership, preserving JSON split across lines and
/// the final Windows pipe read. The native caller owns the stdin descriptor.
async fn input<T: DeserializeOwned>() -> Result<T> {
    let mut bytes = Vec::new();
    loop {
        match builtins::pipe::read(0, &mut bytes, 65_536, true).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(error)
                if *error.kind()
                    == wasm_direct_core::error::ErrorKind::BrokenPipe =>
            {
                break;
            }
            Err(error) => return Err(error.into()),
        }
        anyhow::ensure!(
            bytes.len() <= safe_tools::FRAME_LIMIT,
            "Protocol input exceeds the frame limit"
        );
    }
    Ok(serde_json::from_slice(&bytes)?)
}

async fn safe_server(
    configuration: &str,
    binding: &str,
    scratch: &str,
    poll: Duration,
) -> Result<()> {
    // safe_server_files: close both files before the first RPC or child.
    async fn read(path: &str) -> Result<Vec<u8>> {
        let fd = builtins::fs::open_file(
            &PathBuf::try_from(path)?,
            FileOptions::default().read_only(),
        )
        .await?;
        Ok(read_owned(fd.into_raw_fd()).await?)
    }
    let bytes = read(configuration).await?;
    let binding = serde_json::from_slice(&read(binding).await?)?;
    // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
    let session = serde_json::from_slice::<Session>(&bytes)?;
    let _ = (scratch, poll);
    serve(SafeServer { session, binding }, &mut Frames::new(0)).await
}

/// The host provides its current directory, private temporary storage and
/// existing process-status interval. No model or registry deadline changes.
pub async fn configured(
    arguments: &[String],
    directory: &str,
    scratch: &str,
    poll: Duration,
) -> wasm_direct_core::result::Result<()> {
    async {
        let path = arguments
            .first()
            .context("Controller store binding required")?;
        let operation = arguments
            .get(1)
            .map(String::as_str)
            .and_then(Configured::of);
        if operation == Some(Configured::SafeServer) {
            anyhow::ensure!(
                arguments.len() == 3,
                "Immutable safe-tool binding required"
            );
            return safe_server(path, &arguments[2], scratch, poll).await;
        }
        // 교시: "이전 modec 설정은 컨트롤러 영역으로 1회 마이그레이션하라."
        let session: Session = serde_json::from_slice(
            &wasm_direct_core::fs::read(&PathBuf::try_from(path.as_str())?)
                .await?,
        )?;
        let (_, _, config) = session.store.open().await?;
        match operation {
            Some(Configured::Discord) => {
                discord::run(arguments, directory, scratch, poll).await
            }
            Some(
                Configured::Route
                | Configured::Retry
                | Configured::Events
                | Configured::RouteCheck
                | Configured::RouteUpdate,
            ) => {
                anyhow::ensure!(
                    arguments.len()
                        == match operation {
                            Some(Configured::Retry) => 5,
                            Some(
                                Configured::RouteCheck
                                | Configured::RouteUpdate,
                            ) => 4,
                            _ => 3,
                        },
                    "Journal binding and command arguments required"
                );
                // The former SQLite argument now names the existing Store
                // binding. The owner is explicit, never derived from a path.
                let fd = builtins::fs::open_file(
                    &PathBuf::try_from(arguments[2].as_str())?,
                    FileOptions::default().read_only(),
                )
                .await?;
                let store: Store = serde_json::from_slice(
                    &read_owned(fd.into_raw_fd()).await?,
                )?;
                let fs = Filesystem::new(store.root.leak());
                let policy = Policy::compile(&config).await?;
                let journal = Journal::open(fs, &store.subject).await?;
                match operation {
                    Some(Configured::Retry) => {
                        // commands::retry: publish before returning the
                        // original scheduled request. Do not deliver here.
                        let request =
                            journal.retry(&arguments[3], &arguments[4]).await?;
                        fs.flush().await?;
                        line(&json!({"scheduled":true,
                            "request_id":request.id(),"request":request}))
                        .await
                    }
                    Some(Configured::Events) => {
                        // commands::events retains one JSON event per line.
                        let events = journal.events().await?;
                        fs.flush().await?;
                        for event in events {
                            line(&event).await?;
                        }
                        Ok(())
                    }
                    _ => {
                        // commands::route: one owner drives stdin, durable
                        // replies and child cleanup, including before EOF.
                        let (manager, client) =
                            Manager::new(scratch.into(), 1, poll)?;
                        let model = Transport {
                            processes: &client,
                            directory,
                        };
                        let router = Router {
                            policy: &policy,
                            journal: &journal,
                            model: &model,
                            processes: &client,
                            directory,
                        };
                        let mut frames = Frames::new(0);
                        let work = async {
                            if operation == Some(Configured::RouteUpdate) {
                                // The original command guards cwd/src. The
                                // existing cycle owns validation and checked
                                // publication to the explicit filesystem.
                                let source =
                                    PathBuf::try_from(directory)?.join("src");
                                let cycle = crate::routing_update::Cycle {
                                    fs,
                                    subject: &store.subject,
                                    model: &model,
                                    processes: &client,
                                    directory,
                                };
                                let report = cycle
                                    .apply_configuration(
                                        &source.to_string(),
                                        &arguments[3],
                                        Some(&config),
                                    )
                                    .await?;
                                return line(&report).await;
                            }
                            if operation == Some(Configured::RouteCheck) {
                                let (report, passed) = verify_routes(
                                    &router,
                                    fs,
                                    &store.subject,
                                    &arguments[3],
                                )
                                .await?;
                                line(&report).await?;
                                anyhow::ensure!(
                                    passed,
                                    "Routing candidate checks failed"
                                );
                                return Ok(());
                            }
                            while let Some(bytes) = frames.read().await? {
                                let request: Request =
                                    serde_json::from_slice(&bytes)?;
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
                }
            }
            Some(Configured::SafeTool) => {
                anyhow::ensure!(
                    arguments.len() == 4,
                    "Registered safe process name and typed arguments required"
                );
                let request: Request = input().await?;
                let values: Value = serde_json::from_str(&arguments[3])?;
                let policy = Policy::compile(&config).await?;
                let (manager, client) = Manager::new(scratch.into(), 1, poll)?;
                let (result, cleanup) = join(
                    async {
                        let result = client
                            .safe_process(
                                &policy,
                                &request,
                                &arguments[2],
                                values,
                            )
                            .await;
                        client.close();
                        result
                    },
                    manager.serve(),
                )
                .await;
                cleanup?;
                line(&result?).await
            }
            Some(Configured::Mail) => {
                anyhow::ensure!(
                    (7..=8).contains(&arguments.len())
                        && arguments[arguments.len() - 2] == "--mail-runtime",
                    "SMTP binding, directory, role and mail runtime required"
                );
                let values = &arguments[..arguments.len() - 2];
                let prepare =
                    values.get(5).is_some_and(|value| value == "--prepare");
                anyhow::ensure!(
                    values.len() == 5 || prepare,
                    "Invalid mail arguments"
                );
                let runtime: MailRuntime =
                    serde_json::from_str(&arguments[arguments.len() - 1])?;
                anyhow::ensure!(
                    runtime.timeout_ms > 0,
                    "Mail deadline must be positive"
                );
                if !prepare {
                    anyhow::ensure!(
                        runtime
                            .program
                            .as_ref()
                            .is_some_and(|program| !program.is_empty()),
                        "Installed SMTP program required"
                    );
                }
                let binding: crate::mail::Binding =
                    serde_json::from_str(&values[2])?;
                let input: crate::mail::Input = input().await?;
                let policy = Policy::compile(&config).await?;
                let root = policy.directory(
                    &values[3],
                    &values[4],
                    crate::config::Access::Read,
                )?;
                let (manager, client) = Manager::new(scratch.into(), 1, poll)?;
                let files = crate::files::Client {
                    processes: &client,
                    binding: &runtime.files,
                    directory,
                };
                let (result, cleanup) = join(
                    async {
                        let result = async {
                            mail_receipt(
                                &files,
                                root,
                                &binding,
                                &input,
                                runtime.program.as_deref(),
                                prepare,
                                Budget::after(runtime.timeout_ms).await?,
                            )
                            .await
                        }
                        .await;
                        client.close();
                        result
                    },
                    manager.serve(),
                )
                .await;
                cleanup?;
                line(&result?).await
            }
            Some(Configured::Files | Configured::FileRead) => {
                // Keep the original directory, role and optional query. The
                // registered tool appends its explicit native runtime binding.
                anyhow::ensure!(
                    (6..=7).contains(&arguments.len())
                        && arguments[arguments.len() - 2] == "--files-runtime",
                    "Directory, role and explicit file runtime required"
                );
                let runtime: FileRuntime =
                    serde_json::from_str(&arguments[arguments.len() - 1])?;
                anyhow::ensure!(
                    runtime.timeout_ms > 0,
                    "File deadline must be positive"
                );
                let values = &arguments[..arguments.len() - 2];
                let operation = match operation {
                    Some(Configured::Files) => {
                        crate::files::Operation::Catalog {
                            query: values.get(4).cloned(),
                        }
                    }
                    _ => {
                        anyhow::ensure!(
                            values.len() == 5,
                            "File address required"
                        );
                        crate::files::Operation::Read {
                            address: serde_json::from_str(&values[4])?,
                        }
                    }
                };
                let policy = Policy::compile(&config).await?;
                let root = policy.directory(
                    &values[2],
                    &values[3],
                    crate::config::Access::Read,
                )?;
                let (manager, client) = Manager::new(scratch.into(), 1, poll)?;
                let files = crate::files::Client {
                    processes: &client,
                    binding: &runtime.binding,
                    directory,
                };
                let (result, cleanup) = join(
                    async {
                        let result = async {
                            file_bytes(
                                &files,
                                root,
                                &operation,
                                Budget::after(runtime.timeout_ms).await?,
                            )
                            .await
                        }
                        .await;
                        client.close();
                        result
                    },
                    manager.serve(),
                )
                .await;
                cleanup?;
                write(&result?).await?;
                Ok(())
            }
            Some(Configured::Compile) => {
                anyhow::ensure!(
                    arguments.len() == 2,
                    "Invalid validate arguments"
                );
                let fields = serde_json::to_value(&config)?
                    .as_object()
                    .context("Configuration object required")?
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>();
                line(&json!({"valid":true,"top_level":fields,"stages":3,
                    "safe_tools":config.safe_tools.len(),
                    "directories":config.directories.len()}))
                .await
            }
            Some(Configured::Registry) => {
                anyhow::ensure!(
                    arguments.len() == 3,
                    "Typed registry binding required"
                );
                let binding: crate::registry::Binding =
                    serde_json::from_str(&arguments[2])?;
                let (manager, client) =
                    Manager::new(scratch.into(), binding.concurrency, poll)?;
                let (result, cleanup) = join(
                    async {
                        let result = crate::registry::observe(
                            &binding, &client, directory,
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
                line(&value).await
            }
            Some(Configured::Probe) => {
                anyhow::ensure!(
                    arguments.len() == 4,
                    "Stage and API path required"
                );
                let stage = match arguments[2].as_str() {
                    "judgment" => &config.routing.judgment,
                    "response" => &config.routing.response,
                    _ => anyhow::bail!("Local stage name required"),
                };
                let (manager, client) = Manager::new(scratch.into(), 1, poll)?;
                let transport = Transport {
                    processes: &client,
                    directory,
                };
                let (result, cleanup) = join(
                    async {
                        let result = async {
                            transport
                                .http(
                                    stage,
                                    "GET",
                                    &arguments[3],
                                    None,
                                    Budget::after(8000).await?,
                                )
                                .await
                        }
                        .await;
                        client.close();
                        result
                    },
                    manager.serve(),
                )
                .await;
                let value = result?;
                cleanup?;
                line(&value).await
            }
            _ => anyhow::bail!("Unknown configured command"),
        }
    }
    .await
    .map_err(failure)
}

/// A configured command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Configured {
    SafeServer,
    Discord,
    Route,
    Retry,
    Events,
    RouteCheck,
    RouteUpdate,
    SafeTool,
    Mail,
    Files,
    FileRead,
    Compile,
    Registry,
    Probe,
}

impl Configured {
    /// The command `name` names.
    fn of(name: &str) -> Option<Self> {
        match name {
            "safe-server" => Some(Self::SafeServer),
            "discord" => Some(Self::Discord),
            "route" => Some(Self::Route),
            "retry" => Some(Self::Retry),
            "events" => Some(Self::Events),
            "route-verify" => Some(Self::RouteCheck),
            "route-update" => Some(Self::RouteUpdate),
            "safe-tool" => Some(Self::SafeTool),
            "mail" => Some(Self::Mail),
            "files" => Some(Self::Files),
            "file-read" => Some(Self::FileRead),
            "validate" => Some(Self::Compile),
            "registry" => Some(Self::Registry),
            "probe" => Some(Self::Probe),
            _ => None,
        }
    }
}
