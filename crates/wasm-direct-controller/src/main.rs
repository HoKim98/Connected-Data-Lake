//! Data Pond, the controller of one machine on wasm-direct-core eDMA.
#![no_std]

extern crate alloc;

use alloc::format;

#[cfg(feature = "account")]
use wasm_direct_controller::account::Account;
#[cfg(feature = "filesystem")]
use wasm_direct_controller::filesystem::Filesystem;
#[cfg(feature = "mount")]
use wasm_direct_controller::mount::Mount;
#[cfg(feature = "relay")]
use wasm_direct_controller::relay::Relay;
#[cfg(feature = "share")]
use wasm_direct_controller::share::Share;
#[cfg(target_os = "linux")]
use wasm_direct_controller::signal::Signal;
#[cfg(feature = "workspace")]
use wasm_direct_controller::workspace::Workspace;
use wasm_direct_controller::{
    args::Args, log::Log, root::Root, settings::Settings,
};
#[cfg(feature = "http")]
use wasm_direct_controller::{
    http::Http, identity::Identity, stop::Stop, telemetry::Telemetry,
};
#[cfg(any(
    feature = "account",
    feature = "mount",
    feature = "share",
    target_os = "linux"
))]
use wasm_direct_core::future::spawn_local;
#[cfg(feature = "http")]
use wasm_direct_core::futures::future::OptionFuture;
use wasm_direct_core::{futures::future::join, result::Result};

// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다. 즉, 아무런
// 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는 아무것도 하지 않고 무한히
// 대기만 하는 상태가 된다." and "로그 파일은 실행 시 1개가 자동 생성되며,
// 생애주기와 함께해야 하며, plain 으로 저장해야 하고, 용량이 MiB 로 가는 일이
// 없어야 하며, 오류 등 중요 진단 정보만 포함해야 한다." and "Clap CLI
// 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만 활성화하는 방식으로
// 각 에이전트가 절대 충돌할 일이 없도록 구현할 수 있다."
#[::wasm_direct_core::main]
async fn main() -> Result<()> {
    let extend = cfg_select! {
        feature = "http" => |command| {
            let command = Http::switch(command);
            let command = cfg_select! {
                feature = "account" => Account::switch(command),
                _ => command,
            };
            let command = cfg_select! {
                feature = "filesystem" => Filesystem::switch(command),
                _ => command,
            };
            let command = cfg_select! {
                feature = "mount" => Mount::switch(command),
                _ => command,
            };
            let command = cfg_select! {
                feature = "relay" => Relay::switch(command),
                _ => command,
            };
            let command = cfg_select! {
                feature = "share" => Share::switch(command),
                _ => command,
            };
            cfg_select! {
                feature = "workspace" => Workspace::switch(command),
                _ => command,
            }
        },
        _ => ::core::convert::identity,
    };
    let (args, switches) = Args::parse(extend)?;
    let settings = Settings::load(&args.settings).await?;
    let (log, tx) = Log::open(&args.logs, settings.log_files).await?;
    let ended = async move {
        let root = Root::new().await?;
        // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
        let signaled = cfg_select! {
            target_os = "linux" => Some(Signal::open().await?).map(|signal| {
                let stop = signal.stop();
                (stop, spawn_local(signal.run(root.sender())))
            }),
            _ => {
                None::<(
                    ::core::future::Ready<Result<()>>,
                    ::core::future::Ready<Result<()>>,
                )>
            }
        };
        let outcome = async {
            cfg_select! {
                feature = "http" => {
                    let mut http = Http::bind(&switches).await?;
                    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
                    let mount = cfg_select! {
                        feature = "mount" => Mount::open(&switches).await?,
                        _ => None::<()>,
                    };
                    if let Some(http) = &mut http {
                        Identity::read().await?.register(http);
                        Stop::register(http, root.sender());
                        Telemetry::register(http);
                        // 교시: "내가 보는 화면에선 모든 기능이 정상
                        // 작동하고, 모두 즉각 반응하고"
                        cfg_select! {
                            feature = "filesystem" => cfg_select! {
                                feature = "mount" => match &mount {
                                    Some(mount) => Filesystem::register(
                                        http,
                                        &switches,
                                        mount.reach(),
                                    ),
                                    None => Filesystem::register(
                                        http,
                                        &switches,
                                        async |path| Ok(path),
                                    ),
                                },
                                _ => Filesystem::register(
                                    http,
                                    &switches,
                                    async |path| Ok(path),
                                ),
                            },
                            _ => {}
                        }
                    }
                    // 교시: "이후, 해당 컨트롤러는 콘솔의 릴레이 서버에
                    // 등록된다."
                    // 교시: "즉, 하나의 계정이 그 자체로 하나의 클러스터가
                    // 되는 것이다."
                    let workspace = cfg_select! {
                        feature = "workspace" => {
                            Workspace::open(&switches).await?
                        }
                        _ => None::<()>,
                    };
                    let relay = cfg_select! {
                        feature = "relay" => {
                            Relay::open(
                                &switches,
                                cfg_select! {
                                    feature = "workspace" => workspace
                                        .as_ref()
                                        .map(Workspace::accounts),
                                    _ => None,
                                },
                            )
                            .await?
                        }
                        _ => None::<()>,
                    };
                    // 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당
                    // 계정에 등록된다. 이 정보는 로컬 컨트롤러에 있다." and
                    // "wasm-direct-core task spawn + pipe2 로 io_uring 이나
                    // NVMe 와 같이 해당 작업담당자 task 를 전용으로 만들어"
                    let owned = cfg_select! {
                        feature = "account" => Account::open(
                            args.settings,
                            &switches,
                            cfg_select! {
                                feature = "relay" => {
                                    relay.as_ref().map(Relay::accounts)
                                }
                                _ => None,
                            },
                        )
                        .await?
                        .map(|account| {
                            if let Some(http) = &mut http {
                                account.register(http);
                            }
                            let stop = account.stop();
                            (stop, spawn_local(account.run(root.sender())))
                        }),
                        _ => {
                            None::<(
                                ::core::future::Ready<Result<()>>,
                                ::core::future::Ready<Result<()>>,
                            )>
                        }
                    };
                    let workspaced = cfg_select! {
                        feature = "workspace" => workspace.map(|workspace| {
                            if let Some(http) = &mut http {
                                workspace.register(http);
                            }
                            let stop = workspace.stop();
                            let account = settings.account.clone();
                            let run = workspace.run(account, root.sender());
                            (stop, spawn_local(run))
                        }),
                        _ => workspace.map(|()| {
                            (
                                ::core::future::ready(Ok(())),
                                ::core::future::ready(Ok(())),
                            )
                        }),
                    };
                    let relayed = cfg_select! {
                        feature = "relay" => relay.map(|relay| {
                            let stop = relay.stop();
                            let run =
                                relay.run(settings.account, root.sender());
                            (stop, spawn_local(run))
                        }),
                        _ => relay.map(|()| {
                            (
                                ::core::future::ready(Ok(())),
                                ::core::future::ready(Ok(())),
                            )
                        }),
                    };
                    // 교시: "(3) Ops 는 등록한 계정 관리 시스템의 공유하기
                    // 버튼을 눌러서 익명링크를 얻는다."
                    let shared = cfg_select! {
                        feature = "share" => {
                            Share::open(&switches).await?.map(|share| {
                                if let Some(http) = &mut http {
                                    share.register(http);
                                }
                                let stop = share.stop();
                                (stop, spawn_local(share.run(root.sender())))
                            })
                        }
                        _ => {
                            None::<(
                                ::core::future::Ready<Result<()>>,
                                ::core::future::Ready<Result<()>>,
                            )>
                        }
                    };
                    let mounted = cfg_select! {
                        feature = "mount" => mount.map(|mount| {
                            if let Some(http) = &mut http {
                                mount.register(http);
                            }
                            let stop = mount.stop();
                            (stop, spawn_local(mount.run(root.sender())))
                        }),
                        _ => mount.map(|()| {
                            (
                                ::core::future::ready(Ok(())),
                                ::core::future::ready(Ok(())),
                            )
                        }),
                    };
                    let stop = http.as_ref().map(Http::stop);
                    let served = http.map(|http| http.run(root.sender()));
                    let served = OptionFuture::from(served);
                    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
                    // The first stop of the local HTTP owner closes its
                    // listening socket, so the subsystem owners end with
                    // zero new connections; the drives of the mount owner
                    // end beside the end of the other owners, each closing
                    // its link through its own closing frame, and then the
                    // second stop shuts down every connection still live,
                    // the one of a mount whose client keeps it against the
                    // closing frame among them, ahead of the end of the
                    // mount owner.
                    let rooted = async {
                        let outcome = root.run().await;
                        let outcome = match &stop {
                            Some(stop) => outcome.and(stop.send(None).await),
                            None => outcome,
                        };
                        let (drives, mounted) = mounted.unzip();
                        let ended = async {
                            let ended = end(owned).await;
                            let ended = ended.and(end(relayed).await);
                            let ended = ended.and(end(shared).await);
                            ended.and(end(workspaced).await)
                        };
                        let drives = OptionFuture::from(drives);
                        let (ended, drives) = join(ended, drives).await;
                        let ended = match &stop {
                            Some(stop) => ended.and(stop.send(None).await),
                            None => ended,
                        };
                        let mounted = match drives.unwrap_or(Ok(())) {
                            Ok(()) => OptionFuture::from(mounted).await,
                            Err(error) => Some(Err(error)),
                        };
                        outcome.and(ended).and(mounted.unwrap_or(Ok(())))
                    };
                    let (outcome, served) = join(rooted, served).await;
                    outcome.and(served.unwrap_or(Ok(())))
                }
                _ => {
                    drop(switches);
                    root.run().await
                }
            }
        };
        let outcome = outcome.await.and(end(signaled).await);
        let outcome = outcome.and(root.close().await);
        if let Err(error) = &outcome {
            tx.send(format!("{error}")).await?;
        }
        tx.close().await?;
        outcome
    };
    let (outcome, logged) = join(ended, log.run()).await;
    logged?;
    outcome
}

// 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
/// Hands the stop of `owner`, when it stands, to its owner and awaits the
/// end of the task of that owner.
async fn end<S, O>(owner: Option<(S, O)>) -> Result<()>
where
    S: Future<Output = Result<()>>,
    O: Future<Output = Result<()>>,
{
    let Some((stop, owned)) = owner else {
        return Ok(());
    };
    stop.await?;
    owned.await
}
