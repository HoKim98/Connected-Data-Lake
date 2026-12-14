//! The controller of one machine as one function: the body of the
//! executable, which the engine library of Windows exports to the resident
//! that loads it.

use alloc::{format, string::String, vec::Vec};

use core::{pin::pin, time::Duration};
#[cfg(feature = "account")]
use crate::account::Account;
#[cfg(feature = "desktop")]
use crate::desktop::Desktop;
#[cfg(feature = "filesystem")]
use crate::filesystem::Filesystem;
#[cfg(feature = "import")]
use crate::import::Import;
#[cfg(all(feature = "tray", target_os = "macos"))]
use crate::menubar::MenuBar;
#[cfg(feature = "mount")]
use crate::mount::Mount;
#[cfg(all(feature = "tray", target_os = "linux"))]
use crate::notifier::Notifier;
#[cfg(all(
    feature = "vpn",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
use crate::peer::Peer;
#[cfg(feature = "relay")]
use crate::relay::Relay;
#[cfg(feature = "share")]
use crate::share::Share;
#[cfg(target_os = "linux")]
use crate::signal::Signal;
#[cfg(all(feature = "tray", windows))]
use crate::tray::Tray;
#[cfg(feature = "update")]
use crate::update::Update;
#[cfg(all(
    feature = "vpn",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
use crate::vpn::Vpn;
#[cfg(feature = "workspace")]
use crate::workspace::Workspace;
use crate::{
    args::Args, log::Log, root::Root, settings::Settings,
};
#[cfg(feature = "http")]
use crate::{
    http::{Http, Watch}, identity::Identity, stop::Stop, telemetry::Telemetry,
};
#[cfg(any(
    all(feature = "tray", windows),
    all(feature = "vpn", target_os = "macos"),
    feature = "account",
    feature = "desktop",
    feature = "mount",
    feature = "share",
    feature = "update",
    target_os = "linux"
))]
use wasm_direct_core::future::spawn_local;
#[cfg(feature = "http")]
use wasm_direct_core::futures::future::OptionFuture;
#[cfg(all(feature = "tray", target_os = "macos"))]
use wasm_direct_core::thread::pool::ThreadArgs;

use wasm_direct_core::{
    builtins::time,
    clap::ArgMatches,
    futures::future::{Either, join, select},
    pipe::TypedTx,
    result::Result,
};
#[cfg(all(
    feature = "vpn",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
use wasm_direct_tls::trust::Trust;

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The time an owner takes to end after its stop before the log names it,
/// so the owner that holds the stop of a handover stands named.
const SLOW: Duration = Duration::from_secs(5);

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The time past `SLOW` after which the end of the controller goes on
/// without an owner that still stands past its stop, outside Windows: the
/// relay owner of data-pond-ubuntu stood past the stop of a handover for
/// good (2026-12-09 14:01 KST), so the owners after it, the VPN owner among
/// them, never ended, and that controller held the endpoint of the network
/// of the account and its interface beside its successor.
#[cfg(not(windows))]
const PAST: Duration = Duration::from_secs(15);


// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다. 즉, 아무런
// 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는 아무것도 하지 않고 무한히
// 대기만 하는 상태가 된다." and "로그 파일은 실행 시 1개가 자동 생성되며,
// 생애주기와 함께해야 하며, plain 으로 저장해야 하고, 용량이 MiB 로 가는 일이
// 없어야 하며, 오류 등 중요 진단 정보만 포함해야 한다." and "Clap CLI
// 명령인자(환경변수도 지원) 로 명시적으로 특정 서브시스템만 활성화하는 방식으로
// 각 에이전트가 절대 충돌할 일이 없도록 구현할 수 있다."
/// Runs the controller of the arguments of the process until its root owner
/// ends.
pub async fn run() -> Result<()> {
    let extend = cfg_select! {
        feature = "http" => |command| {
            let command = Http::switch(command);
            let command = cfg_select! {
                feature = "account" => Account::switch(command),
                _ => command,
            };
            let command = cfg_select! {
                feature = "desktop" => Desktop::switch(command),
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
            let command = cfg_select! {
                feature = "update" => Update::switch(command),
                _ => command,
            };
            let command = cfg_select! {
                all(
                    feature = "vpn",
                    any(
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "windows"
                    )
                ) => Vpn::switch(command),
                _ => command,
            };
            cfg_select! {
                feature = "workspace" => Workspace::switch(command),
                _ => command,
            }
        },
        _ => ::core::convert::identity,
    };
    let (args, switches, settings_directory) = Args::parse_for_engine(|command| {
        let command = cfg_select! {
            all(feature = "tray", target_os = "linux") => {
                Notifier::switch(command)
            }
            all(feature = "tray", target_os = "macos") => {
                MenuBar::switch(command)
            }
            all(feature = "tray", windows) => Tray::switch(command),
            _ => command,
        };
        extend(cfg_select! {
            feature = "import" => Import::switch(command),
            _ => command,
        })
    })?;
    #[cfg(all(feature = "mount", windows))]
    if let Some(target) = Mount::take_eject(&switches) {
        return Mount::eject(target).await;
    }
    #[cfg(all(feature = "mount", target_os = "macos"))]
    if let Some(worker) = Mount::mount_worker(&switches).await {
        return worker;
    }
    // 교시: "HTTP 307 로
    // https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob 를 실제로
    // 다운로드하게 하고, 사용자 입장에서의 파일명은
    // wasm-direct-installer-windows-11-x86_64.winget 처럼 downloads/ 뒤의
    // 파일명을 그대로 사용하게 한다."
    // The one-shot import ends the process ahead of the settings and the
    // log of a running controller.
    #[cfg(feature = "import")]
    let mut switches = switches;
    cfg_select! {
        feature = "import" => {
            if let Some(import) = Import::take(&mut switches)? {
                return import.run().await;
            }
        }
        _ => {}
    }
    if let Some(directory) = settings_directory {
        wasm_direct_core::builtins::fs::mkdir(
            &directory,
            wasm_direct_core::fs::DIR_MODE,
            true,
        )
        .await?;
    }
    let (root, settings) =
        join(Root::new(), Settings::load(&args.settings)).await;
    let root = root?;
    let settings = settings?;
    let (log, tx) = Log::open(&args.logs, settings.log_files).await?;
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
    // 트레이 아이콘을 가져야 한다."
    // AppKit serves the menu bar on the main thread alone, so the menu bar
    // takes the main thread and the owners run on a worker.
    cfg_select! {
        all(feature = "tray", target_os = "macos") => {
            if let Some(bar) = MenuBar::open(&switches, tx.detach()).await? {
                let sender = root.sender();
                let hosted = (args, switches, root, settings, log, tx);
                return bar.host(sender, worker, hosted).await;
            }
        }
        _ => {}
    }
    controller(args, switches, root, settings, log, tx).await
}

/// The controller of the arguments `args` and `switches` around the root
/// owner `root`, its settings `settings` and its log `log` with the sending
/// end `tx`: the owner of each subsystem whose switch stands in
/// `switches`, until the root owner ends; a build whose subsystems read
/// neither `args` nor `settings` leaves them unread.
async fn controller(
    #[cfg_attr(
        not(any(feature = "account", feature = "update")),
        expect(unused_variables)
    )]
    args: Args,
    switches: ArgMatches,
    root: Root,
    #[cfg_attr(
        not(any(
            all(
                feature = "vpn",
                any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "windows"
                )
            ),
            feature = "relay",
            feature = "workspace"
        )),
        expect(unused_variables)
    )]
    settings: Settings,
    log: Log,
    tx: TypedTx<String>,
) -> Result<()> {
    let ended = async move {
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
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
        // 환경에서는 트레이 아이콘을 가져야 한다."
        let trayed = cfg_select! {
            all(feature = "tray", target_os = "linux") => {
                Notifier::open(&switches, tx.detach()).await?.map(|tray| {
                    let stop = tray.stop();
                    (stop, spawn_local(tray.run(root.sender())))
                })
            }
            _ => {
                None::<(
                    ::core::future::Ready<Result<()>>,
                    ::core::future::Ready<Result<()>>,
                )>
            }
        };
        // The tray of Windows hands each change of the devices to the
        // workspace owner, so it runs once the workspace stands.
        cfg_select! {
            all(feature = "tray", windows) => {
                let tray = Tray::open(&switches, tx.detach()).await?;
            }
            _ => {}
        }
        let outcome = async {
            cfg_select! {
                feature = "http" => {
                    // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
                    let mount = cfg_select! {
                        feature = "mount" => {
                            Mount::open(&switches, tx.detach()).await?
                        }
                        _ => None::<()>,
                    };
                    let desktop = cfg_select! {
                        feature = "desktop" => {
                            Desktop::open(&switches, tx.detach()).await?
                        }
                        _ => None::<()>,
                    };
                    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트
                    // 기능으로 컨트롤러를 무중단 배포하라." and "무중단
                    // 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
                    // 않게 하는 것을 포함한다."
                    // The connection made ahead of the bind of the local
                    // HTTP owner goes to the mount owner on Linux when both
                    // owners stand, which takes the drives of the controller
                    // before this one through their hand, and to the update
                    // owner otherwise, which hands that controller the stop.
                    let update = cfg_select! {
                        all(
                            feature = "mount",
                            feature = "update",
                            target_os = "linux"
                        ) => match (
                            Update::open(&args, &switches, tx.detach()).await?,
                            &mount,
                        ) {
                            (Some(update), Some(mount)) => {
                                mount.precede().await?;
                                Some(update)
                            }
                            (update, _) => {
                                let update = update.map(Update::precede);
                                OptionFuture::from(update).await
                            }
                        },
                        feature = "update" => {
                            OptionFuture::from(
                                Update::open(&args, &switches, tx.detach())
                                    .await?
                                    .map(Update::precede),
                            )
                            .await
                        }
                        _ => None::<()>,
                    };
                    let mut http = Http::bind(&switches, tx.detach()).await?;
                    let identity = if http.is_some() {
                        Some(Identity::read().await?)
                    } else {
                        None
                    };
                    if let (Some(http), Some(identity)) =
                        (&mut http, &identity)
                    {
                        identity.clone().register(http, &switches).await?;
                        Stop::register(http, root.sender());
                        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고,
                        // 데스크톱 환경에서는 트레이 아이콘을 가져야 한다."
                        cfg_select! {
                            all(
                                feature = "tray",
                                feature = "update",
                                target_os = "macos"
                            ) => {
                                if let Some(update) = &update {
                                    update.register(http);
                                }
                            }
                            _ => {}
                        }
                        // 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션
                        // 숫자, 파일시스템 마운트 수 등 수량을 아주 간단히
                        // 보여주고"
                        cfg_select! {
                            feature = "desktop" => match &desktop {
                                Some(desktop) => Telemetry::register(
                                    http,
                                    desktop.sessions(),
                                ),
                                None => Telemetry::register(
                                    http,
                                    Telemetry::without_desktop(),
                                ),
                            },
                            _ => Telemetry::register(
                                http,
                                Telemetry::without_desktop(),
                            ),
                        }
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
                    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
                    // 연결이 끊기지 않게 하는 것을 포함한다."
                    // Windows admits one adapter of the network of the
                    // account per machine, which the controller before this
                    // one holds until its end, so this one hands it the stop
                    // and waits for that end ahead of its own open; the
                    // certificate authorities of the VPN owner stand read
                    // ahead of that stop, outside the handover (DataPond-ARM:
                    // 3.5 s for the ROOT store).
                    cfg_select! {
                        all(
                            feature = "vpn",
                            any(
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ) => {
                            let trust = Trust::open().await;
                        }
                        _ => {}
                    }
                    cfg_select! {
                        all(
                            feature = "update",
                            feature = "vpn",
                            target_os = "windows"
                        ) => {
                            let succeed = update.map(Update::succeed);
                            let mut update = OptionFuture::from(succeed).await;
                            let handover =
                                update.as_mut().and_then(Update::handover);
                            // The drives the handover carries beside the
                            // pairs of the VPN owner, for the mount owner.
                            #[cfg(feature = "mount")]
                            let carried =
                                mount.as_ref().and(handover.as_ref()).cloned();
                        }
                        _ => {
                            let handover: Option<Vec<u8>> = None;
                        }
                    }
                    // 교시: "이후, 해당 컨트롤러는 콘솔의 릴레이 서버에
                    // 등록된다."
                    // 교시: "즉, 하나의 계정이 그 자체로 하나의 클러스터가
                    // 되는 것이다."
                    // 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시
                    // 홀펀칭해 고성능 VPN 을 뚫어 사용하라고 했다."
                    // A machine whose kernel opens no interface for this
                    // controller keeps every other subsystem.
                    let tunnel = cfg_select! {
                        all(
                            feature = "vpn",
                            any(
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ) => {{
                            let mut stage = "disabled";
                            let tunnel = match Vpn::open(
                                &switches,
                                tx.detach(),
                                args.settings.clone(),
                                settings.vpn,
                                handover,
                                trust,
                                &mut stage,
                            )
                            .await
                            {
                                Ok(tunnel) => tunnel,
                                Err(error) => {
                                    let line = format!(
                                        "failed to open the network of the \
                                         account at {stage}: {error}"
                                    );
                                    tx.send(line).await?;
                                    None
                                }
                            };
                            if tunnel.is_none()
                                && let Some(http) = &mut http
                            {
                                Vpn::register_down(http, stage);
                            }
                            tunnel
                        }},
                        _ => None::<()>,
                    };
                    // 교시: "원격 데스크톱도 마찬가지다, 로컬 컨트롤러가
                    // 없다면 원격 데스크톱도 없다." and "로컬이든 원격이든
                    // 리소스에 대한 모든 접근은 로컬 컨트롤러를 통해야 한다."
                    // The HTTP owner of this machine in the network of the
                    // account serves its enabled peer routes to other
                    // controllers, and the local HTTP
                    // owner reaches theirs through it; a machine whose
                    // interface takes no listener keeps every other
                    // subsystem.
                    #[allow(unused_mut)]
                    let mut peers = cfg_select! {
                        all(
                            feature = "vpn",
                            any(
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ) => match (&tunnel, &mut http) {
                            (Some(vpn), Some(http)) => {
                                match Http::listen(vpn.peers(), tx.detach())
                                    .await
                                {
                                    Ok(mut peers) => {
                                        if let Some(identity) = &identity {
                                            identity
                                                .clone()
                                                .register(&mut peers, &switches)
                                                .await?;
                                        }
                                        cfg_select! {
                                            feature = "desktop" => {
                                                if let Some(desktop) = &desktop
                                                {
                                                    desktop
                                                        .register(&mut peers);
                                                }
                                            }
                                            _ => {}
                                        }
                                        cfg_select! {
                                            all(
                                                feature = "filesystem",
                                                feature = "mount"
                                            ) => match &mount {
                                                Some(mount) => {
                                                    Filesystem::register(
                                                        &mut peers,
                                                        &switches,
                                                        mount.reach(),
                                                    )
                                                }
                                                None => Filesystem::register(
                                                    &mut peers,
                                                    &switches,
                                                    async |path| Ok(path),
                                                ),
                                            },
                                            feature = "filesystem" => {
                                                Filesystem::register(
                                                    &mut peers,
                                                    &switches,
                                                    async |path| Ok(path),
                                                );
                                            }
                                            _ => {}
                                        }
                                        cfg_select! {
                                            feature = "mount" => {
                                                if let Some(mount) = &mount {
                                                    mount.show(&mut peers);
                                                }
                                            }
                                            _ => {}
                                        }
                                        vpn.register(&mut peers);
                                        Peer::reach(http, Vpn::peer);
                                        Some(peers)
                                    }
                                    Err(error) => {
                                        let line = format!(
                                            "failed to listen in the network \
                                             of the account: {error}"
                                        );
                                        tx.send(line).await?;
                                        None
                                    }
                                }
                            }
                            _ => None,
                        },
                        _ => None::<Http>,
                    };
                    let workspace = cfg_select! {
                        feature = "workspace" => {
                            Workspace::open(
                                &switches,
                                cfg_select! {
                                    all(
                                        feature = "vpn",
                                        any(
                                            target_os = "linux",
                                            target_os = "macos",
                                            target_os = "windows"
                                        )
                                    ) => tunnel.as_ref().map(Vpn::accounts),
                                    _ => None,
                                },
                                tx.detach(),
                                args.settings.clone(),
                            )
                            .await?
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
                                tx.detach(),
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
                            #[cfg(feature = "vpn")]
                            if let Some(peers) = &mut peers {
                                account.register_peer(peers);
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
                    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한
                    // UX 가 없어야 한다."
                    // The mount owner hands each change of the drives of
                    // this machine to the workspace owner, when both stand.
                    cfg_select! {
                        feature = "mount" => {
                            let drives = cfg_select! {
                                feature = "workspace" => {
                                    workspace.as_ref().map(Workspace::drives)
                                }
                                _ => {
                                    None::<
                                        fn()
                                            -> ::core::future::Ready<Result<()>>,
                                    >
                                }
                            };
                        }
                        _ => {}
                    }
                    // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한
                    // UX 가 없어야 한다."
                    cfg_select! {
                        all(feature = "tray", windows) => {
                            let changed = cfg_select! {
                                feature = "workspace" => {
                                    workspace.as_ref().map(Workspace::drives)
                                }
                                _ => {
                                    None::<
                                        fn()
                                            -> ::core::future::Ready<Result<()>>,
                                    >
                                }
                            };
                            let notified = tray.map(|tray| {
                                let stop = tray.stop();
                                let run = tray.run(root.sender(), changed);
                                (stop, spawn_local(run))
                            });
                        }
                        _ => {}
                    }
                    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고,
                    // 모두 즉각 반응하고"
                    // The VPN and desktop owners hand each change of their
                    // counts to the workspace owner, when both stand.
                    cfg_select! {
                        all(
                            feature = "vpn",
                            any(
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ) => {
                            let pairs = cfg_select! {
                                feature = "workspace" => {
                                    workspace.as_ref().map(Workspace::change)
                                }
                                _ => {
                                    None::<
                                        fn()
                                            -> ::core::future::Ready<Result<()>>,
                                    >
                                }
                            };
                        }
                        _ => {}
                    }
                    cfg_select! {
                        feature = "desktop" => {
                            let viewers = cfg_select! {
                                feature = "workspace" => {
                                    workspace.as_ref().map(Workspace::change)
                                }
                                _ => {
                                    None::<
                                        fn()
                                            -> ::core::future::Ready<Result<()>>,
                                    >
                                }
                            };
                        }
                        _ => {}
                    }
                    let workspaced = cfg_select! {
                        feature = "workspace" => workspace.map(|workspace| {
                            if let Some(http) = &mut http {
                                cfg_select! {
                                    feature = "desktop" => match &desktop {
                                        Some(desktop) => workspace
                                            .register(http, desktop.sessions()),
                                        None => workspace.register(
                                            http,
                                            Telemetry::without_desktop(),
                                        ),
                                    },
                                    _ => workspace.register(
                                        http,
                                        Telemetry::without_desktop(),
                                    ),
                                }
                            }
                            #[cfg(feature = "vpn")]
                            if let Some(peers) = &mut peers {
                                workspace.register_peer(peers);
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
                    let tunneled = cfg_select! {
                        all(
                            feature = "vpn",
                            any(
                                target_os = "linux",
                                target_os = "macos",
                                target_os = "windows"
                            )
                        ) => tunnel.map(|vpn| {
                            if let Some(http) = &mut http {
                                vpn.register(http);
                                #[cfg(target_os = "windows")]
                                cfg_select! {
                                    feature = "mount" => Stop::register_handing(
                                        http,
                                        root.sender(),
                                        vpn.handing(),
                                        mount.as_ref().map(Mount::handing),
                                    ),
                                    _ => Stop::register_handing(
                                        http,
                                        root.sender(),
                                        vpn.handing(),
                                    ),
                                }
                            }
                            let stop = vpn.stop();
                            let account = settings.account.clone();
                            let run = vpn.run(account, root.sender(), pairs);
                            (stop, spawn_local(run))
                        }),
                        _ => tunnel.map(|()| {
                            (
                                ::core::future::ready(Ok(())),
                                ::core::future::ready(Ok(())),
                            )
                        }),
                    };
                    let relayed = cfg_select! {
                        feature = "relay" => relay.map(|relay| {
                            let stop = relay.stop();
                            let account = settings.account;
                            let links = settings.links;
                            let run = relay.run(account, links, root.sender());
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
                    // 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는
                    // 30분 단위 주기로 버전을 확인해 무중단 롤아웃을 한다."
                    let updated = cfg_select! {
                        feature = "update" => update.map(|update| {
                            let stop = update.stop();
                            (stop, spawn_local(update.run(root.sender())))
                        }),
                        _ => update.map(|()| {
                            (
                                ::core::future::ready(Ok(())),
                                ::core::future::ready(Ok(())),
                            )
                        }),
                    };
                    let mounted = cfg_select! {
                        feature = "mount" => mount.map(|mount| {
                            if let Some(http) = &mut http {
                                mount.register(http, root.sender());
                            }
                            let stop = mount.stop();
                            cfg_select! {
                                all(
                                    feature = "update",
                                    feature = "vpn",
                                    target_os = "windows"
                                ) => {{
                                    // 교시: "무중단 배포에는 마운트나 VPN,
                                    // 원격 접속 등 일체 연결이 끊기지 않게
                                    // 하는 것을 포함한다."
                                    // The drives of the controller before
                                    // this one mount again beside the serve.
                                    let resumed = carried.map(|carried| {
                                        mount.resume(carried)
                                    });
                                    let run = mount.run(root.sender(), drives);
                                    let resumed = OptionFuture::from(resumed);
                                    let run = async move {
                                        let (ran, resumed) =
                                            join(run, resumed).await;
                                        ran.and(resumed.unwrap_or(Ok(())))
                                    };
                                    (stop, spawn_local(run))
                                }}
                                _ => {{
                                    let run = mount.run(root.sender(), drives);
                                    (stop, spawn_local(run))
                                }}
                            }
                        }),
                        _ => mount.map(|()| {
                            (
                                ::core::future::ready(Ok(())),
                                ::core::future::ready(Ok(())),
                            )
                        }),
                    };
                    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든
                    // 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을
                    // 원칙으로 한다."
                    let shown = cfg_select! {
                        feature = "desktop" => desktop.map(|desktop| {
                            if let (Some(http), Some(identity)) =
                                (&mut http, &identity)
                            {
                                let peer = cfg_select! {
                                    all(
                                        feature = "vpn",
                                        any(
                                            target_os = "linux",
                                            target_os = "macos",
                                            target_os = "windows"
                                        )
                                    ) => peers.as_ref().map(|_| Vpn::peer as _),
                                    _ => None,
                                };
                                desktop.register_local(
                                    http,
                                    &identity.info().id,
                                    peer,
                                );
                            }
                            let stop = desktop.stop();
                            (stop, spawn_local(desktop.run(viewers)))
                        }),
                        _ => desktop.map(|()| {
                            (
                                ::core::future::ready(Ok(())),
                                ::core::future::ready(Ok(())),
                            )
                        }),
                    };
                    // 교시: "결함은 늘 우리 코드 탓" A controller whose
                    // local HTTP owner or relay sessions stand answering
                    // nothing ends to start again (DataPond-ARM 639).
                    let words: fn() -> Option<[u64; 2]> = cfg_select! {
                        feature = "relay" => Relay::words,
                        _ => || None,
                    };
                    let watch = match &http {
                        Some(http) => {
                            match Watch::open_at(
                                http.address(),
                                root.sender(),
                                tx.detach(),
                                words,
                            )
                            .await
                            {
                                Ok(watch) => Some(watch),
                                Err(error) => {
                                    let line = format!(
                                        "failed to start the watch of the \
                                         controller: {error}"
                                    );
                                    tx.send(line).await?;
                                    None
                                }
                            }
                        }
                        None => None,
                    };
                    let stop = http.as_ref().map(Http::stop);
                    let served = http.map(|http| http.run(root.sender()));
                    let served = OptionFuture::from(served);
                    let peered = peers.as_ref().map(Http::stop);
                    let reached = peers.map(|peers| peers.run(root.sender()));
                    let reached = OptionFuture::from(reached);
                    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
                    // The first stop of the local HTTP owner closes its
                    // listening socket, so the subsystem owners end with
                    // zero new connections; the drives of the mount owner
                    // end beside the end of the other owners, each closing
                    // its link through its own closing frame, and then the
                    // second stop of the local HTTP owner shuts down every
                    // connection still live,
                    // the one of a mount whose client keeps it against the
                    // closing frame among them, ahead of the end of the
                    // mount owner.
                    let rooted = async {
                        let outcome = root.run().await;
                        Watch::stop();
                        let outcome = match &stop {
                            Some(stop) => outcome.and(stop.send(None).await),
                            None => outcome,
                        };
                        let outcome = match &peered {
                            Some(stop) => outcome.and(stop.send(None).await),
                            None => outcome,
                        };
                        let (drives, mounted) = mounted.unzip();
                        // The workspace owner ends ahead of the relay owner:
                        // its stop answers each held request, so the answer
                        // task of a stream of the relay that carries one
                        // reads its whole answer and the session ends.
                        let ended = async {
                            let ended = end(owned, "account", &tx).await;
                            let ended = ended
                                .and(end(workspaced, "workspace", &tx).await);
                            let ended =
                                ended.and(end(relayed, "relay", &tx).await);
                            let ended =
                                ended.and(end(shared, "share", &tx).await);
                            let ended =
                                ended.and(end(updated, "update", &tx).await);
                            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속
                            // 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
                            // The second stop of the HTTP owner of the
                            // network of the account shuts down each
                            // connection of another controller while that
                            // network stands, ahead of the end of the remote
                            // desktop and the VPN owner, so the end of each
                            // one reaches its controller, which connects to
                            // the successor of this controller at once.
                            let ended = match &peered {
                                Some(stop) => ended.and(stop.send(None).await),
                                None => ended,
                            };
                            let ended =
                                ended.and(end(shown, "desktop", &tx).await);
                            let ended =
                                ended.and(end(tunneled, "VPN", &tx).await);
                            cfg_select! {
                                all(feature = "tray", windows) => {
                                    ended.and(end(notified, "tray", &tx).await)
                                }
                                _ => ended,
                            }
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
                    let served = join(served, reached);
                    let (outcome, (served, reached)) =
                        join(rooted, served).await;
                    if let Some(watch) = watch {
                        watch.close();
                    }
                    let outcome = outcome.and(served.unwrap_or(Ok(())));
                    outcome.and(reached.unwrap_or(Ok(())))
                }
                _ => {
                    drop(switches);
                    root.run().await
                }
            }
        };
        let outcome = outcome.await.and(end(signaled, "signal", &tx).await);
        let outcome = outcome.and(end(trayed, "tray", &tx).await);
        let outcome = outcome.and(root.close().await);
        // Each start of a controller unlinks the log files past the newest
        // ones, so the end of each controller names its outcome in its own
        // log, the end of a stop among them.
        let line = match &outcome {
            Ok(()) => String::from("the controller ends"),
            Err(error) => format!("{error}"),
        };
        tx.send(line).await?;
        tx.close().await?;
        outcome
    };
    let (outcome, logged) = join(ended, log.run()).await;
    logged?;
    outcome
}

/// What the worker of the controller takes beside the menu bar of the main
/// thread: the arguments, the switches and the root owner of the controller.
#[cfg(all(feature = "tray", target_os = "macos"))]
type Hosted = (Args, ArgMatches, Root, Settings, Log, TypedTx<String>);

// 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
/// The worker of the controller beside the menu bar of the main thread:
/// runs the controller of the arguments it takes, hands its outcome back
/// and then ends the menu bar.
#[cfg(all(feature = "tray", target_os = "macos"))]
async fn worker(
    hosted: ThreadArgs<(Hosted, TypedTx<Result<()>>)>,
) -> Result<()> {
    let ((args, switches, root, settings, log, tx), ends) =
        hosted.signal.next().await?;
    let ended = controller(args, switches, root, settings, log, tx).await;
    let sent = ends.send(ended).await.and(ends.close().await);
    sent.and(MenuBar::stop().await)
}

// 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
/// Hands the stop of `owner`, when it stands, to its owner and awaits the
/// end of the task of that owner; an owner that stands `SLOW` past its stop
/// leaves one line with its name `name` on `log`.
async fn end<S, O>(
    owner: Option<(S, O)>,
    name: &str,
    log: &TypedTx<String>,
) -> Result<()>
where
    S: Future<Output = Result<()>>,
    O: Future<Output = Result<()>>,
{
    let Some((stop, owned)) = owner else {
        return Ok(());
    };
    stop.await?;
    let mut owned = pin!(owned);
    match select(owned.as_mut(), pin!(time::sleep(SLOW))).await {
        Either::Left((ended, _)) => ended,
        Either::Right(_) => {
            let line = format!("the {name} owner stands past its stop");
            let _ = log.send(line).await;
            cfg_select! {
                windows => owned.await,
                _ => {
                    // The task of the owner runs on detached and ends with
                    // the process, so the owners after it end in turn.
                    let past = pin!(time::sleep(PAST));
                    match select(owned, past).await {
                        Either::Left((ended, _)) => ended,
                        Either::Right((slept, _)) => {
                            let line = format!(
                                "the end of the controller goes on past the \
                                 {name} owner"
                            );
                            let _ = log.send(line).await;
                            slept
                        }
                    }
                }
            }
        }
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
/// The controller as the export of the engine library, which the resident of
/// Windows loads and enters in its own process: the library carries its own
/// runtime and eDMA, so the export runs the controller on that runtime on
/// the thread the resident gives it, beside the engine before it on another.
/// An engine that an engine of its own update followed ends its thread with
/// its runtime past its run, its fault left as one line, and the process
/// stays with the engine that took over: the drop of the runtime reaps every
/// work it aborted ahead of the free of the queue in the storage of its
/// thread, and the read of the device ends ahead of the hand, whose late
/// completion failed both machines at a free in ntdll once the thread of
/// 533u ended (DataPond-VM and DataPond-ARM, 533u -> 533v). An engine that
/// ends clean with zero follower ends the process.
#[cfg(all(feature = "engine", windows))]
#[::wasm_direct_core::export(namespace = "controller", name = "engine")]
pub async fn engine() -> Result<()> {
    let ended = ::wasm_direct_core::try_block_on(async {
        let ended = run().await;
        if crate::resident::Resident::followed() {
            if let Err(error) = &ended {
                ::wasm_direct_core::tracing::warn!(
                    "the engine ended after its follower took over: {error}"
                );
            }
            // The thread ends with its runtime, whose drop reaps every work
            // it aborted, and the process stays with the engine that took
            // over: the read of the device ended ahead of the hand (`WOKEN`
            // of the VPN owner), so no completion of this runtime reaches
            // the port of that engine or the storage of this thread past it.
            return Ok(());
        }
        ended
    });
    if ended.is_ok() && !crate::resident::Resident::followed() {
        // SAFETY: the engine ended clean with zero follower, so the process
        // holds zero engine past it.
        unsafe { crate::os::windows::ExitProcess(0) }
    }
    ended
}

#[cfg(all(test, not(windows)))]
mod cases {
    use alloc::string::String;
    use core::future::{pending, ready};

    use wasm_direct_core::{
        RuntimeBuilder, builtins::pipe, default::TryDefault, result::Result,
    };

    use super::end;

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
    // 않게 하는 것을 포함한다."
    /// An owner that stands past its stop for good leaves the end of the
    /// controller going on after `SLOW` and `PAST`, with one line for each,
    /// so the VPN owner after it ends and frees its endpoint.
    #[test]
    fn an_owner_past_its_stop_leaves_the_end_going_on() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let log = pipe::pipe2::<String>(4).await.unwrap();
            let owner = Some((ready(Ok(())), pending::<Result<()>>()));
            end(owner, "relay", &log.tx).await.unwrap();
            let first = log.rx.next().await.unwrap();
            assert_eq!(first, "the relay owner stands past its stop");
            let second = log.rx.next().await.unwrap();
            assert_eq!(
                second,
                "the end of the controller goes on past the relay owner"
            );
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }
}
