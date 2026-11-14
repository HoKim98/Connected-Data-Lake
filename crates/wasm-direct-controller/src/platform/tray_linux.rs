//! One task owns the Linux tray's Rust/eDMA X11 connection.
mod browser;
mod consts;

use crate::Settings;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::ErrorKind,
    fd::RawFd,
    futures::{self, FutureExt},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_x11::tray::{Tray, TraySpec};

#[derive(Clone, Copy, Default)]
enum Action {
    #[default]
    None,
    Open,
    Stop,
}

enum Command {
    Dispatch,
    Stop,
}

// 교시: "wasm-direct-x11 는 장식이냐?"
async fn open(settings: &Settings) -> Result<Tray> {
    let display = settings
        .environment
        .x11()
        .await?
        .ok_or(ErrorKind::NotFound)?;
    let pixels = super::icon::rgba();
    Tray::open(
        &display,
        &TraySpec {
            title: consts::APPLICATION,
            labels: &consts::MENU,
            pixels: &pixels,
            width: super::consts::ICON_SIZE as u16,
            height: super::consts::ICON_SIZE as u16,
        },
    )
    .await
}

async fn dispatch(tray: &mut Tray) -> Result<Action> {
    match tray.dispatch().await? {
        Some(0) => Ok(Action::Open),
        Some(1) => {
            tray.show_message(
                consts::ABOUT,
                &consts::DESCRIPTION,
                consts::CLOSE,
            )
            .await?;
            Ok(Action::None)
        }
        Some(2) => Ok(Action::Stop),
        _ => Ok(Action::None),
    }
}

async fn worker(
    settings: Settings,
    commands: TypedPipe2<Command>,
    replies: TypedTx<Result<(Action, RawFd)>>,
) -> Result<()> {
    let mut tray = None::<Tray>;
    let answer = async {
        while let Command::Dispatch = commands.rx.next().await? {
            let result = async {
                // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로
                // 하는데, 작업이 없으면 스케줄러가 CPU를 할당하지 않고"
                // The open tray's X11 receive is its queue: the owner sleeps
                // in eDMA recv until the panel or pointer sends an event.
                match tray.as_mut() {
                    Some(tray) => tray.wait().await?,
                    None => {
                        tray = Some(
                            crate::task::initialize(
                                settings.diagnostics.as_ref(),
                                open(&settings),
                            )
                            .await?,
                        );
                    }
                }
                let tray = tray.as_mut().ok_or(ErrorKind::NotFound)?;
                Ok((dispatch(tray).await?, tray.raw_fd()))
            }
            .await;
            replies.send(result).await?;
        }
        Ok(())
    }
    .await;
    if let Some(tray) = tray {
        tray.close().await;
    }
    let replied = replies.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(replied).and(read).and(write)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(crate) async fn run(
    settings: Settings,
    _runtime: RuntimeBuilder,
) -> Result<()> {
    let replies = builtins::pipe::pipe2(consts::REPLIES).await?;
    let owned = settings.clone();
    let answers = replies.tx;
    let (commands, work) =
        crate::task::owner(consts::REPLIES, move |commands| {
            worker(owned, commands, answers)
        })
        .await?;
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The tray awaits its owner's event reply on the one reply queue and the
    // stop watch together, so a stop ends the loop at once and an idle
    // desktop costs no tick.
    let stop = settings.shutdown.watch().await?;
    let answer: Result<()> = async {
        let requested = stop.wait().fuse();
        futures::pin_mut!(requested);
        let mut connection = None;
        loop {
            commands.send(Command::Dispatch).await?;
            let received = replies.rx.next().fuse();
            futures::pin_mut!(received);
            let (action, fd) = futures::select! {
                stopped = requested => {
                    // Interrupt the X11 receive, then consume its eDMA
                    // completion before the reply queue closes.
                    if let Some(fd) = connection {
                        crate::http::shutdown(fd);
                    }
                    let _ = received.await;
                    return stopped;
                }
                received = received => received??,
            };
            connection = Some(fd);
            match action {
                Action::Open => {
                    if let Err(error) = browser::open(
                        &settings,
                        &settings.config.console_origin,
                    )
                    .await
                    {
                        if let Some(diagnostics) = &settings.diagnostics {
                            diagnostics
                                .write(
                                    super::DiagnosticLevel::Error,
                                    format_args!("Data Pond console: {error}"),
                                )
                                .await?;
                        }
                    }
                }
                Action::Stop => {
                    settings.shutdown.request().await?;
                }
                Action::None => (),
            }
        }
    }
    .await;
    let unwatched = stop.close().await;
    let stopped = commands.send(Command::Stop).await;
    let joined = work.busy_join().await;
    let read = replies.rx.close().await;
    answer.and(unwatched).and(stopped).and(joined).and(read)
}
