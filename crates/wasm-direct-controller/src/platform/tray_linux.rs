//! One task owns the Linux tray's Rust/eDMA X11 connection.
mod browser;
mod consts;

use crate::Settings;
use core::time::Duration;
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::ErrorKind,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use wasm_direct_x11::{
    Display,
    tray::{Tray, TraySpec},
};

#[derive(Clone, Copy, Default)]
enum Action {
    #[default]
    None,
    Open,
    Stop,
}

enum Command {
    Dispatch(TypedTx<Result<Action>>),
    Stop,
}

// 교시: "wasm-direct-x11 는 장식이냐?"
async fn open(settings: &Settings) -> Result<Tray> {
    let display = Display::discover(
        settings.environment.display.as_deref(),
        settings.environment.xauthority.as_deref(),
    )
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
) -> Result<()> {
    let mut tray = None;
    let mut retiring = crate::task::Retiring::new();
    let answer = async {
        while let Command::Dispatch(reply) = commands.rx.next().await? {
            retiring.reap().await;
            let result = async {
                if tray.is_none() {
                    tray = Some(
                        crate::task::initialize(
                            settings.diagnostics.as_ref(),
                            open(&settings),
                        )
                        .await?,
                    );
                }
                dispatch(tray.as_mut().ok_or(ErrorKind::NotFound)?).await
            }
            .await;
            retiring.complete(reply, result);
        }
        Ok(())
    }
    .await;
    if let Some(tray) = tray {
        tray.close().await;
    }
    let retired = retiring.close().await;
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    answer.and(retired).and(read).and(write)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
pub(crate) async fn run(
    settings: Settings,
    _runtime: RuntimeBuilder,
) -> Result<()> {
    let owned = settings.clone();
    let (commands, work) =
        crate::task::owner(consts::REPLIES, move |commands| {
            worker(owned, commands)
        })
        .await?;
    let answer = async {
        while !settings.shutdown.stopped().await? {
            let reply = builtins::pipe::pipe2(consts::REPLIES).await?;
            let result = match commands.send(Command::Dispatch(reply.tx)).await
            {
                Ok(()) => crate::task::receive(&reply.rx).await,
                Err(error) => Err(error),
            };
            let closed = reply.rx.close().await;
            let action = result??;
            closed?;
            match action {
                Action::Open => {
                    if let Err(error) =
                        browser::open(&settings.config.console_origin).await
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
                    break;
                }
                Action::None => (),
            }
            builtins::time::sleep(Duration::from_millis(
                consts::POLL_MILLISECONDS,
            ))
            .await?;
        }
        Ok(())
    }
    .await;
    let stopped = commands.send(Command::Stop).await;
    let joined = work.busy_join().await;
    answer.and(stopped).and(joined)
}
