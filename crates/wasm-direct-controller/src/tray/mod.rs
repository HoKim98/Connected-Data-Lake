//! The tray of the controller on the Windows desktop.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::{
    convert::identity,
    ffi::c_void,
    mem,
    pin::pin,
    ptr::{self, null, null_mut},
};

use wasm_direct_core::{
    RuntimeBuilder,
    builtins::{pipe, process},
    clap::{Arg, ArgAction, ArgMatches, Command},
    default::TryDefault,
    error::{Error, ErrorKind},
    fd::RawFd,
    fs,
    futures::future::{Either, join, select},
    path::PathBuf,
    pipe::{TypedPipe2, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};

use crate::os::windows::{
    AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW,
    DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos,
    GetMessageW, GetModuleFileNameW, GetSystemMetrics, ICON_VERSION,
    MB_ICONINFORMATION, MF_STRING, Message, MessageBoxW, NIF_ALL, NIM_ADD,
    NIM_DELETE, NotifyIconData, Point, PostMessageW, RegisterClassW,
    RegisterWindowMessageW, SM_CXSMICON, SetForegroundWindow,
    Shell_NotifyIconW, TPM_RETURNCMD, TrackPopupMenu, UnregisterClassW,
    WM_CLOSE, WM_DEVICECHANGE, WM_LBUTTONUP, WM_NOTICE, WM_RBUTTONUP, WM_TRAY,
    WindowClass, notice,
};

#[cfg(feature = "engine")]
use crate::os::windows::GetModuleHandleExW;

#[cfg(feature = "engine")]
use self::consts::HANDLE_FLAGS;
use self::consts::{
    ABOUT, ABOUT_TEXT, ASSETS_ID, BACKSLASH, CLOSED, CONSOLE, ENV, EXPLORER,
    ICON, ID, MENU, NAME, NAME_UNITS, OPEN, PNG, QUEUE, REPLIES, SIZES, STOP,
    SYSTEM_ENV, SYSTEM_ID, TASKBAR, THREADS,
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다. 트레이 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을
// 순서대로 두어야 한다. About 창 등 트레이 일체를 영어로 작성한다." and "니놈
// 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
/// The tray of the controller on the Windows desktop: the icon of the
/// controller in the notification area with its menu "Open", "About" and
/// "Stop" in that order. Its window lives on a worker of `PoolBuilder` of
/// wasm-direct-core, whose thread waits on the message queue of that window
/// (`src/os/windows.rs` holds the ground), so the controller at rest spends
/// zero CPU on it: "Open" shows the console in the browser of the desktop
/// through the process start of wasm-direct-core, "About" shows the About
/// window, and "Stop" hands the root owner `Ok(())`, the stop of the
/// controller.
pub struct Tray {
    assets: Option<String>,
    log: TypedTx<String, RawFd>,
    queue: TypedPipe2<Option<()>>,
    system: String,
}

/// What the tray owner takes on its worker: the sending end of the root
/// owner, that of the log owner, the system directory of Windows, the
/// directory of the icon, the reply pipes of its window and of its end, and
/// the pipe of the changes of the devices.
struct Owned {
    root: TypedTx<Result<()>, RawFd>,
    log: TypedTx<String, RawFd>,
    system: String,
    assets: Option<String>,
    windows: TypedTx<Result<usize>>,
    ends: TypedTx<Result<()>>,
    changes: TypedTx<Option<()>>,
}

impl Tray {
    /// Adds the switch `--tray` of the subsystem and the system directory of
    /// Windows `--tray-system-root`, each also taken from its environment
    /// value (`WASM_DIRECT_CONTROLLER_TRAY`, `SystemRoot`), and the directory
    /// of the icon `--tray-assets` to the Clap command.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).env(ENV).action(ArgAction::SetTrue);
        let system = Arg::new(SYSTEM_ID)
            .long(SYSTEM_ID)
            .env(SYSTEM_ENV);
        let assets = Arg::new(ASSETS_ID).long(ASSETS_ID);
        command.arg(switch).arg(system).arg(assets)
    }

    /// Opens the pipe of the tray owner through one eDMA work when the
    /// switch stands in `switches`, its fault lines going to the log owner
    /// through `log`, else answers `None`.
    pub async fn open(
        switches: &ArgMatches,
        log: TypedTx<String, RawFd>,
    ) -> Result<Option<Self>> {
        if !switches.get_flag(ID) {
            return Ok(None);
        }
        let system = switches.get_one::<String>(SYSTEM_ID);
        let system = system.cloned().unwrap_or_default();
        let assets = switches.get_one::<String>(ASSETS_ID).cloned();
        let queue = pipe::pipe2(QUEUE).await?;
        Ok(Some(Self {
            assets,
            log,
            queue,
            system,
        }))
    }

    /// The stop of the tray owner, for the end of the controller through
    /// another stop.
    pub fn stop(&self) -> impl Future<Output = Result<()>> + use<> {
        let queue = self.queue.tx.detach();
        async move { queue.send(None).await }
    }

    // 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
    /// Opens the window of the tray on its worker and waits on the eDMA
    /// reads of the pipe of its stop and of the end of the worker: the stop
    /// closes the window, so the worker removes the icon and ends; an end of
    /// the worker ahead of the stop, such as a close of the window by
    /// another process, hands the root owner its outcome and the owner
    /// waits on for its stop; then the pipe closes inside the work of the
    /// owner. Each arrival and removal of a device goes to `drives`, when
    /// given.
    pub async fn run(
        mut self,
        root: TypedTx<Result<()>, RawFd>,
        drives: Option<impl AsyncFn() -> Result<()>>,
    ) -> Result<()> {
        let served = self.serve(root, drives.as_ref()).await;
        let closed = self.queue.rx.close().await;
        served.and(closed).and(self.queue.tx.close().await)
    }

    /// Starts the worker of the tray owner, takes the handle of its window
    /// and waits for the stop or for the end of the worker; a window that
    /// stays unopened hands its fault to the root owner, and the owner then
    /// waits for its stop; each change of the devices the worker hands on
    /// the way goes to `drives`, when given.
    async fn serve(
        &mut self,
        root: TypedTx<Result<()>, RawFd>,
        drives: Option<&impl AsyncFn() -> Result<()>>,
    ) -> Result<()> {
        let windows = pipe::pipe2(REPLIES).await?;
        let ends = pipe::pipe2(REPLIES).await?;
        let changes = pipe::pipe2(REPLIES).await?;
        let owned = Owned {
            root,
            log: self.log.detach(),
            system: mem::take(&mut self.system),
            assets: self.assets.take(),
            windows: windows.tx,
            ends: ends.tx,
            changes: changes.tx,
        };
        let opened = async {
            let pool = Self::pool(owned).await;
            let window = windows.rx.next().await;
            let closed = windows.rx.close().await;
            let pool = pool?;
            closed?;
            Ok::<_, Error>((pool, window??))
        };
        let (pool, window) = match opened.await {
            Ok(opened) => opened,
            Err(error) => {
                let sent = root.send(Err(error)).await;
                let stopped = self.queue.rx.next().await.map(drop);
                let closed = ends.rx.close().await;
                return sent
                    .and(stopped)
                    .and(closed)
                    .and(changes.rx.close().await);
            }
        };
        let window = ptr::with_exposed_provenance_mut::<c_void>(window);
        let served = {
            let mut stopped = pin!(self.queue.rx.next());
            let mut serving = pin!(ends.rx.next());
            // 교시: "사용자가 수동으로 새로고침 버튼을 누르는 오만한 UX 가
            // 없어야 한다."
            // The read of the changes stays across the turns, so a read in
            // flight is never dropped; a closed pipe of changes comes with
            // the end of the worker, so the owner then waits on its end and
            // its stop alone.
            let mut changed = pin!(changes.rx.next());
            let mut open = true;
            let ended = loop {
                let ended = select(serving.as_mut(), stopped.as_mut());
                match select(changed.as_mut(), ended).await {
                    Either::Left((Ok(_), _)) => {
                        changed.set(changes.rx.next());
                        if let Some(drives) = drives
                            && let Err(error) = drives().await
                        {
                            let line = format!(
                                "failed to hand the change of the drives: {error}"
                            );
                            let _ = self.log.send(line).await;
                        }
                    }
                    Either::Left((Err(_), ended)) => {
                        open = false;
                        break ended.await;
                    }
                    Either::Right((ended, _)) => break ended,
                }
            };
            // The worker hands changes up to its end, so the owner takes
            // them to their close on the way to that end.
            let drained = async {
                while open && changed.as_mut().await.is_ok() {
                    changed.set(changes.rx.next());
                }
            };
            match ended {
                Either::Left((served, stopped)) => {
                    let sent = root.send(served.and_then(identity)).await;
                    let (stopped, ()) = join(stopped, drained).await;
                    sent.and(stopped.map(drop))
                }
                Either::Right((stopped, serving)) => {
                    unsafe { PostMessageW(window, WM_CLOSE, 0, 0) };
                    let (served, ()) = join(serving, drained).await;
                    stopped.map(drop).and(served.and_then(identity))
                }
            }
        };
        drop(pool);
        let closed = ends.rx.close().await;
        served.and(closed).and(changes.rx.close().await)
    }

    /// The worker of the tray owner, one local thread of `PoolBuilder` of
    /// wasm-direct-core on the default runtime builder, with `owned` handed
    /// to it.
    async fn pool(owned: Owned) -> Result<ThreadPool<Owned>> {
        let rt = RuntimeBuilder::try_default()?;
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: THREADS,
            rt,
        };
        let pool = pool.build(Self::own).await?;
        pool.send(owned).await?;
        Ok(pool)
    }

    /// The work of the tray owner on its worker: makes the window of the
    /// tray, hands its handle back, adds the icon and serves the queue of
    /// the window until its close, then removes the icon, the window, its
    /// class and the icon image and hands its outcome back.
    async fn own(args: ThreadArgs<Owned>) -> Result<()> {
        let Owned {
            root,
            log,
            system,
            assets,
            windows,
            ends,
            changes,
        } = args.signal.next().await?;
        let icon = match Self::icon(assets).await {
            Ok(icon) => icon,
            Err(error) => {
                let line =
                    format!("failed to read the icon of the tray: {error}");
                let _ = log.send(line).await;
                null_mut()
            }
        };
        let name = wide(NAME);
        // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지
        // 않게 하는 것을 포함한다."
        // An engine registers the class of its window under its own library,
        // so the engine that follows in the process registers a class of its
        // own whose procedure is its own `notice`.
        let instance = cfg_select! {
            feature = "engine" => {{
                let mut module = null_mut();
                let inside = notice as *const u16;
                unsafe { GetModuleHandleExW(HANDLE_FLAGS, inside, &mut module) };
                module
            }}
            _ => null_mut(),
        };
        let class = WindowClass {
            style: 0,
            procedure: Some(notice),
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: null_mut(),
            cursor: null_mut(),
            background: null_mut(),
            menu: null(),
            name: name.as_ptr(),
        };
        let window = unsafe {
            RegisterClassW(&class);
            CreateWindowExW(
                0,
                name.as_ptr(),
                name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null_mut(),
            )
        };
        let served = if window.is_null() {
            windows.send(Err(ErrorKind::Unsupported.into())).await
        } else {
            let sent = windows.send(Ok(window.expose_provenance())).await;
            match sent {
                Ok(()) => {
                    Self::serve_window(
                        window, icon, &system, &log, &changes, root,
                    )
                    .await
                }
                Err(error) => Err(error),
            }
        };
        unsafe {
            DestroyWindow(window);
            UnregisterClassW(name.as_ptr(), instance);
            DestroyIcon(icon);
        }
        let ended = ends.send(served).await;
        let closed = windows.close().await.and(ends.close().await);
        ended.and(closed).and(changes.close().await)
    }

    /// Adds the icon `icon` of `window` to the notification area with its
    /// menu and serves the queue of the thread until WM_QUIT: a click on
    /// the icon shows the menu, its chosen item acts, and `TaskbarCreated`
    /// adds the icon again to a taskbar that starts anew; a desktop whose
    /// taskbar has yet to start takes the icon at that message, and each
    /// arrival and removal of a device goes to `changes`. Then the icon and
    /// the menu leave.
    async fn serve_window(
        window: *mut c_void,
        icon: *mut c_void,
        system: &str,
        log: &TypedTx<String, RawFd>,
        changes: &TypedTx<Option<()>>,
        root: TypedTx<Result<()>, RawFd>,
    ) -> Result<()> {
        let mut tip = [0; 64];
        for (unit, tip) in NAME.encode_utf16().zip(&mut tip) {
            *tip = unit;
        }
        let size = size_of::<NotifyIconData>();
        let data = NotifyIconData {
            size: u32::try_from(size).unwrap_or_default(),
            window,
            id: 0,
            flags: NIF_ALL,
            callback: WM_TRAY,
            icon,
            tip,
        };
        let taskbar = wide(TASKBAR);
        let taskbar = unsafe { RegisterWindowMessageW(taskbar.as_ptr()) };
        let taskbar = usize::try_from(taskbar).unwrap_or_default();
        let tray = usize::try_from(WM_TRAY).unwrap_or_default();
        let change = usize::try_from(WM_DEVICECHANGE).unwrap_or_default();
        let menu = unsafe { CreatePopupMenu() };
        for (id, item) in MENU {
            let item = wide(item);
            unsafe { AppendMenuW(menu, MF_STRING, id, item.as_ptr()) };
        }
        let about = wide(ABOUT_TEXT);
        let caption = wide(NAME);
        unsafe { Shell_NotifyIconW(NIM_ADD, &data) };
        let mut message = Message {
            window: null_mut(),
            message: 0,
            wparam: 0,
            lparam: 0,
            time: 0,
            point: Point { x: 0, y: 0 },
            private: 0,
        };
        let mut served = Ok(());
        while unsafe { GetMessageW(&mut message, null_mut(), 0, 0) } > 0 {
            if message.message != WM_NOTICE {
                unsafe { DispatchMessageW(&message) };
                continue;
            }
            if message.wparam == taskbar {
                unsafe { Shell_NotifyIconW(NIM_ADD, &data) };
                continue;
            }
            if message.wparam == change {
                let _ = changes.send(Some(())).await;
                continue;
            }
            let click = u32::try_from(message.lparam);
            let clicked = matches!(click, Ok(WM_LBUTTONUP | WM_RBUTTONUP));
            if message.wparam != tray || !clicked {
                continue;
            }
            let mut point = Point { x: 0, y: 0 };
            let chosen = unsafe {
                GetCursorPos(&mut point);
                SetForegroundWindow(window);
                let (x, y) = (point.x, point.y);
                TrackPopupMenu(menu, TPM_RETURNCMD, x, y, 0, window, null())
            };
            match usize::try_from(chosen) {
                Ok(OPEN) => {
                    if let Err(error) = Self::console(system).await {
                        let line =
                            format!("failed to open the console: {error}");
                        let _ = log.send(line).await;
                    }
                }
                Ok(ABOUT) => unsafe {
                    let (about, caption) = (about.as_ptr(), caption.as_ptr());
                    MessageBoxW(window, about, caption, MB_ICONINFORMATION);
                },
                Ok(STOP) => {
                    served = root.send(Ok(())).await;
                    if served.is_err() {
                        break;
                    }
                }
                _ => {}
            }
            // The menu and the About window dispatch the notices of their
            // own modal loops, `TaskbarCreated` among them, so the icon
            // goes to the taskbar again after them; the taskbar keeps an
            // icon it already holds.
            unsafe { Shell_NotifyIconW(NIM_ADD, &data) };
        }
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &data);
            DestroyMenu(menu);
        }
        served
    }

    /// Reads the icon file of the size of the small icons of the screen,
    /// the first size of `SIZES` at least that large, in the directory
    /// `assets` names, else beside the executable, through one eDMA read and
    /// makes the icon of its PNG.
    async fn icon(assets: Option<String>) -> Result<*mut c_void> {
        let mut name = [0; NAME_UNITS];
        let units = u32::try_from(NAME_UNITS).unwrap_or(u32::MAX);
        let length =
            unsafe { GetModuleFileNameW(null_mut(), name.as_mut_ptr(), units) };
        let length = usize::try_from(length).unwrap_or_default();
        let name = name.get(..length).unwrap_or_default();
        let name = String::from_utf16(name)
            .map_err(|_| Error::from(ErrorKind::InvalidFilename))?;
        let directory = name.rsplit_once(BACKSLASH).unzip().0;
        let small = unsafe { GetSystemMetrics(SM_CXSMICON) };
        let size = SIZES.into_iter().find(|size| *size >= small);
        let size = size.unwrap_or(SIZES[SIZES.len() - 1]);
        let directory = directory.unwrap_or_default();
        let directory = assets.as_deref().unwrap_or(directory);
        let path = format!("{directory}{ICON}{size}{PNG}");
        let bytes = fs::read(&PathBuf::try_from(path)?).await?;
        let length = u32::try_from(bytes.len())
            .map_err(|_| Error::from(ErrorKind::FileTooLarge))?;
        let icon = unsafe {
            CreateIconFromResourceEx(
                bytes.as_ptr(),
                length,
                1,
                ICON_VERSION,
                size,
                size,
                0,
            )
        };
        if icon.is_null() {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(icon)
    }

    // 교시: "트레이 메뉴는 "Open" (콘솔 열기)"
    /// Shows the console in the browser of the desktop: the shell of
    /// Windows in `system` starts with the console as its one argument
    /// through the process start of wasm-direct-core, and its handle leaves
    /// at once, since the shell hands the address to the browser and ends;
    /// a system directory the system named none of answers `NotFound`, in
    /// place of a volume written here (교시: "단하나의하드코딩도용납안한다").
    async fn console(system: &str) -> Result<()> {
        if system.is_empty() {
            return Err(ErrorKind::NotFound.into());
        }
        let explorer = format!("{system}{BACKSLASH}{EXPLORER}");
        let id = process::spawn(&explorer, &[CONSOLE], system, CLOSED, CLOSED);
        process::release(id.await?).await
    }
}

/// The text `text` in UTF-16 with its closing NUL, the form of the wide
/// functions of Windows.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(test)]
mod cases {
    use alloc::string::String;
    use core::future::Ready;

    use wasm_direct_core::{
        RuntimeBuilder, builtins::pipe, clap::Command, default::TryDefault,
        futures::future::join, pipe::TypedPipe2, result::Result,
    };

    use super::{Tray, consts::ID};

    /// The tray opens its window on its worker and ends at its stop, with
    /// its window, its class and its worker gone, so a second tray of the
    /// process opens its class anew; the root owner takes nothing from it.
    #[test]
    fn stop_ends_the_tray() {
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let command = Tray::switch(Command::new(ID));
            let switches = command.get_matches_from([ID, "--tray"]);
            let root: TypedPipe2<Result<()>> = pipe::pipe2(1).await.unwrap();
            let log: TypedPipe2<String> = pipe::pipe2(1).await.unwrap();
            for _ in 0..2 {
                let tray = Tray::open(&switches, log.tx.detach());
                let tray = tray.await.unwrap().unwrap();
                let stop = tray.stop();
                let drives = None::<fn() -> Ready<Result<()>>>;
                let (ended, stopped) =
                    join(tray.run(root.tx.detach(), drives), stop).await;
                ended.unwrap();
                stopped.unwrap();
            }
            root.tx.close().await.unwrap();
            assert!(root.rx.next().await.is_err());
            root.rx.close().await.unwrap();
            log.rx.close().await.unwrap();
            log.tx.close().await.unwrap();
        })
    }
}
