//! One user-session task owns the Data Pond notification icon and its window.

mod consts;

use crate::{engine::Generation, update::Updates};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::{cell::UnsafeCell, ptr};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::{Error, ErrorKind},
    fd::{AsRawFd, RawFd},
    futures::{self, FutureExt},
    pipe::{TypedRx, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, HWND, LPARAM, LRESULT, POINT, WAIT_FAILED, WPARAM,
    },
    System::{
        LibraryLoader::GetModuleHandleW,
        RemoteDesktop::ProcessIdToSessionId,
        Threading::{GetCurrentProcessId, INFINITE},
    },
    UI::{
        Shell::{
            NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE,
            NIM_SETVERSION, NIN_SELECT, NOTIFYICON_VERSION_4, NOTIFYICONDATAW,
            Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            CREATESTRUCTW, ChangeWindowMessageFilterEx,
            CreateIconFromResourceEx, CreateWindowExW, DefWindowProcW,
            DestroyIcon, DestroyMenu, DestroyWindow, FindWindowW,
            GWLP_USERDATA, GetCursorPos, GetPropW, GetWindowLongPtrW, HICON,
            HMENU, MSGFLT_ALLOW, MWMO_INPUTAVAILABLE,
            MsgWaitForMultipleObjectsEx, PostMessageW, QS_ALLINPUT,
            RegisterClassW, RegisterWindowMessageW, SetWindowLongPtrW,
            UnregisterClassW, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY,
            WM_ENDSESSION, WM_LBUTTONUP, WM_NCCREATE, WM_NULL,
            WM_QUERYENDSESSION, WM_UNINITMENUPOPUP, WNDCLASSW,
            WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP,
        },
    },
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

// 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이
// 있어야 한다."
pub fn interactive() -> Result<bool> {
    let mut session = 0;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok(session != 0)
}

struct State {
    notification: NOTIFYICONDATAW,
    recreated: u32,
    published: bool,
    open: bool,
    menu: HMENU,
    menu_request: Option<POINT>,
    menu_closed: bool,
    closed: bool,
    failure: Option<Failure>,
}

struct Failure {
    action: &'static str,
    code: u32,
}

impl Failure {
    fn last(action: &'static str) -> Self {
        Self {
            action,
            code: unsafe { GetLastError() },
        }
    }

    async fn report(self, diagnostics: &super::Diagnostics) -> Error {
        // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
        let _ = diagnostics
            .write(
                super::DiagnosticLevel::Error,
                format_args!(
                    "Data Pond tray {}: Windows {}",
                    self.action, self.code
                ),
            )
            .await;
        Error::from_raw_os_error(self.code as i32)
    }
}

impl State {
    fn publish(&mut self) -> core::result::Result<(), Failure> {
        // 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이
        // 있어야 한다." Explorer publishes TaskbarCreated after rebuilding
        // the notification area; the resident window restores its icon.
        // A logon start can precede the notification area, so the window
        // adds its icon on each tick until Explorer takes it.
        self.published =
            unsafe { Shell_NotifyIconW(NIM_ADD, &self.notification) } != 0;
        if !self.published {
            return Ok(());
        }
        self.notification.Anonymous.uVersion = NOTIFYICON_VERSION_4;
        if unsafe { Shell_NotifyIconW(NIM_SETVERSION, &self.notification) } == 0
        {
            return Err(Failure::last(consts::VERSION));
        }
        Ok(())
    }
}

unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    word: WPARAM,
    parameter: LPARAM,
) -> LRESULT {
    if message == WM_NCCREATE {
        let creation = unsafe { &*(parameter as *const CREATESTRUCTW) };
        unsafe {
            SetWindowLongPtrW(
                window,
                GWLP_USERDATA,
                creation.lpCreateParams as isize,
            );
        }
    }
    let state = unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) };
    if state != 0 {
        // The window and this stable allocation belong to the same local
        // task. Windows calls this procedure on that task's owning thread.
        let state = unsafe { &mut *(state as *mut State) };
        if message == state.recreated {
            state.failure = state.publish().err();
            return 0;
        }
        match message {
            consts::CALLBACK => {
                let event = parameter as u16 as u32;
                // 교시: "트레이 아이콘이 컨트롤러여야 한다고"
                if matches!(
                    event,
                    WM_LBUTTONUP | NIN_SELECT | consts::KEY_SELECT
                ) {
                    state.open = true;
                }
                // 교시: "트레이 아이콘 우클릭 menu"
                if event == WM_CONTEXTMENU {
                    let mut point = POINT {
                        x: word as u16 as i16 as i32,
                        y: (word >> 16) as u16 as i16 as i32,
                    };
                    if point.x == -1 && point.y == -1 {
                        unsafe { GetCursorPos(&mut point) };
                    }
                    state.menu_request = Some(point);
                }
                return 0;
            }
            WM_COMMAND if parameter == 0 => {
                use wasm_direct_controller_engine::TrayCommand;
                match word as u16 as usize {
                    value if value == TrayCommand::Open as usize => {
                        state.open = true;
                    }
                    value if value == TrayCommand::Stop as usize => {
                        state.closed = true;
                    }
                    _ => (),
                }
                return 0;
            }
            WM_UNINITMENUPOPUP if word == state.menu as usize => {
                state.menu_closed = true;
                return 0;
            }
            WM_QUERYENDSESSION => return 1,
            WM_ENDSESSION if word != 0 => {
                state.closed = true;
                return 0;
            }
            WM_CLOSE | WM_DESTROY => {
                state.closed = true;
                return 0;
            }
            _ => (),
        }
    }
    unsafe { DefWindowProcW(window, message, word, parameter) }
}

struct Window {
    // 교시: "트레이 아이콘이 컨트롤러여야 한다고"
    // Native dispatch reenters the window callback on this task's thread.
    state: Box<UnsafeCell<State>>,
    class: Vec<u16>,
    icon: HICON,
}

impl Window {
    fn open() -> core::result::Result<Option<Self>, Failure> {
        let class = wide(consts::CLASS);
        // The native window identity keeps repeated application activation
        // attached to the same notification-area owner.
        if !unsafe { FindWindowW(class.as_ptr(), ptr::null()) }.is_null() {
            return Ok(None);
        }
        let instance = unsafe { GetModuleHandleW(ptr::null()) };
        let definition = WNDCLASSW {
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            ..Default::default()
        };
        if unsafe { RegisterClassW(&definition) } == 0 {
            return Err(Failure::last(consts::REGISTER));
        }
        // 교시: "컨트롤러 단축 아이콘도, 컨트롤러 아이콘도, 앱 아이콘도,
        // 기타 모든 종류의 아이콘은 투명이어야 한다."
        let bytes = super::icon::resource();
        let icon = unsafe {
            CreateIconFromResourceEx(
                bytes.as_ptr(),
                bytes.len() as u32,
                1,
                consts::ICON_RESOURCE_VERSION,
                consts::ICON_PIXELS,
                consts::ICON_PIXELS,
                0,
            )
        };
        if icon.is_null() {
            let error = Failure::last(consts::ICON_RESOURCE);
            unsafe { UnregisterClassW(class.as_ptr(), instance) };
            return Err(error);
        }
        let mut notification = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            uID: consts::ICON_ID,
            // 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널
            // 아이콘이 있어야 한다." MSIX package paths change with each
            // package. The window and icon ID identify this resident without
            // binding an unsigned executable path to a persistent shell GUID.
            uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP,
            uCallbackMessage: consts::CALLBACK,
            hIcon: icon,
            ..Default::default()
        };
        for (slot, character) in notification
            .szTip
            .iter_mut()
            .zip(consts::TOOLTIP.encode_utf16())
        {
            *slot = character;
        }
        let recreated = unsafe {
            RegisterWindowMessageW(wide(consts::TASKBAR_CREATED).as_ptr())
        };
        let owner = Self {
            state: Box::new(UnsafeCell::new(State {
                notification,
                recreated,
                published: false,
                open: false,
                menu: ptr::null_mut(),
                menu_request: None,
                menu_closed: false,
                closed: false,
                failure: None,
            })),
            class,
            icon,
        };
        if recreated == 0 {
            return Err(Failure::last(consts::REGISTER_MESSAGE));
        }
        // 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이
        // 없어야 한다." The invisible top-level window only receives shell
        // events; its styles keep it outside the taskbar and activation flow.
        let window = unsafe {
            CreateWindowExW(
                WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW,
                owner.class.as_ptr(),
                wide(consts::TOOLTIP).as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                instance,
                owner.state.get().cast(),
            )
        };
        if window.is_null() {
            return Err(Failure::last(consts::CREATE_WINDOW));
        }
        unsafe { (*owner.state.get()).notification.hWnd = window };
        // 교시: "트레이 아이콘이 컨트롤러여야 한다고"
        // Explorer delivers activation and taskbar recreation to this
        // elevated resident's own window.
        for message in [consts::CALLBACK, recreated] {
            if unsafe {
                ChangeWindowMessageFilterEx(
                    window,
                    message,
                    MSGFLT_ALLOW,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(Failure::last(consts::MESSAGE_FILTER));
            }
        }
        unsafe { &mut *owner.state.get() }.publish()?;
        Ok(Some(owner))
    }

    fn dispatch(
        &mut self,
        generation: Option<&Generation>,
    ) -> core::result::Result<bool, Failure> {
        // 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
        // The message queue belongs to this worker throughout engine changes.
        let running = match generation {
            Some(generation) => generation.dispatch_tray(),
            None => wasm_direct_controller_engine::wasm_direct_controller_tray_dispatch(),
        };
        if !running {
            unsafe { (*self.state.get()).closed = true };
        }
        if !unsafe { (*self.state.get()).published } {
            unsafe { &mut *self.state.get() }.publish()?;
        }
        // 교시: "모든 기능에 지연이 없어야 한다니까?"
        // Native callbacks finish before we release or create menu handles.
        // Windows tracks the standard popup on this dedicated tray worker.
        if unsafe { core::mem::take(&mut (*self.state.get()).menu_closed) } {
            self.close_menu();
        }
        let point = unsafe { (*self.state.get()).menu_request.take() };
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
        // 환경에서는 트레이 아이콘을 가져야 한다."
        // Keep the active popup until Windows sends its dismissal. Repeated
        // context requests belong to that popup's existing ownership.
        if let Some(point) = point
            && unsafe { (*self.state.get()).menu.is_null() }
        {
            let window = unsafe { (*self.state.get()).notification.hWnd };
            let menu = match generation {
                Some(generation) => {
                    generation.tray_menu(window as usize, point.x, point.y)
                }
                None => wasm_direct_controller_engine::wasm_direct_controller_tray_menu(
                    window as usize, point.x, point.y,
                ),
            };
            if menu == 0 {
                return Err(Failure::last(consts::MENU));
            }
            unsafe { (*self.state.get()).menu = menu as HMENU };
        }
        let state = unsafe { &mut *self.state.get() };
        if let Some(error) = state.failure.take() {
            return Err(error);
        }
        Ok(core::mem::take(&mut state.open))
    }

    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The window thread sleeps in its own message queue until Explorer, the
    // menu or the resident posts a message. The shell entry appears after
    // the icon, so the wait keeps its tick only until the icon and its
    // promotion hold.
    fn wait(&self) -> core::result::Result<(), Failure> {
        let window = unsafe { (*self.state.get()).notification.hWnd };
        let published = unsafe { (*self.state.get()).published };
        let promoted = wide(consts::PROMOTED);
        let milliseconds = match published
            && !unsafe { GetPropW(window, promoted.as_ptr()) }.is_null()
        {
            true => INFINITE,
            false => consts::POLL_MILLISECONDS as u32,
        };
        let waited = unsafe {
            MsgWaitForMultipleObjectsEx(
                0,
                ptr::null(),
                milliseconds,
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            )
        };
        if waited == WAIT_FAILED {
            return Err(Failure::last(consts::WAIT));
        }
        Ok(())
    }

    fn close_menu(&mut self) {
        let menu = unsafe {
            core::mem::replace(&mut (*self.state.get()).menu, ptr::null_mut())
        };
        if !menu.is_null() {
            unsafe { DestroyMenu(menu) };
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.close_menu();
        unsafe {
            let notification = &(*self.state.get()).notification;
            Shell_NotifyIconW(NIM_DELETE, notification);
            let window = notification.hWnd;
            if !window.is_null() {
                DestroyWindow(window);
            }
            DestroyIcon(self.icon);
            UnregisterClassW(
                self.class.as_ptr(),
                GetModuleHandleW(ptr::null()),
            );
        }
    }
}

enum Request {
    Open(Option<Arc<Generation>>),
    Stop,
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
async fn openings(
    requests: TypedRx<Request>,
    console: String,
    diagnostics: super::Diagnostics,
) -> Result<()> {
    let result = async {
        loop {
            let Request::Open(generation) = requests.next().await? else {
                break;
            };
            // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체
            // 연결이 끊기지 않게 하는 것을 포함한다."
            // The submitted action retains its module until it completes.
            let opened = match &generation {
                Some(generation) => generation.open_console(&console).await,
                None => wasm_direct_controller_engine::wasm_direct_controller_tray_open(&console).await,
            };
            if let Err(error) = opened {
                diagnostics
                    .write(
                        super::DiagnosticLevel::Error,
                        format_args!("Data Pond dashboard: {error}"),
                    )
                    .await?;
            }
        }
        Ok(())
    }
    .await;
    result.and(requests.close().await)
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
// The controller's own task owns its window and joins its shutdown queue.
async fn window(
    settings: crate::Settings,
    commands: TypedRx<Command>,
    replies: TypedTx<Notice>,
) -> Result<()> {
    let diagnostics = settings
        .diagnostics
        .as_ref()
        .ok_or(ErrorKind::NotConnected)?;
    let mut window = match Window::open() {
        Ok(Some(window)) => window,
        Ok(None) => return Ok(()),
        Err(error) => return Err(error.report(diagnostics).await),
    };
    // 교시: "Windows 추가/제거 창에서 컨트롤러 '수정'이 아닌 '제거'를 눌렀을
    // 경우, 별도의 창을 띄워 확인하지 않고 즉시 제거한다. 제거 과정엔 종료
    // 과정이 당연히 포함된다."
    // Package removal posts the tray Stop command to this window. The
    // subscription ends before the window it addresses.
    let _removal = match super::package::Removal::open(
        unsafe { (*window.state.get()).notification.hWnd },
        wasm_direct_controller_engine::TrayCommand::Stop as usize,
    ) {
        Ok(removal) => removal,
        Err(error) => {
            diagnostics
                .write(
                    super::DiagnosticLevel::Error,
                    format_args!("Data Pond package removal notice: {error}"),
                )
                .await?;
            None
        }
    };
    // 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
    // 서브시스템이기도 하다."
    // This native thread owns only the window and its dispatch queue. The
    // resident submits engine generations and owns their subscriptions.
    let handle = unsafe { (*window.state.get()).notification.hWnd } as usize;
    let answer = async {
        let mut ready = true;
        loop {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // The first notice runs the startup dispatch. Each later notice
            // follows a message in this thread's queue.
            if !ready && let Err(error) = window.wait() {
                return Err(error.report(diagnostics).await);
            }
            ready = false;
            replies.send(Notice::Input(handle)).await?;
            let Command::Dispatch(generation) = commands.next().await? else {
                break;
            };
            let open = match window.dispatch(generation.as_deref()) {
                Ok(open) => open,
                Err(error) => return Err(error.report(diagnostics).await),
            };
            let closed = unsafe { (*window.state.get()).closed };
            replies.send(Notice::Dispatched { open, closed }).await?;
            // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
            // The resident acknowledges Stop through this command queue
            // before the window worker releases its eDMA runtime.
            if closed {
                commands.next().await?;
                break;
            }
        }
        Ok(())
    }
    .await;
    let read = commands.close().await;
    let write = replies.close().await;
    answer.and(read).and(write)
}

struct Start {
    settings: crate::Settings,
    started: TypedTx<Result<TypedTx<Command, RawFd>>>,
    replies: TypedTx<Notice>,
    complete: TypedTx<Result<()>>,
}

enum Command {
    Dispatch(Option<Arc<Generation>>),
    Stop,
}

enum Notice {
    Input(usize),
    Dispatched { open: bool, closed: bool },
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
async fn worker(args: ThreadArgs<Start>) -> Result<()> {
    let Start {
        settings,
        started,
        replies,
        complete,
    } = args.signal.next().await?;
    let commands = builtins::pipe::pipe2(consts::REPLIES).await;
    let endpoint = commands.as_ref().map(|queue| queue.tx.detach());
    let sent = started.send(endpoint.map_err(Clone::clone)).await;
    let closed = started.close().await;
    let commands = commands?;
    sent.and(closed)?;
    let result = window(settings, commands.rx, replies).await;
    let write = commands.tx.close().await;
    let closed = args.signal.close().await;
    let sent = complete.send(result.and(write).and(closed)).await;
    let closed = complete.close().await;
    sent.and(closed)
}

// 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
// A posted message ends the message wait of the window thread.
fn wake(handle: usize) {
    if handle != 0 {
        unsafe { PostMessageW(handle as HWND, WM_NULL, 0, 0) };
    }
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
// The controller's core worker owns both window creation and message dispatch.
pub(crate) async fn run(
    settings: crate::Settings,
    runtime: RuntimeBuilder,
    updates: Option<Updates>,
) -> Result<()> {
    let complete = builtins::pipe::pipe2(consts::REPLIES).await?;
    let started = builtins::pipe::pipe2(consts::REPLIES).await?;
    let replies = builtins::pipe::pipe2(consts::REPLIES).await?;
    let pool = PoolBuilder {
        cpu_affinity: false,
        max_local_threads: consts::WORKERS,
        rt: runtime,
    }
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
    // 환경에서는 트레이 아이콘을 가져야 한다."
    // The window task owns its future on the heap before the core worker
    // constructs its runtime on the thread stack.
    .build(|args| Box::pin(worker(args)))
    .await?;
    pool.send(Start {
        settings: settings.clone(),
        started: started.tx,
        replies: replies.tx,
        complete: complete.tx,
    })
    .await?;
    let answer = crate::task::receive(&started.rx).await;
    let closed = started.rx.close().await;
    let commands = answer??;
    closed?;
    let opened = builtins::pipe::pipe2(consts::REPLIES).await?;
    let diagnostics = settings
        .diagnostics
        .clone()
        .ok_or(ErrorKind::NotConnected)?;
    let console = settings.config.console_origin.clone();
    let (requests, open_work) =
        crate::task::owner(consts::OPEN_REQUESTS, move |requests| async move {
            let answer = openings(requests.rx, console, diagnostics).await;
            let closed = requests.tx.close().await;
            let sent = opened.tx.send(answer.and(closed)).await;
            let closed = opened.tx.close().await;
            sent.and(closed)
        })
        .await?;
    let work = async {
        let answer = crate::task::receive(&opened.rx).await;
        let closed = opened.rx.close().await;
        let joined = open_work.busy_join().await;
        answer?.and(closed).and(joined)
    };
    // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
    // wasm-direct-core task spawn + pipe2 로"
    // The resident admits one dispatch at a time through its eDMA queue.
    // Each submission acquires the current engine and retains that engine
    // through native menu completion. Window startup precedes acquisition.
    let stop = settings.shutdown.watch().await?;
    let handle = core::cell::Cell::new(0);
    let messages = async {
        let answer = async {
            // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
            // The resident awaits the window notice and the stop watch
            // together through eDMA recv, so an idle tray takes zero ticks.
            let requested = stop.wait().fuse();
            futures::pin_mut!(requested);
            loop {
                let input = replies.rx.next().fuse();
                futures::pin_mut!(input);
                let stopping = futures::select! {
                    stopped = requested => {
                        stopped?;
                        true
                    }
                    notice = input => {
                        let Notice::Input(window) = notice? else {
                            return Err(ErrorKind::InvalidData.into());
                        };
                        handle.set(window);
                        false
                    }
                };
                if stopping {
                    // A posted message wakes the window thread, whose notice
                    // completes this receive before Stop.
                    wake(handle.get());
                    input.await?;
                    break;
                }
                let generation = match &updates {
                    Some(updates) => Some(
                        crate::task::observe(
                            settings.diagnostics.as_ref(),
                            consts::ENGINE_OWNER,
                            updates.acquire(),
                        )
                        .await?,
                    ),
                    None => None,
                };
                commands.send(Command::Dispatch(generation.clone())).await?;
                let Notice::Dispatched { open, closed } = crate::task::observe(
                    settings.diagnostics.as_ref(),
                    consts::DISPATCH_OWNER,
                    replies.rx.next(),
                )
                .await?
                else {
                    return Err(ErrorKind::InvalidData.into());
                };
                if open {
                    requests.send(Request::Open(generation.clone())).await?;
                }
                if closed {
                    // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기),
                    // \"About\", \"Stop\" 을 순서대로 두어야 한다."
                    // Publish Stop while the resident still drives every
                    // eDMA owner, before joining the native window worker.
                    crate::task::observe(
                        settings.diagnostics.as_ref(),
                        consts::STOP_OWNER,
                        settings.shutdown.request(),
                    )
                    .await?;
                    break;
                }
            }
            Ok(())
        }
        .await;
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
        // Every end of this loop wakes the window thread, so a window that
        // sleeps in its message wait still takes its Stop and the worker
        // completes.
        wake(handle.get());
        let stopped = commands.send(Command::Stop).await;
        let read = replies.rx.close().await;
        let opening = requests.send(Request::Stop).await;
        let unwatched = stop.close().await;
        answer.and(stopped).and(read).and(opening).and(unwatched)
    };
    let (messages, work) = futures::join!(messages, work);
    let result = crate::task::observe(
        settings.diagnostics.as_ref(),
        consts::COMPLETION_OWNER,
        complete.rx.next(),
    )
    .await;
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // EOF follows the worker's completed write and queue closure. Keep the
    // resident polling eDMA until that final native operation has settled.
    let mut tail = Vec::<u8>::new();
    let drained = builtins::pipe::read(
        complete.rx.as_raw_fd(),
        &mut tail,
        consts::COMPLETION_END_BYTES,
        false,
    )
    .await;
    let closed = complete.rx.close().await;
    drop(pool);
    let stopped = settings.shutdown.request().await;
    messages
        .and(work)
        .and(result?)
        .and(drained.map(|_| ()))
        .and(closed)
        .and(stopped.map(|_| ()))
}
