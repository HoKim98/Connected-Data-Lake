//! One user-session task owns the Data Pond notification icon and its window.

mod consts;

use crate::{
    engine::Generation,
    update::{Generations, Updates},
};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::{cell::UnsafeCell, ptr, time::Duration};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::{Error, ErrorKind},
    futures::{self, FutureExt},
    pipe::{TypedRx, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::{
        LibraryLoader::GetModuleHandleW,
        RemoteDesktop::ProcessIdToSessionId,
        Threading::GetCurrentProcessId,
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
            GWLP_USERDATA, GetCursorPos, GetWindowLongPtrW, HICON, HMENU,
            MSGFLT_ALLOW, RegisterClassW, RegisterWindowMessageW,
            SetWindowLongPtrW, UnregisterClassW, WM_CLOSE, WM_COMMAND,
            WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONUP,
            WM_NCCREATE, WM_QUERYENDSESSION, WM_UNINITMENUPOPUP, WNDCLASSW,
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
        if unsafe { Shell_NotifyIconW(NIM_ADD, &self.notification) } == 0 {
            return Err(Failure::last(consts::ADD));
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
    updates: Option<Updates>,
) -> Result<()> {
    let console = settings.config.console_origin.clone();
    let diagnostics = settings
        .diagnostics
        .as_ref()
        .ok_or(ErrorKind::NotConnected)?;
    let mut window = match Window::open() {
        Ok(Some(window)) => window,
        Ok(None) => return Ok(()),
        Err(error) => return Err(error.report(diagnostics).await),
    };
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // One lifecycle subscription keeps shell dispatch independent of the
    // request queue used by filesystem and desktop sessions.
    let shutdown = settings.shutdown.watch().await?;
    let generations = match &updates {
        Some(updates) => Some(updates.follow().await?),
        None => None,
    };
    let mut generation = match &generations {
        Some(generations) => Some(generations.next().await?),
        None => None,
    };
    let requests = builtins::pipe::pipe2(consts::OPEN_REQUESTS).await?;
    let stopped = settings.shutdown.clone();
    let diagnostic = diagnostics.clone();
    let work = crate::task::run(async move {
        let result = openings(requests.rx, console, diagnostic).await;
        if result.is_err() {
            let _ = stopped.request().await;
        }
        result
    });
    // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
    // 환경에서는 트레이 아이콘을 가져야 한다."
    // Shell dispatch and browser opening use separate tasks in this process.
    // Both tasks retain their eDMA receive operation until it completes.
    let messages = async {
        let result = async {
            let stopped = shutdown.wait().fuse();
            let changed = next_generation(&generations).fuse();
            futures::pin_mut!(stopped, changed);
            while !unsafe { (*window.state.get()).closed } {
                let requested = match window.dispatch(generation.as_deref()) {
                    Ok(open) => open,
                    Err(error) => return Err(error.report(diagnostics).await),
                };
                if requested {
                    requests.tx.send(Request::Open(generation.clone())).await?;
                }
                let tick = builtins::time::sleep(Duration::from_millis(
                    consts::POLL_MILLISECONDS,
                ))
                .fuse();
                futures::pin_mut!(tick);
                futures::select! {
                    result = stopped => { result?; break; }
                    result = tick => result?,
                    result = changed => {
                        generation = Some(result?);
                        changed.set(next_generation(&generations).fuse());
                    }
                }
            }
            Ok(())
        }
        .await;
        let stopped = requests.tx.send(Request::Stop).await;
        let closed = requests.tx.close().await;
        result.and(stopped).and(closed)
    };
    let (messages, work) = futures::join!(messages, work);
    drop(generation);
    let generations = match generations {
        Some(generations) => generations.close().await,
        None => Ok(()),
    };
    let closed = shutdown.close().await;
    let stopped = settings.shutdown.request().await;
    messages
        .and(work)
        .and(generations)
        .and(closed)
        .and(stopped.map(|_| ()))
}

async fn next_generation(
    generations: &Option<Generations>,
) -> Result<Arc<Generation>> {
    match generations {
        Some(generations) => generations.next().await,
        None => core::future::pending().await,
    }
}

struct Start {
    settings: crate::Settings,
    updates: Option<Updates>,
    complete: TypedTx<Result<()>>,
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
async fn worker(args: ThreadArgs<Start>) -> Result<()> {
    let Start {
        settings,
        updates,
        complete,
    } = args.signal.next().await?;
    let result = window(settings, updates).await;
    let closed = args.signal.close().await;
    let sent = complete.send(result.and(closed)).await;
    let closed = complete.close().await;
    sent.and(closed)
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
        settings,
        updates,
        complete: complete.tx,
    })
    .await?;
    let result = complete.rx.next().await;
    let closed = complete.rx.close().await;
    drop(pool);
    result?.and(closed)
}
