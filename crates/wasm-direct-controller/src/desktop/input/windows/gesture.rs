//! A private message window observes raw button and Escape events without
//! intercepting input. Only the drop point and cancellation state are kept.
use super::consts::{
    GESTURE_BUTTON_DOWN, GESTURE_CLASS, GESTURE_KEYBOARD, GESTURE_MESSAGES,
    GESTURE_MOUSE, GESTURE_RELEASE_MS, GESTURE_REPLIES, GESTURE_USAGE_PAGE,
    GESTURE_WAKE, GESTURE_WORKERS,
};
use alloc::{boxed::Box, vec::Vec};
use core::{mem, ptr};
use wasm_direct_core::{
    RuntimeBuilder, builtins,
    error::bail,
    fd::RawFd,
    pipe::{TypedRx, TypedTx},
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WAIT_FAILED, WPARAM},
    System::{
        LibraryLoader::GetModuleHandleW, SystemInformation::GetTickCount,
        Threading::INFINITE,
    },
    UI::{
        Input::{KeyboardAndMouse::VK_ESCAPE, *},
        WindowsAndMessaging::*,
    },
};

struct State {
    revision: u64,
    held: bool,
    cancelled: bool,
    consumed: bool,
    released: u32,
    point: POINT,
    message: POINT,
    failed: bool,
    requests: usize,
}

unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe {
        let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut State;
        if message == WM_INPUT && !state.is_null() {
            let state = &mut *state;
            let mut raw: RAWINPUT = mem::zeroed();
            let mut size = mem::size_of::<RAWINPUT>() as u32;
            let length = GetRawInputData(
                lparam as HRAWINPUT,
                RID_INPUT,
                (&mut raw as *mut RAWINPUT).cast(),
                &mut size,
                mem::size_of::<RAWINPUTHEADER>() as u32,
            );
            if length == u32::MAX || length > mem::size_of::<RAWINPUT>() as u32
            {
                state.failed = true;
                state.cancelled = true;
            } else if raw.header.dwType == RIM_TYPEKEYBOARD {
                let key = raw.data.keyboard;
                if key.VKey == VK_ESCAPE && key.Flags & 1 == 0 {
                    state.cancelled = true;
                }
            } else if raw.header.dwType == RIM_TYPEMOUSE {
                let flags = raw.data.mouse.Anonymous.Anonymous.usButtonFlags;
                if flags & GESTURE_BUTTON_DOWN != 0 {
                    state.revision = state.revision.wrapping_add(1);
                    state.held = flags & GESTURE_BUTTON_DOWN == 1;
                    state.cancelled = !state.held;
                    state.consumed = !state.held;
                }
                if flags & 2 != 0 {
                    state.held = false;
                    state.released = GetMessageTime() as u32;
                    state.point = state.message;
                }
            }
        } else if message == GESTURE_WAKE && !state.is_null() {
            (*state).requests += 1;
        }
        // DefWindowProc also releases the system's foreground raw-input data.
        DefWindowProcW(window, message, wparam, lparam)
    }
}

struct Window {
    window: HWND,
    class: Vec<u16>,
    state: Box<State>,
}

impl Window {
    fn open() -> Result<Self> {
        let mut point = POINT { x: 0, y: 0 };
        if unsafe { GetCursorPos(&mut point) } == 0 {
            bail!(PermissionDenied, "the desktop pointer is unavailable");
        }
        let class = GESTURE_CLASS.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut value = Self {
            window: ptr::null_mut(),
            class,
            state: Box::new(State {
                revision: 0,
                held: false,
                cancelled: true,
                consumed: true,
                released: 0,
                point,
                message: point,
                failed: false,
                requests: 0,
            }),
        };
        // The gesture thread owns this window and all its message dispatch.
        // State remains pinned until after the window has been destroyed.
        unsafe {
            let instance = GetModuleHandleW(ptr::null());
            let definition = WNDCLASSW {
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                lpszClassName: value.class.as_ptr(),
                ..mem::zeroed()
            };
            if RegisterClassW(&definition) == 0 {
                bail!(
                    ResourceBusy,
                    "the desktop gesture window already exists"
                );
            }
            value.window = CreateWindowExW(
                0,
                value.class.as_ptr(),
                value.class.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                ptr::null_mut(),
                instance,
                ptr::null(),
            );
            if value.window.is_null() {
                bail!(Other, "the desktop gesture window could not be created");
            }
            SetWindowLongPtrW(
                value.window,
                GWLP_USERDATA,
                (&mut *value.state as *mut State) as isize,
            );
            let devices =
                [GESTURE_MOUSE, GESTURE_KEYBOARD].map(|usage| RAWINPUTDEVICE {
                    usUsagePage: GESTURE_USAGE_PAGE,
                    usUsage: usage,
                    dwFlags: RIDEV_INPUTSINK,
                    hwndTarget: value.window,
                });
            if RegisterRawInputDevices(
                devices.as_ptr(),
                devices.len() as u32,
                mem::size_of::<RAWINPUTDEVICE>() as u32,
            ) == 0
            {
                bail!(
                    PermissionDenied,
                    "Windows did not grant desktop gesture events"
                );
            }
        }
        Ok(value)
    }

    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The gesture thread sleeps in its own message queue until raw input or
    // a resident request arrives, so an idle pointer takes zero ticks.
    fn wait(&self) -> Result<()> {
        let waited = unsafe {
            MsgWaitForMultipleObjectsEx(
                0,
                ptr::null(),
                INFINITE,
                QS_ALLINPUT,
                MWMO_INPUTAVAILABLE,
            )
        };
        if waited == WAIT_FAILED {
            bail!(Other, "the desktop gesture queue could not be awaited");
        }
        Ok(())
    }

    // Each wake dispatches at most one batch, then answers the requests that
    // were posted to this window during that batch.
    fn drain(&mut self) -> usize {
        unsafe {
            let mut message: MSG = mem::zeroed();
            for _ in 0..GESTURE_MESSAGES {
                if PeekMessageW(&mut message, self.window, 0, 0, PM_REMOVE) == 0
                {
                    break;
                }
                self.state.message = message.pt;
                DispatchMessageW(&message);
            }
        }
        mem::take(&mut self.state.requests)
    }

    fn update(&self) -> Result<()> {
        if self.state.failed {
            bail!(Other, "the desktop gesture event could not be read");
        }
        Ok(())
    }

    fn take(&mut self) -> Result<Option<(u64, (i32, i32))>> {
        self.update()?;
        if self.state.held
            || self.state.cancelled
            || self.state.consumed
            || unsafe { GetTickCount() }.wrapping_sub(self.state.released)
                > GESTURE_RELEASE_MS
        {
            return Ok(None);
        }
        self.state.consumed = true;
        Ok(Some((
            self.state.revision,
            (self.state.point.x, self.state.point.y),
        )))
    }

    fn current(&self, revision: u64) -> Result<bool> {
        self.update()?;
        Ok(revision == self.state.revision
            && !self.state.held
            && !self.state.cancelled)
    }

    #[cfg(feature = "desktop-trace")]
    fn diagnostic(&self) -> alloc::string::String {
        let mut cursor = POINT { x: 0, y: 0 };
        let mut physical = POINT { x: 0, y: 0 };
        unsafe {
            GetCursorPos(&mut cursor);
            GetPhysicalCursorPos(&mut physical);
        }
        alloc::format!(
            "desktop drop: revision={} held={} cancelled={} consumed={} age={} point=({}, {}) cursor=({}, {}) physical=({}, {}) failed={}\n",
            self.state.revision,
            self.state.held,
            self.state.cancelled,
            self.state.consumed,
            unsafe { GetTickCount() }.wrapping_sub(self.state.released),
            self.state.point.x,
            self.state.point.y,
            cursor.x,
            cursor.y,
            physical.x,
            physical.y,
            self.state.failed,
        )
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        unsafe {
            if !self.window.is_null() {
                let devices = [2, 6].map(|usage| RAWINPUTDEVICE {
                    usUsagePage: 1,
                    usUsage: usage,
                    dwFlags: RIDEV_REMOVE,
                    hwndTarget: ptr::null_mut(),
                });
                RegisterRawInputDevices(
                    devices.as_ptr(),
                    2,
                    mem::size_of::<RAWINPUTDEVICE>() as u32,
                );
                DestroyWindow(self.window);
            }
            UnregisterClassW(
                self.class.as_ptr(),
                GetModuleHandleW(ptr::null()),
            );
        }
    }
}

struct Start {
    started: TypedTx<Result<(usize, TypedTx<Command, RawFd>)>>,
    complete: TypedTx<Result<()>>,
}

enum Command {
    Update(TypedTx<Result<()>>),
    Take(TypedTx<Result<Option<(u64, (i32, i32))>>>),
    Current(u64, TypedTx<Result<bool>>),
    #[cfg(feature = "desktop-trace")]
    Diagnostic(TypedTx<alloc::string::String>),
    Stop,
}

async fn complete<T: Send + Unpin>(reply: TypedTx<T>, value: T) -> Result<()> {
    let answer = reply.send(value).await;
    let closed = reply.close().await;
    answer.and(closed)
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로"
// The window thread dispatches raw input on its own and receives one
// resident request per posted wake through its eDMA queue.
async fn serve(window: &mut Window, commands: &TypedRx<Command>) -> Result<()> {
    loop {
        window.wait()?;
        for _ in 0..window.drain() {
            match commands.next().await? {
                Command::Update(reply) => {
                    complete(reply, window.update()).await?;
                }
                Command::Take(reply) => {
                    complete(reply, window.take()).await?;
                }
                Command::Current(revision, reply) => {
                    complete(reply, window.current(revision)).await?;
                }
                #[cfg(feature = "desktop-trace")]
                Command::Diagnostic(reply) => {
                    complete(reply, window.diagnostic()).await?;
                }
                Command::Stop => return Ok(()),
            }
        }
    }
}

// 교시: "각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다."
async fn worker(args: ThreadArgs<Start>) -> Result<()> {
    let Start { started, complete } = args.signal.next().await?;
    let opened = match Window::open() {
        Ok(window) => builtins::pipe::pipe2(GESTURE_REPLIES)
            .await
            .map(|commands| (window, commands)),
        Err(error) => Err(error),
    };
    let endpoint = opened.as_ref().map(|(window, commands)| {
        (window.window as usize, commands.tx.detach())
    });
    let sent = started.send(endpoint.map_err(Clone::clone)).await;
    let closed = started.close().await;
    let (mut window, commands) = opened?;
    sent.and(closed)?;
    let result = serve(&mut window, &commands.rx).await;
    drop(window);
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    let closed = args.signal.close().await;
    let sent = complete.send(result.and(read).and(write).and(closed)).await;
    let closed = complete.close().await;
    sent.and(closed)
}

pub struct Gesture {
    commands: TypedTx<Command, RawFd>,
    window: usize,
    point: (i32, i32),
    complete: TypedRx<Result<()>>,
    _pool: ThreadPool<Start>,
}

impl Gesture {
    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // A dedicated core worker owns the raw input window, so the resident
    // awaits gesture answers through eDMA recv and never drains a queue.
    pub async fn new(runtime: RuntimeBuilder) -> Result<Self> {
        let complete = builtins::pipe::pipe2(GESTURE_REPLIES).await?;
        let started = builtins::pipe::pipe2(GESTURE_REPLIES).await?;
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: GESTURE_WORKERS,
            rt: runtime,
        }
        .build(|args| Box::pin(worker(args)))
        .await?;
        pool.send(Start {
            started: started.tx,
            complete: complete.tx,
        })
        .await?;
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let (window, commands) = answer??;
        closed?;
        Ok(Self {
            commands,
            window,
            point: (0, 0),
            complete: complete.rx,
            _pool: pool,
        })
    }

    async fn request<T: Send + Unpin>(
        &self,
        command: impl FnOnce(TypedTx<T>) -> Command,
    ) -> Result<T> {
        let reply = builtins::pipe::pipe2(GESTURE_REPLIES).await?;
        let answer = match self.commands.send(command(reply.tx)).await {
            Ok(()) => {
                // The posted wake follows the queued request, so the window
                // thread receives it in the same batch.
                unsafe {
                    PostMessageW(self.window as HWND, GESTURE_WAKE, 0, 0)
                };
                crate::task::receive(&reply.rx).await
            }
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        let answer = answer?;
        closed?;
        Ok(answer)
    }

    pub async fn update(&mut self) -> Result<()> {
        self.request(Command::Update).await?
    }

    pub async fn take(&mut self) -> Result<Option<u64>> {
        let taken = self.request(Command::Take).await??;
        Ok(taken.map(|(revision, point)| {
            self.point = point;
            revision
        }))
    }

    pub async fn current(&mut self, revision: u64) -> Result<bool> {
        self.request(|reply| Command::Current(revision, reply))
            .await?
    }

    pub fn position(&self) -> (i32, i32) {
        self.point
    }

    #[cfg(feature = "desktop-trace")]
    pub async fn diagnostic(&self) -> alloc::string::String {
        self.request(Command::Diagnostic).await.unwrap_or_default()
    }

    // The window thread destroys its window before it reports completion.
    pub async fn close(self) {
        if self.commands.send(Command::Stop).await.is_ok() {
            unsafe { PostMessageW(self.window as HWND, GESTURE_WAKE, 0, 0) };
        }
        let _ = self.commands.close().await;
        let _ = crate::task::receive(&self.complete).await;
        let _ = self.complete.close().await;
    }
}
