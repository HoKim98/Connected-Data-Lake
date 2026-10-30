//! A process owner drains output while it waits on its eDMA request queue.

use super::{consts, output::Output};
use alloc::{
    boxed::Box,
    format,
    rc::Rc,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    cell::Cell,
    future::{Future, poll_fn},
    pin::Pin,
    ptr,
    task::{Context, Poll, Waker},
};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, error},
    fd::AsRawFd,
    future::{LocalJoinHandle, spawn_local},
    pipe::{TypedPipe2, TypedTx},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::FreeLibrary,
    System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GetModuleHandleExW,
    },
};

type Reply = TypedTx<Result<i32>>;

struct Command {
    operation: u32,
    reply: Reply,
}

struct Owner {
    commands: TypedTx<Command, i32>,
    work: LocalJoinHandle<Result<()>>,
    retirement: Rc<Retirement>,
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// A join result precedes the scheduler's destruction of the task. The local
// retirement signal is observed after that destruction returns to the
// scheduler. Desktop capture owns spawn and release in the same resident local
// task; HTTP stop requests reach that task through its session command pipe.
#[derive(Default)]
struct Retirement {
    complete: Cell<bool>,
    waiter: Cell<Option<Waker>>,
}

struct Retire(Rc<Retirement>);

impl Drop for Retire {
    fn drop(&mut self) {
        self.0.complete.set(true);
        if let Some(waiter) = self.0.waiter.take() {
            waiter.wake();
        }
    }
}

struct Task {
    // Fields are destroyed in declaration order, including the boxed future's
    // drop glue, before Retire wakes the task waiting to release this module.
    future: crate::Completion<'static>,
    _retire: Retire,
}

impl Future for Task {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().future.as_mut().poll(cx)
    }
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
// 끊기지 않게 하는 것을 포함한다."
// Only this fixed callback table crosses a module boundary. Its creator
// interprets and destroys the private owner; the caller releases the module
// after the owner task and every returned future have been destroyed.
#[repr(C)]
struct Handle {
    module: usize,
    owner: usize,
    request: unsafe fn(usize, u32) -> crate::Answer<'static>,
    destroy: unsafe fn(usize) -> crate::Completion<'static>,
}

pub(super) fn owns(process: u64) -> bool {
    process & consts::OWNER_TAG != 0
}

fn pin_module() -> Result<usize> {
    let mut module = ptr::null_mut();
    if unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            pin_module as *const () as *const u16,
            &mut module,
        )
    } == 0
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(module.addr())
}

pub(super) async fn spawn(
    program: &str,
    arguments: &[&str],
    directory: &str,
) -> Result<u64> {
    let stdout = Output::open()
        .await
        .map_err(|message| error!(InvalidData, "{message}"))?;
    let stderr = match Output::open().await {
        Ok(output) => output,
        Err(error) => {
            let _ = stdout.close().await;
            return Err(error!(InvalidData, "{error}"));
        }
    };
    let process = builtins::process::spawn(
        program,
        arguments,
        directory,
        &stdout.path,
        &stderr.path,
    )
    .await;
    let process = match process {
        Ok(process) => process,
        Err(error) => {
            let _ = stdout.close().await;
            let _ = stderr.close().await;
            return Err(error);
        }
    };
    let admitted = async {
        let module = pin_module()?;
        match builtins::pipe::pipe2(consts::COMMANDS).await {
            Ok(commands) => Ok((module, commands)),
            Err(error) => {
                unsafe { FreeLibrary(ptr::without_provenance_mut(module)) };
                Err(error)
            }
        }
    }
    .await;
    let (module, commands) = match admitted {
        Ok(admitted) => admitted,
        Err(error) => {
            let _ = builtins::process::terminate(process).await;
            let _ = builtins::process::release(process).await;
            let _ = stdout.close().await;
            let _ = stderr.close().await;
            return Err(error);
        }
    };
    // 교시: "작업담당자 task 를 전용으로 만들어 작업을 비동기
    // 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    let sender = commands.tx.detach();
    let retirement = Rc::<Retirement>::default();
    let work = spawn_local(Task {
        future: Box::pin(run(process, stdout, stderr, commands)),
        _retire: Retire(retirement.clone()),
    });
    let owner = Box::into_raw(Box::new(Owner {
        commands: sender,
        work,
        retirement,
    })) as usize;
    let handle = Box::new(Handle {
        module,
        owner,
        request,
        destroy,
    });
    Ok(Box::into_raw(handle) as u64 | consts::OWNER_TAG)
}

unsafe fn request(owner: usize, operation: u32) -> crate::Answer<'static> {
    let owner = unsafe { &*ptr::without_provenance::<Owner>(owner) };
    let sender = owner.commands.detach();
    Box::pin(async move {
        let response = builtins::pipe::pipe2(consts::REPLIES).await?;
        let answer = match sender
            .send(Command {
                operation,
                reply: response.tx,
            })
            .await
        {
            Ok(()) => response.rx.next().await,
            Err(error) => Err(error),
        };
        let closed = response.rx.close().await;
        let code = answer??;
        closed?;
        if operation == consts::STATUS {
            Ok(serde_json::to_vec(&code)?)
        } else {
            Ok(serde_json::to_vec(&())?)
        }
    })
}

unsafe fn destroy(owner: usize) -> crate::Completion<'static> {
    let owner =
        unsafe { Box::from_raw(ptr::without_provenance_mut::<Owner>(owner)) };
    Box::pin(async move {
        let result = owner.work.await;
        poll_fn(|cx| {
            if owner.retirement.complete.get() {
                Poll::Ready(())
            } else {
                owner.retirement.waiter.set(Some(cx.waker().clone()));
                Poll::Pending
            }
        })
        .await;
        result
    })
}

pub(super) async fn execute(process: u64, operation: u32) -> Result<Vec<u8>> {
    let pointer = ptr::without_provenance_mut::<Handle>(
        (process & !consts::OWNER_TAG) as usize,
    );
    let handle = unsafe { &*pointer };
    let result = unsafe { (handle.request)(handle.owner, operation) }.await;
    if operation == consts::RELEASE {
        let closed = unsafe { (handle.destroy)(handle.owner) }.await;
        let module = handle.module;
        drop(unsafe { Box::from_raw(pointer) });
        // The current request pins its own module. A previous generation is
        // released only after its owner future and private state are gone.
        unsafe { FreeLibrary(ptr::without_provenance_mut(module)) };
        result.and_then(|value| closed.map(|()| value))
    } else {
        result
    }
}

async fn complete(reply: Reply, result: Result<i32>) {
    let _ = reply.send(result).await;
    let _ = reply.close().await;
}

enum Event {
    Command(Result<Command>),
    Stdout(Result<Vec<u8>>),
    Stderr(Result<Vec<u8>>),
}

async fn run(
    process: u64,
    stdout: Output,
    stderr: Output,
    commands: TypedPipe2<Command>,
) -> Result<()> {
    let mut stdout = Box::pin(stdout.collect(Some(consts::RETAIN_BYTES)));
    let mut stderr = Box::pin(stderr.collect(Some(consts::RETAIN_BYTES)));
    let mut out = None;
    let mut err = None;
    let mut command = Box::pin(commands.rx.next());
    let mut exit = None;
    let mut terminated = false;
    let mut release = None;
    let result = async {
        loop {
            let event = poll_fn(|cx| {
                if release.is_none() {
                    if let Poll::Ready(value) = command.as_mut().poll(cx) {
                        return Poll::Ready(Event::Command(value));
                    }
                }
                if out.is_none() {
                    if let Poll::Ready(value) = stdout.as_mut().poll(cx) {
                        return Poll::Ready(Event::Stdout(value));
                    }
                }
                if err.is_none() {
                    if let Poll::Ready(value) = stderr.as_mut().poll(cx) {
                        return Poll::Ready(Event::Stderr(value));
                    }
                }
                Poll::Pending
            })
            .await;
            match event {
                Event::Stdout(value) => out = Some(value),
                Event::Stderr(value) => err = Some(value),
                Event::Command(value) => {
                    let Command { operation, reply } = value?;
                    command = Box::pin(commands.rx.next());
                    match operation {
                        consts::STATUS => {
                            // 교시: "모든 기능이 바로 수행되고"
                            // The supervisor receives process state before
                            // output retirement. Release owns both drains.
                            let result =
                                builtins::process::status(process).await;
                            if let Ok(code) = result.as_ref()
                                && *code != consts::RUNNING
                            {
                                exit = Some(*code);
                            }
                            complete(reply, result).await;
                        }
                        consts::TERMINATE => {
                            let code =
                                builtins::process::status(process).await?;
                            if code == consts::RUNNING {
                                terminated = true;
                            } else {
                                exit = Some(code);
                            }
                            complete(
                                reply,
                                builtins::process::terminate(process)
                                    .await
                                    .map(|()| 0),
                            )
                            .await;
                        }
                        consts::RELEASE => {
                            let code =
                                builtins::process::status(process).await?;
                            if code == consts::RUNNING {
                                terminated = true;
                                builtins::process::terminate(process).await?;
                            } else {
                                exit = Some(code);
                            }
                            release = Some(reply);
                        }
                        _ => {
                            complete(reply, Err(ErrorKind::InvalidInput.into()))
                                .await
                        }
                    }
                }
            }
            if let (Some(stdout), Some(stderr)) = (&out, &err) {
                if let Some(reply) = release.take() {
                    let released = builtins::process::release(process).await;
                    let result =
                        if !terminated && exit.is_some_and(|code| code != 0) {
                            let code = exit.unwrap();
                            let message = match (stdout, stderr) {
                                (Ok(stdout), Ok(stderr)) => {
                                    let bytes = if stderr.is_empty() {
                                        stdout
                                    } else {
                                        stderr
                                    };
                                    format!(
                                        "process exits {code}: {}",
                                        String::from_utf8_lossy(bytes)
                                    )
                                }
                                (Err(error), _) | (_, Err(error)) => {
                                    error.to_string()
                                }
                            };
                            Err(error!(ConnectionAborted, "{message}"))
                        } else {
                            Ok(())
                        }
                        .and(released);
                    complete(reply, result.map(|()| 0)).await;
                    return Ok(());
                }
            }
        }
    }
    .await;
    drop(command);
    drop(stdout);
    drop(stderr);
    if let Some(reply) = release {
        complete(reply, Err(ErrorKind::ConnectionAborted.into())).await;
    }
    let read = commands.rx.close().await;
    let write = commands.tx.close().await;
    result.and(read).and(write)
}
