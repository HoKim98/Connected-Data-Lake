use core::{future::poll_fn, task::Poll, time::Duration};
use wasm_direct_core::{builtins, result::Result};

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다."
pub(crate) async fn sleep(duration: Duration) -> Result<()> {
    cfg_select! {
        target_os = "macos" => delay(duration).await,
        _ => {
            // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
            // The timer retains its eDMA submission through completion when
            // a request finishes first. Core wakes the parent after its child
            // retires. The caller holds only the join, so dropping a deadline
            // cannot cancel a submitted receive or release its completion
            // storage.
            let mut work = crate::task::spawn_local(async move {
                builtins::time::sleep(duration).await
            });
            poll_fn(move |context| {
                if wasm_direct_core::futures::future::FusedFuture::is_terminated(
                    &work,
                ) {
                    Future::poll(core::pin::Pin::new(&mut work), context)
                } else {
                    Poll::Pending
                }
            })
            .await
        }
    }
}

// 교시: "니놈 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
pub(crate) async fn delay(duration: Duration) -> Result<()> {
    cfg_select! {
        target_os = "macos" => timer::wait(duration).await,
        _ => builtins::time::sleep(duration).await,
    }
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당
// 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로
// 작업 큐를 구성해 처리해야 한다."
// The Darwin eDMA kind sleeps on its calling thread, so the deadlines of the
// process belong to one timer owner on a core worker thread. A caller submits
// its wait to the owner queue and receives the answer through an eDMA reply
// while its own thread keeps serving the other works.
#[cfg(target_os = "macos")]
mod timer {
    use super::{Duration, Poll, builtins, poll_fn};
    use crate::consts::{
        TASK_COMPLETIONS, TIMER_QUEUE_EMPTY, TIMER_QUEUE_OPENING,
        TIMER_REQUESTS, TIMER_SLEEPS, TIMER_THREADS,
    };
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicI32, Ordering};
    use wasm_direct_core::{
        RuntimeBuilder,
        default::TryDefault,
        fd::{AsRawFd, FromRawFd, RawFd},
        pipe::TypedTx,
        result::Result,
        thread::pool::{PoolBuilder, ThreadArgs},
    };

    // The owner publishes its submission descriptor once for the process.
    static QUEUE: AtomicI32 = AtomicI32::new(TIMER_QUEUE_EMPTY);

    struct Start(TypedTx<Result<TypedTx<Message, RawFd>>>);

    struct Wait {
        duration: Duration,
        reply: TypedTx<Result<()>>,
    }

    enum Message {
        Wait(Wait),
        Elapsed(usize),
    }

    struct Sleeper {
        index: usize,
        owner: TypedTx<Message, RawFd>,
        started: TypedTx<Result<TypedTx<Duration, RawFd>>>,
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The submission retains the owner opening and its reply through
    // completion when a request finishes first. Core wakes the parent after
    // its child retires. The caller holds only the join, so dropping a
    // deadline cannot cancel the opening or release its reply descriptor.
    pub(super) async fn wait(duration: Duration) -> Result<()> {
        let mut work = crate::task::spawn_local(submit(duration));
        poll_fn(move |context| {
            if wasm_direct_core::futures::future::FusedFuture::is_terminated(
                &work,
            ) {
                Future::poll(core::pin::Pin::new(&mut work), context)
            } else {
                Poll::Pending
            }
        })
        .await
    }

    async fn submit(duration: Duration) -> Result<()> {
        let queue = queue().await?;
        let reply = builtins::pipe::pipe2(TASK_COMPLETIONS).await?;
        let answer = match queue
            .send(Message::Wait(Wait {
                duration,
                reply: reply.tx,
            }))
            .await
        {
            Ok(()) => crate::task::receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer??;
        closed
    }

    async fn queue() -> Result<TypedTx<Message, RawFd>> {
        loop {
            match QUEUE.compare_exchange(
                TIMER_QUEUE_EMPTY,
                TIMER_QUEUE_OPENING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let opened = open().await;
                    QUEUE.store(
                        opened
                            .as_ref()
                            .map_or(TIMER_QUEUE_EMPTY, AsRawFd::as_raw_fd),
                        Ordering::Release,
                    );
                    return opened;
                }
                Err(TIMER_QUEUE_OPENING) => {
                    // The first caller opens the owner, and the others take
                    // one cooperative turn per poll until it publishes.
                    let mut turn = true;
                    poll_fn(|context| {
                        if core::mem::take(&mut turn) {
                            context.waker().wake_by_ref();
                            Poll::Pending
                        } else {
                            Poll::Ready(())
                        }
                    })
                    .await;
                }
                // SAFETY: the timer owner keeps its submission descriptor
                // open for the lifetime of the process.
                Err(queue) => return unsafe { TypedTx::from_raw_fd(queue) },
            }
        }
    }

    async fn open() -> Result<TypedTx<Message, RawFd>> {
        let started = builtins::pipe::pipe2(TASK_COMPLETIONS).await?;
        // The owner serves every deadline of the process, so its worker
        // thread stays attached until the process ends.
        let worker = core::mem::ManuallyDrop::new(
            PoolBuilder {
                cpu_affinity: false,
                max_local_threads: TIMER_THREADS,
                rt: RuntimeBuilder::try_default()?,
            }
            .build(run)
            .await?,
        );
        worker.send(Start(started.tx)).await?;
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let queue = answer??;
        closed?;
        Ok(queue)
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
    // 없으면 스케줄러가 CPU를 할당하지 않고"
    // The owner rests on the eDMA receive of its queue alone. Each earlier
    // deadline takes one sleeper thread that sleeps until it and wakes the
    // owner through the same queue, and the owner answers each passed
    // deadline through its reply.
    async fn run(args: ThreadArgs<Start>) -> Result<()> {
        let Start(started) = args.signal.next().await?;
        let requests = builtins::pipe::pipe2(TIMER_REQUESTS).await;
        let endpoint = requests.as_ref().map(|queue| queue.tx.detach());
        let sent = started.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.close().await;
        let requests = requests?;
        sent.and(closed)?;
        let mut waits = Vec::<(i128, TypedTx<Result<()>>)>::new();
        // Each sleeper holds the deadline it sleeps toward while it sleeps.
        let mut sleepers =
            Vec::<(Option<i128>, TypedTx<Duration, RawFd>)>::new();
        loop {
            match requests.rx.next().await? {
                Message::Wait(Wait { duration, reply }) => {
                    let deadline = clock().await?.saturating_add(
                        i128::try_from(duration.as_nanos())
                            .unwrap_or(i128::MAX),
                    );
                    waits.push((deadline, reply));
                }
                Message::Elapsed(index) => {
                    if let Some((deadline, _)) = sleepers.get_mut(index) {
                        *deadline = None;
                    }
                }
            }
            let now = clock().await?;
            let mut index = 0;
            while let Some(&(deadline, _)) = waits.get(index) {
                if deadline <= now {
                    let (_, reply) = waits.swap_remove(index);
                    // A caller that dropped its deadline closed its end.
                    let _ = reply.send(Ok(())).await;
                    let _ = reply.close().await;
                } else {
                    index += 1;
                }
            }
            let Some(earliest) =
                waits.iter().map(|&(deadline, _)| deadline).min()
            else {
                continue;
            };
            // A sleeper toward the same or an earlier deadline wakes the
            // owner in time for this one.
            if sleepers.iter().any(|&(deadline, _)| {
                deadline.is_some_and(|deadline| deadline <= earliest)
            }) {
                continue;
            }
            let index = match sleepers
                .iter()
                .position(|(deadline, _)| deadline.is_none())
            {
                Some(index) => index,
                None => {
                    let sleeps =
                        sleeper(requests.tx.detach(), sleepers.len()).await?;
                    sleepers.push((None, sleeps));
                    sleepers.len() - 1
                }
            };
            let (deadline, sleeps) = &mut sleepers[index];
            *deadline = Some(earliest);
            sleeps
                .send(Duration::from_nanos(
                    u64::try_from(earliest.saturating_sub(now))
                        .unwrap_or(u64::MAX),
                ))
                .await?;
        }
    }

    async fn sleeper(
        owner: TypedTx<Message, RawFd>,
        index: usize,
    ) -> Result<TypedTx<Duration, RawFd>> {
        let started = builtins::pipe::pipe2(TASK_COMPLETIONS).await?;
        // The sleeper serves the deadlines of the process, so its thread
        // stays attached until the process ends.
        let worker = core::mem::ManuallyDrop::new(
            PoolBuilder {
                cpu_affinity: false,
                max_local_threads: TIMER_THREADS,
                rt: RuntimeBuilder::try_default()?,
            }
            .build(sleep)
            .await?,
        );
        worker
            .send(Sleeper {
                index,
                owner,
                started: started.tx,
            })
            .await?;
        let answer = crate::task::receive(&started.rx).await;
        let closed = started.rx.close().await;
        let sleeps = answer??;
        closed?;
        Ok(sleeps)
    }

    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
    // The Darwin eDMA kind sleeps on its calling thread, so each sleeper
    // sleeps on its own thread between the eDMA receives of its queue and
    // wakes the owner once its deadline passes.
    async fn sleep(args: ThreadArgs<Sleeper>) -> Result<()> {
        let Sleeper {
            index,
            owner,
            started,
        } = args.signal.next().await?;
        let sleeps = builtins::pipe::pipe2(TIMER_SLEEPS).await;
        let endpoint = sleeps.as_ref().map(|queue| queue.tx.detach());
        let sent = started.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.close().await;
        let sleeps = sleeps?;
        sent.and(closed)?;
        loop {
            builtins::time::sleep(sleeps.rx.next().await?).await?;
            owner.send(Message::Elapsed(index)).await?;
        }
    }

    async fn clock() -> Result<i128> {
        Ok(builtins::clock::wall_clock_now().await?.as_nanosecond())
    }
}
