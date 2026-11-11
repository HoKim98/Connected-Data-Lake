//! RFC 8489 Binding exchanges discover the UDP mapping used by WireGuard.

use super::consts::*;
use alloc::vec::Vec;
#[cfg(unix)]
use core::pin::pin;
use core::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
#[cfg(unix)]
use wasm_direct_core::futures::future::{Either, select};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, RawFd},
    result::Result,
};
#[cfg(windows)]
use wasm_direct_core::{
    fd::OwnedFd,
    future::spawn_local,
    futures::{self, FutureExt},
    pipe::TypedRx,
};

#[cfg(windows)]
use super::consts::windows::{STUN_EVENTS, STUN_REPLIES};

pub struct Observation {
    pub local_port: u16,
    pub endpoint: SocketAddrV4,
}

// 교시: "브라우저 콘솔(webui)이 NAT 상 직접 통신을 위해 홀펀칭을
// 지원해야 한다." Only endpoint discovery reaches the rendezvous server.
pub async fn observe(server: SocketAddrV4) -> Result<Observation> {
    let socket = builtins::socket::connect_udp(server.into()).await?;
    let local_port = port(socket.as_raw_fd())?;
    let mut request = [0; STUN_HEADER_BYTES];
    request[..2].copy_from_slice(&STUN_BINDING_REQUEST);
    request[4..8].copy_from_slice(&STUN_COOKIE);
    builtins::clock::fill_random(&mut request[8..]).await?;
    cfg_select! {
        windows => {
            exchange(socket, request, local_port).await
        }
        unix => {
            let result = async {
                let mut response = Vec::with_capacity(STUN_RESPONSE_BYTES);
                for delay in STUN_RETRY_MS {
                    builtins::socket::send_exact(
                        request.as_slice(),
                        socket.as_raw_fd(),
                    )
                    .await?;
                    // 교시: "항상 io-uring 엔진을 사용하라." "VPN 명세를 준수하라."
                    // Core's single-completion receive still awaits one datagram.
                    // Its eDMA timer owns the retransmission deadline
                    // independently.
                    let received = async {
                        loop {
                            response.clear();
                            match builtins::socket::recv(
                                socket.as_raw_fd(),
                                &mut response,
                                STUN_RESPONSE_BYTES as u64,
                                true,
                            )
                            .await
                            {
                                Ok(_)
                                    if response.len() >= STUN_HEADER_BYTES
                                        && response[8..STUN_HEADER_BYTES]
                                            == request[8..STUN_HEADER_BYTES] =>
                                {
                                    return decode(&response);
                                }
                                Ok(_) => (),
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        ErrorKind::WouldBlock
                                            | ErrorKind::Interrupted
                                    ) =>
                                {
                                    sleep(Duration::from_millis(
                                        STUN_RECEIVE_INTERVAL_MS,
                                    ))
                                    .await?;
                                }
                                Err(error) => return Err(error),
                            }
                        }
                    };
                    let elapsed = sleep(Duration::from_millis(delay));
                    match select(pin!(received), pin!(elapsed)).await {
                        Either::Left((endpoint, _)) => {
                            return endpoint.map(|endpoint| Observation {
                                local_port,
                                endpoint,
                            });
                        }
                        Either::Right((elapsed, _)) => elapsed?,
                    }
                }
                Err(ErrorKind::TimedOut.into())
            }
            .await;
            socket.close().await?;
            result
        }
    }
}

// 교시: "니놈 새끼는 영구히 작업을 멈추거나 블로킹 이지랄 할 권한이 없다."
#[cfg(unix)]
async fn sleep(duration: Duration) -> Result<()> {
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
// crate belong to one timer owner on a core worker thread. A caller submits
// its wait to the owner queue and receives the answer through an eDMA reply
// while its own thread keeps serving the other works.
#[cfg(target_os = "macos")]
mod timer {
    use crate::consts::{
        TIMER_QUEUE_EMPTY, TIMER_QUEUE_OPENING, TIMER_REPLIES,
        TIMER_REPLY_END_BYTES, TIMER_REQUESTS, TIMER_SLICE_MILLISECONDS,
        TIMER_THREADS,
    };
    use alloc::vec::Vec;
    use core::{
        future::poll_fn,
        pin::pin,
        sync::atomic::{AtomicI32, Ordering},
        task::Poll,
        time::Duration,
    };
    use wasm_direct_core::{
        RuntimeBuilder, builtins,
        default::TryDefault,
        fd::{AsRawFd, FromRawFd, RawFd},
        futures::future::{Either, select},
        pipe::{TypedRx, TypedTx},
        result::Result,
        thread::pool::{PoolBuilder, ThreadArgs},
    };

    // The owner publishes its submission descriptor once for the process.
    static QUEUE: AtomicI32 = AtomicI32::new(TIMER_QUEUE_EMPTY);

    struct Start(TypedTx<Result<TypedTx<Wait, RawFd>>>);

    struct Wait {
        duration: Duration,
        reply: TypedTx<Result<()>>,
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데"
    // The submission retains the owner opening and its reply through
    // completion when a request finishes first. Core wakes the parent after
    // its child retires. The caller holds only the join, so dropping a
    // deadline cannot cancel the opening or release its reply descriptor.
    pub(super) async fn wait(duration: Duration) -> Result<()> {
        let mut work = wasm_direct_core::future::spawn_local(submit(duration));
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
        let reply = builtins::pipe::pipe2(TIMER_REPLIES).await?;
        let answer = match queue
            .send(Wait {
                duration,
                reply: reply.tx,
            })
            .await
        {
            Ok(()) => receive(&reply.rx).await,
            Err(error) => Err(error),
        };
        let closed = reply.rx.close().await;
        answer??;
        closed
    }

    async fn queue() -> Result<TypedTx<Wait, RawFd>> {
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

    async fn open() -> Result<TypedTx<Wait, RawFd>> {
        let started = builtins::pipe::pipe2(TIMER_REPLIES).await?;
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
        let answer = receive(&started.rx).await;
        let closed = started.rx.close().await;
        let queue = answer??;
        closed?;
        Ok(queue)
    }

    // 교시: "전용 task 는 SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이
    // 없으면 스케줄러가 CPU를 할당하지 않고"
    // Between the eDMA receives of new waits the owner sleeps on its own
    // thread until the earliest deadline, one slice at most, and answers each
    // passed deadline through its reply.
    async fn run(args: ThreadArgs<Start>) -> Result<()> {
        let Start(started) = args.signal.next().await?;
        let requests = builtins::pipe::pipe2(TIMER_REQUESTS).await;
        let endpoint = requests.as_ref().map(|queue| queue.tx.detach());
        let sent = started.send(endpoint.map_err(Clone::clone)).await;
        let closed = started.close().await;
        let requests = requests?;
        sent.and(closed)?;
        let mut waits = Vec::<(i128, TypedTx<Result<()>>)>::new();
        loop {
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
            let slice = waits.iter().fold(
                Duration::from_millis(TIMER_SLICE_MILLISECONDS),
                |slice, &(deadline, _)| {
                    slice.min(Duration::from_nanos(
                        u64::try_from(deadline.saturating_sub(now))
                            .unwrap_or(u64::MAX),
                    ))
                },
            );
            match select(
                pin!(requests.rx.next()),
                pin!(builtins::time::sleep(slice)),
            )
            .await
            {
                Either::Left((wait, _)) => {
                    let Wait { duration, reply } = wait?;
                    let deadline = clock().await?.saturating_add(
                        i128::try_from(duration.as_nanos())
                            .unwrap_or(i128::MAX),
                    );
                    waits.push((deadline, reply));
                }
                Either::Right((slept, _)) => slept?,
            }
        }
    }

    async fn receive<T: Send + Unpin>(reply: &TypedRx<T>) -> Result<T> {
        let value = reply.next().await?;
        let mut end = Vec::<u8>::new();
        builtins::pipe::read(
            reply.as_raw_fd(),
            &mut end,
            TIMER_REPLY_END_BYTES,
            false,
        )
        .await?;
        Ok(value)
    }

    async fn clock() -> Result<i128> {
        Ok(builtins::clock::wall_clock_now().await?.as_nanosecond())
    }
}

#[cfg(windows)]
enum Event {
    Received(Result<SocketAddrV4>),
    Elapsed(Result<bool>),
}

// 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라
// wasm-direct-core task spawn + pipe2 로" "작업을 비동기 제출+대기하는
// 식으로 작업 큐를 구성해 처리해야 한다."
// The receiver retains the socket and buffer through IOCP completion.
// The timer owns retransmission; only its lifetime borrows the descriptor.
#[cfg(windows)]
async fn exchange(
    socket: OwnedFd,
    request: [u8; STUN_HEADER_BYTES],
    local_port: u16,
) -> Result<Observation> {
    let events = builtins::pipe::pipe2(STUN_EVENTS).await?;
    let stop = builtins::pipe::pipe2(STUN_REPLIES).await?;
    let fd = socket.as_raw_fd();
    let completed = events.tx.detach();
    let receiver = spawn_local(async move {
        let result = receive(fd, request).await;
        let _ = completed.send(Event::Received(result)).await;
        socket
    });
    let completed = events.tx.detach();
    let timer = spawn_local(async move {
        let result = retransmit(fd, request, &stop.rx).await;
        let sent = completed.send(Event::Elapsed(result)).await;
        sent.and(stop.rx.close().await)
    });
    let result = match events.rx.next().await {
        Ok(Event::Received(result)) => {
            // The timer may already have submitted its final completion.
            let _ = stop.tx.send(true).await;
            let ended = events.rx.next().await;
            match ended {
                Ok(Event::Elapsed(_)) => result,
                Ok(Event::Received(_)) => Err(ErrorKind::InvalidData.into()),
                Err(error) => Err(error),
            }
        }
        event => {
            // No retransmission remains after Elapsed. Cancel only this
            // receive, then retain its storage until the owner completes.
            cancel(fd);
            let _ = events.rx.next().await;
            match event {
                Ok(Event::Elapsed(Err(error))) | Err(error) => Err(error),
                _ => Err(ErrorKind::TimedOut.into()),
            }
        }
    };
    let socket = receiver.await;
    let timer = timer.await;
    let closed = socket
        .close()
        .await
        .and(timer)
        .and(stop.tx.close().await)
        .and(events.tx.close().await)
        .and(events.rx.close().await);
    result.and_then(|endpoint| {
        closed.map(|()| Observation {
            local_port,
            endpoint,
        })
    })
}

#[cfg(windows)]
async fn receive(
    fd: RawFd,
    request: [u8; STUN_HEADER_BYTES],
) -> Result<SocketAddrV4> {
    let mut response = Vec::with_capacity(STUN_RESPONSE_BYTES);
    loop {
        response.clear();
        // Core Windows recv(true) awaits one native completion. It does
        // not fill the buffer by concatenating subsequent UDP datagrams.
        builtins::socket::recv(
            fd,
            &mut response,
            STUN_RESPONSE_BYTES as u64,
            true,
        )
        .await?;
        if response.len() >= STUN_HEADER_BYTES
            && response[8..STUN_HEADER_BYTES] == request[8..STUN_HEADER_BYTES]
        {
            return decode(&response);
        }
    }
}

#[cfg(windows)]
async fn retransmit(
    fd: RawFd,
    request: [u8; STUN_HEADER_BYTES],
    stop: &TypedRx<bool>,
) -> Result<bool> {
    let stopped = stop.next().fuse();
    futures::pin_mut!(stopped);
    for delay in STUN_RETRY_MS {
        builtins::socket::send_exact(request.as_slice(), fd).await?;
        let elapsed =
            builtins::time::sleep(Duration::from_millis(delay)).fuse();
        futures::pin_mut!(elapsed);
        futures::select! {
            result = stopped => {
                result?;
                return Ok(false);
            }
            result = elapsed => result?,
        }
    }
    Ok(true)
}

#[cfg(windows)]
fn cancel(fd: RawFd) {
    // SAFETY: the receiver retains this socket through cancellation and
    // its completion. Shutdown also prevents a new receive submission.
    unsafe {
        windows_sys::Win32::Networking::WinSock::shutdown(
            fd as usize,
            windows_sys::Win32::Networking::WinSock::SD_BOTH,
        );
        windows_sys::Win32::System::IO::CancelIoEx(
            fd as usize as _,
            core::ptr::null(),
        );
    }
}

fn decode(packet: &[u8]) -> Result<SocketAddrV4> {
    if packet[..2] != STUN_BINDING_SUCCESS || packet[4..8] != STUN_COOKIE {
        bail!(InvalidData, "invalid STUN Binding response");
    }
    let size = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if size % STUN_ATTRIBUTE_BYTES != 0
        || size + STUN_HEADER_BYTES != packet.len()
    {
        bail!(InvalidData, "invalid STUN message size");
    }
    let mut at = STUN_HEADER_BYTES;
    while at + STUN_ATTRIBUTE_BYTES <= packet.len() {
        let kind = u16::from_be_bytes([packet[at], packet[at + 1]]);
        let size =
            usize::from(u16::from_be_bytes([packet[at + 2], packet[at + 3]]));
        at += STUN_ATTRIBUTE_BYTES;
        if at + size > packet.len() {
            bail!(InvalidData, "invalid STUN attribute size")
        }
        if kind == STUN_XOR_MAPPED_ADDRESS
            && size == STUN_IPV4_ADDRESS_BYTES
            && packet[at + 1] == STUN_IPV4_FAMILY
        {
            let port = u16::from_be_bytes([
                packet[at + 2] ^ STUN_COOKIE[0],
                packet[at + 3] ^ STUN_COOKIE[1],
            ]);
            let ip = Ipv4Addr::from(core::array::from_fn::<_, 4, _>(|i| {
                packet[at + 4 + i] ^ STUN_COOKIE[i]
            }));
            return Ok(SocketAddrV4::new(ip, port));
        }
        at += (size + STUN_ATTRIBUTE_BYTES - 1) & !(STUN_ATTRIBUTE_BYTES - 1);
    }
    Err(ErrorKind::InvalidData.into())
}

fn port(fd: RawFd) -> Result<u16> {
    cfg_select! {
        unix => {
            let mut address: libc::sockaddr_in = unsafe { core::mem::zeroed() };
            let mut size = core::mem::size_of_val(&address) as libc::socklen_t;
            // SAFETY: The live socket and writable address have the native ABI.
            if unsafe {
                libc::getsockname(fd, (&raw mut address).cast(), &mut size)
            } != 0
            {
                return Err(ErrorKind::AddrNotAvailable.into());
            }
            Ok(u16::from_be(address.sin_port))
        }
        windows => {
            use windows_sys::Win32::Networking::WinSock::{
                SOCKADDR_IN, getsockname,
            };
            let mut address: SOCKADDR_IN = unsafe { core::mem::zeroed() };
            let mut size = core::mem::size_of_val(&address) as i32;
            // SAFETY: The live socket and writable address have the native ABI.
            if unsafe {
                getsockname(fd as usize, (&raw mut address).cast(), &mut size)
            } != 0
            {
                return Err(ErrorKind::AddrNotAvailable.into());
            }
            Ok(u16::from_be(address.sin_port))
        }
    }
}
