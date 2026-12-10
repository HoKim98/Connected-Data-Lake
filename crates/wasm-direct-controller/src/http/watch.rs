//! The watch of the local HTTP owner and the relay sessions of the
//! controller, on a thread of its own.

use alloc::{format, rc::Rc, string::String};
use core::{
    cell::Cell,
    net::SocketAddr,
    pin::pin,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use wasm_direct_core::{
    RuntimeBuilder,
    builtins::{socket, time},
    default::TryDefault,
    error::{Error, ErrorKind},
    fd::{AsRawFd, OwnedFd, RawFd},
    future::spawn_local,
    futures::future::{Either, select},
    pipe::TypedTx,
    result::Result,
    thread::pool::{PoolBuilder, ThreadArgs, ThreadPool},
};

/// The address of the local HTTP owner the watch asks,
/// `http://127.0.0.1:17832`.
const LOCAL: SocketAddr = SocketAddr::V4(core::net::SocketAddrV4::new(
    core::net::Ipv4Addr::LOCALHOST,
    17_832,
));

/// The request of the watch: the information of the controller, answered
/// by the local HTTP owner alone.
const REQUEST: &[u8] =
    b"GET /v1/info HTTP/1.1\r\nHost: 127.0.0.1:17832\r\nConnection: close\r\n\r\n";

/// The head of the answer of a local HTTP owner that serves.
const ANSWERED: &[u8] = b"HTTP/1.1 200";

/// The wait of the watch after the start of the controller ahead of its
/// first ask, past the start of every owner under TCG (DataPond-ARM: the
/// relay sessions of the account stood 36 s past the start): 5 min.
const GRACE: Duration = Duration::from_secs(300);

/// The wait between two asks of the watch: 60 s.
const EVERY: Duration = Duration::from_secs(60);

/// The bound of the connect and of the answer of one ask: 20 s, ten times
/// the loopback wait of the relay owner.
const ASK: Duration = Duration::from_secs(20);

/// The asks in a row the local HTTP owner leaves unanswered before the
/// controller ends: 3, about 4 min.
const MISSES: u32 = 3;

/// The asks in a row through which the relay sessions of an account took no
/// word of the relay, heartbeats among them, before the controller ends:
/// 10, about 10 min, past the 60 s silence that ends a single session and
/// its registration again.
const SILENT: u32 = 10;

/// The wait of a controller that hands its end to the root owner for that
/// end, past which the watch ends the process: 60 s.
const ENDING: Duration = Duration::from_secs(60);

/// The step of each wait of the watch, at which it looks for the stop of the
/// controller: 1 s.
const STEP: Duration = Duration::from_secs(1);

/// The bytes of one read of the answer.
const PAGE: u64 = 4_096;

/// Set once the root owner of the controller ends, so the watch of a
/// controller that ends, a handover among them, ends without a word.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// What the watch takes on its thread.
struct Watched {
    root: TypedTx<Result<()>, RawFd>,
    log: TypedTx<String, RawFd>,
    relayed: fn() -> Option<u64>,
}

// 교시: "결함은 늘 우리 코드 탓" The packaged controller of DataPond-ARM 639
// stood from 2026-12-11 03:46 to 04:50 KST and again from 05:03 KST with its
// process alive and its local HTTP owner and relay sessions answering
// nothing, while the restart task of the package answers a crash alone.
/// The watch of the controller: a thread of its own asks the local HTTP
/// owner for `/v1/info` every `EVERY` past `GRACE` and counts the asks of
/// `relayed`, the words of the relay sessions of an account; `MISSES` asks
/// in a row without the answer 200, or `SILENT` asks in a row with an
/// account whose sessions took no word, end the controller to start again.
/// On Linux and macOS the end goes to the root owner first, so the process
/// ends with the fault and its service manager starts it again, and a
/// process that still stands `ENDING` past it ends at once; on Windows the
/// process ends at once, a crash of its image, whose restart task starts
/// the package again.
pub struct Watch {
    pool: ThreadPool<Watched>,
}

impl Watch {
    /// Starts the watch on a thread of its own, the end of the controller
    /// going to the root owner through `root`, its line to the log owner
    /// through `log`, and the words of the relay sessions read through
    /// `relayed`, which answers `None` while no account stands.
    pub async fn open(
        root: TypedTx<Result<()>, RawFd>,
        log: TypedTx<String, RawFd>,
        relayed: fn() -> Option<u64>,
    ) -> Result<Self> {
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: 1,
            rt: RuntimeBuilder::try_default()?,
        };
        let pool = pool.build(Self::own).await?;
        pool.send(Watched { root, log, relayed }).await?;
        Ok(Self { pool })
    }

    /// Marks the end of the root owner, so the watch ends within `STEP`.
    pub fn stop() {
        STOPPING.store(true, Ordering::Release);
    }

    /// Ends the watch: marks the end and lets its thread go.
    pub fn close(self) {
        Self::stop();
        drop(self.pool);
    }

    /// The work of the watch on its thread.
    async fn own(args: ThreadArgs<Watched>) -> Result<()> {
        let Watched { root, log, relayed } = args.signal.next().await?;
        if Self::pause(GRACE).await? {
            return Ok(());
        }
        let mut misses = 0;
        let mut silent = 0;
        let mut last = None;
        loop {
            if Self::pause(EVERY).await? {
                return Ok(());
            }
            misses = if Self::ask().await { 0 } else { misses + 1 };
            let words = relayed();
            silent = match (words, last) {
                (Some(words), Some(before)) if words == before => silent + 1,
                _ => 0,
            };
            last = words;
            let cause = if misses >= MISSES {
                "the local HTTP owner answered none of the last asks"
            } else if silent >= SILENT {
                "the relay sessions of the account took no word"
            } else {
                continue;
            };
            let line = format!(
                "the controller ends to start again: {cause} (watch of {} s)",
                EVERY.as_secs()
            );
            spawn_local(async move {
                let _ = log.send(line).await;
            });
            if cfg!(not(windows)) {
                spawn_local(async move {
                    let _ = root.send(Err(ErrorKind::TimedOut.into())).await;
                });
                if Self::pause(ENDING).await? {
                    return Ok(());
                }
            }
            panic!("the controller stands stalled: {cause}");
        }
    }

    /// Waits `wait` in steps of `STEP` and answers whether the root owner
    /// ended within it.
    async fn pause(wait: Duration) -> Result<bool> {
        let mut waited = Duration::ZERO;
        while waited < wait {
            if STOPPING.load(Ordering::Acquire) {
                return Ok(true);
            }
            time::sleep(STEP).await?;
            waited += STEP;
        }
        Ok(STOPPING.load(Ordering::Acquire))
    }

    /// Asks the local HTTP owner for `/v1/info` within `ASK` for the connect
    /// and `ASK` for the answer, and answers whether it answered 200; every
    /// eDMA work of the ask runs to its end.
    async fn ask() -> bool {
        let Ok(fd) = Self::connect_within(LOCAL, ASK).await else {
            return false;
        };
        let raw = fd.as_raw_fd();
        let asked = async {
            socket::send_exact(REQUEST, raw).await?;
            let mut answer = alloc::vec::Vec::new();
            socket::recv(raw, &mut answer, PAGE, true).await?;
            Ok::<_, Error>(answer.starts_with(ANSWERED))
        };
        let answered = Self::shut_within(asked, raw, ASK).await;
        let closed = fd.close().await;
        matches!(answered, Ok(true)) && closed.is_ok()
    }

    /// The TCP connection to `address` within `bound`, the form of
    /// `Relay::connect_within`: past `bound` it answers timed out while the
    /// connect runs on in a task of its own, which closes what it made.
    async fn connect_within(
        address: SocketAddr,
        bound: Duration,
    ) -> Result<OwnedFd> {
        let late = Rc::new(Cell::new(false));
        let marked = Rc::clone(&late);
        let connecting = spawn_local(async move {
            let connected = socket::connect_tcp(address).await;
            match connected {
                Ok(fd) if marked.get() => {
                    let _ = fd.close().await;
                    Err(ErrorKind::TimedOut.into())
                }
                connected => connected,
            }
        });
        match select(pin!(connecting), pin!(time::sleep(bound))).await {
            Either::Left((connected, _)) => connected,
            Either::Right((slept, _)) => {
                late.set(true);
                slept?;
                Err(ErrorKind::TimedOut.into())
            }
        }
    }

    /// The work `opened` on the descriptor `raw` within `bound`, the form of
    /// `Relay::shut_within`: past it the descriptor shuts down and `opened`
    /// runs on to its end, and it answers timed out.
    async fn shut_within<T>(
        opened: impl Future<Output = Result<T>>,
        raw: RawFd,
        bound: Duration,
    ) -> Result<T> {
        let mut opened = pin!(opened);
        match select(opened.as_mut(), pin!(time::sleep(bound))).await {
            Either::Left((opened, _)) => opened,
            Either::Right((slept, _)) => {
                slept?;
                let _ = socket::shutdown(raw).await;
                let _ = opened.await;
                Err(ErrorKind::TimedOut.into())
            }
        }
    }
}
