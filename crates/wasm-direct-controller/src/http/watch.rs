//! The watch of the local HTTP owner and the relay sessions of the
//! controller, on a thread of its own.

use alloc::{boxed::Box, format, rc::Rc, string::String};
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
/// The wait the line of the end takes to reach the log owner ahead of the
/// end of the process: 3 s.
const LINE: Duration = Duration::from_secs(3);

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
    address: SocketAddr,
    root: TypedTx<Result<()>, RawFd>,
    log: TypedTx<String, RawFd>,
    relayed: fn() -> Option<[u64; 2]>,
}

// 교시: "결함은 늘 우리 코드 탓" The packaged controller of DataPond-ARM 639
// stood from 2026-12-11 03:46 to 04:50 KST and again from 05:03 KST with its
// process alive and its local HTTP owner and relay sessions answering
// nothing, while the restart task of the package answers a crash alone.
/// The watch of the controller: a thread of its own asks the local HTTP
/// owner for `/v1/info` every `EVERY` past `GRACE` and counts the asks of
/// `relayed`, the words of the relay sessions of an account and of its
/// session of the key; `MISSES` asks in a row without the answer 200, or
/// `SILENT` asks in a row with an account whose sessions, or whose session
/// of the key alone, took no word, end the controller to start again.
/// Its line goes to the log owner `LINE` ahead of the end. On Linux and
/// macOS the end goes to the root owner first, and the process ends through
/// `end` with SIGABRT `ENDING` past it whatever the stop of the owners, a
/// failure its service manager starts again; on Windows the process ends at
/// once through `end`, a crash of its image, whose restart task starts the
/// package again.
pub struct Watch {
    pool: ThreadPool<Watched>,
}

impl Watch {
    /// Starts the watch for the default local HTTP address.
    pub async fn open(
        root: TypedTx<Result<()>, RawFd>,
        log: TypedTx<String, RawFd>,
        relayed: fn() -> Option<[u64; 2]>,
    ) -> Result<Self> {
        Self::open_at(super::consts::ADDRESS, root, log, relayed).await
    }

    /// Starts the watch of the HTTP owner at `address` on its own thread.
    /// The end of the controller goes to the root owner through `root` and
    /// its line to the log owner through `log`. The words of the relay
    /// sessions and of the session of the key are read through `relayed`,
    /// which answers `None` while no account stands.
    pub(crate) async fn open_at(
        address: SocketAddr,
        root: TypedTx<Result<()>, RawFd>,
        log: TypedTx<String, RawFd>,
        relayed: fn() -> Option<[u64; 2]>,
    ) -> Result<Self> {
        let pool = PoolBuilder {
            cpu_affinity: false,
            max_local_threads: 1,
            rt: RuntimeBuilder::try_default()?,
        };
        let pool = pool.build(Self::own).await?;
        pool.send(Watched {
            address,
            root,
            log,
            relayed,
        })
        .await?;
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
        let Watched {
            address,
            root,
            log,
            relayed,
        } = args.signal.next().await?;
        if Self::pause(GRACE).await? {
            return Ok(());
        }
        let mut misses = 0;
        let mut silent = 0;
        let mut unkeyed = 0;
        let mut last: Option<[u64; 2]> = None;
        loop {
            if Self::pause(EVERY).await? {
                return Ok(());
            }
            let asked = Self::ask(address, ASK).await;
            misses = if asked { 0 } else { misses + 1 };
            let words = relayed();
            (silent, unkeyed) = Self::silences(words, last, silent, unkeyed);
            last = words;
            let cause = if misses >= MISSES {
                "the local HTTP owner answered none of the last asks"
            } else if silent >= SILENT {
                "the relay sessions of the account took no word"
            } else if unkeyed >= SILENT {
                "the relay session of the key took no word while the \
                 sessions beside it heard"
            } else {
                continue;
            };
            let (accepted, held, stage) = super::Http::progress();
            let line = format!(
                "the controller ends to start again: {cause} (watch of {} s, \
                 {accepted} connections accepted, {held} held, the accept \
                 loop at {stage})",
                EVERY.as_secs()
            );
            spawn_local(async move {
                let _ = log.send(line).await;
            });
            time::sleep(LINE).await?;
            // 교시: "결함은 늘 우리 코드 탓" The end the watch handed the
            // root owner marked the stop of the watch itself, so the watch
            // let go while the end of the owners stood (data-pond-ubuntu
            // arm64 643: the watch ended the controller at 2026-12-11
            // 10:56:45 KST and the process stood on past the stop of its
            // relay owner); once it decides, the watch ends the process
            // `ENDING` past the hand whatever the stop.
            if cfg!(not(windows)) {
                spawn_local(async move {
                    let _ = root.send(Err(ErrorKind::TimedOut.into())).await;
                });
                time::sleep(ENDING).await?;
            }
            Self::end()
        }
    }

    // 교시: "결함은 늘 우리 코드 탓"
    /// Ends the process as a fault, so its service manager or the restart
    /// task of its package starts it again: `panic!` unwinds in the release
    /// build and ended the thread of the watch alone (DataPond-ARM 643: its
    /// local HTTP owner accepted nothing from 2026-12-11 11:04 KST on while
    /// the process stood past 12:00 KST).
    fn end() -> ! {
        cfg_select! {
            windows => {
                // SAFETY: the call takes no record and no context and never
                // answers.
                unsafe {
                    crate::os::windows::RaiseFailFastException(
                        core::ptr::null(),
                        core::ptr::null(),
                        0,
                    )
                }
            }
            target_os = "linux" => {
                // SAFETY: abort(3) never answers.
                unsafe { crate::os::linux::abort() }
            }
            target_os = "macos" => {
                // SAFETY: abort(3) never answers.
                unsafe { crate::os::macos::abort() }
            }
            _ => panic!("the controller stands stalled"),
        }
    }

    /// The asks in a row through which every relay session took no word and
    /// through which the session of the key took none, from `words`, the
    /// counts of `Relay::words` at this ask, `last`, those of the ask before
    /// it, and the runs `silent` and `unkeyed` before it; an ask without an
    /// account clears both.
    fn silences(
        words: Option<[u64; 2]>,
        last: Option<[u64; 2]>,
        silent: u32,
        unkeyed: u32,
    ) -> (u32, u32) {
        match (words, last) {
            (Some([all, key]), Some([all_before, key_before])) => (
                if all == all_before { silent + 1 } else { 0 },
                if key == key_before { unkeyed + 1 } else { 0 },
            ),
            _ => (0, 0),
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

    /// Asks the HTTP owner at `address` for `/v1/info` within `bound` for
    /// the connect and `bound` for the answer, and answers whether it
    /// answered 200; every eDMA work of the ask runs to its end, but on
    /// Windows one past its bound, which stands where it is.
    async fn ask(address: SocketAddr, bound: Duration) -> bool {
        let Ok(fd) = Self::connect_within(address, bound).await else {
            return false;
        };
        let raw = fd.as_raw_fd();
        let asked = async {
            let request = format!(
                "GET /v1/info HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
            );
            socket::send_exact(request.as_bytes(), raw).await?;
            let mut answer = alloc::vec::Vec::new();
            socket::recv(raw, &mut answer, PAGE, true).await?;
            Ok::<_, Error>(answer.starts_with(ANSWERED))
        };
        // 교시: "결함은 늘 우리 코드 탓" On Windows the shutdown of a
        // connection leaves its read in flight while the other end takes
        // nothing: a read on a loopback connection the listener never
        // accepted stood unanswered 8 s past `Shutdown(Both)` and answered
        // at once past the close (DataPond-ARM, 2026-12-11 12:0x KST), so
        // the ask past `ASK` that waited for its read stood for good, and
        // the watch with it. There the ask past its bound leaves its work
        // and its descriptor where they stand, as a miss.
        let mut asked = Box::pin(asked);
        let bound = pin!(time::sleep(bound));
        let answered = match select(asked.as_mut(), bound).await {
            Either::Left((answered, _)) => answered,
            Either::Right(_) if cfg!(windows) => {
                let _ = socket::shutdown(raw).await;
                core::mem::forget((asked, fd));
                return false;
            }
            Either::Right(_) => {
                let _ = socket::shutdown(raw).await;
                let _ = asked.await;
                Err(ErrorKind::TimedOut.into())
            }
        };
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
}

#[cfg(test)]
mod cases {
    use core::{
        net::{Ipv4Addr, SocketAddr, SocketAddrV4},
        time::Duration,
    };
    use wasm_direct_core::{
        RuntimeBuilder, builtins::socket, default::TryDefault, fd::AsRawFd,
    };

    use super::Watch;

    /// An ask of an HTTP owner whose listener holds its connection and
    /// never accepts it ends past its bound as a miss, so the watch counts
    /// on (DataPond-ARM 643: 110 connections of 127.0.0.1:17832 stood
    /// established and unaccepted from 2026-12-11 11:04 KST on while the
    /// process stood past 12:00 KST).
    #[test]
    fn an_ask_its_listener_never_accepts_ends_as_a_miss() {
        const UNACCEPTED: SocketAddr =
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_356));
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        runtime.block_on(async {
            let listener = socket::bind_tcp(UNACCEPTED).await.unwrap();
            socket::listen(listener.as_raw_fd(), 1).await.unwrap();
            let bound = Duration::from_secs(1);
            assert!(!Watch::ask(UNACCEPTED, bound).await);
            listener.close().await.unwrap();
        })
    }

    /// The session of the key that takes no word counts its own run while
    /// the sessions beside it hear (data-pond-ubuntu arm64 642: the relay
    /// answered 404 for the key from 2026-12-11 09:28 KST on while the
    /// console, gate and linked sessions heard), and an ask without an
    /// account clears both runs.
    #[test]
    fn the_session_of_the_key_counts_its_own_silence() {
        assert_eq!(Watch::silences(Some([5, 2]), Some([3, 2]), 0, 4), (0, 5));
        assert_eq!(Watch::silences(Some([5, 2]), Some([5, 2]), 1, 1), (2, 2));
        assert_eq!(Watch::silences(Some([6, 3]), Some([5, 2]), 3, 3), (0, 0));
        assert_eq!(Watch::silences(None, Some([5, 2]), 3, 3), (0, 0));
        assert_eq!(Watch::silences(Some([5, 2]), None, 3, 3), (0, 0));
    }
}
