use core::ffi::c_void;

use crate::core_host::{CoreAbi, UnavailableCoreAbi};
use polyasm_format::syscall::Id;
use polytime_core::portable::error::Result;
use polytime_machine_host::PortableGuestMemory;
use wasm_direct_core::{
    dylib::abi::{CURRENT_GUEST, GuestLayout},
    primitive::{BigPrimitive, Primitive, UnsignedPrimitive},
};

/// Declares the link-stage table of numeric calls `wasm-direct-core` exports.
///
/// Every interface symbol shares one shape: the guest's `Return` slot, the
/// operation's own arguments, then a work identity telling the guest whether
/// the result is stored. Writing that shape once leaves the table
/// below carrying only the two facts that actually vary, and the argument
/// kinds are exactly what separates a guest offset from a plain scalar:
///
/// - `p`: a guest offset resolved against the fixed linear memory
/// - `i`: a signed 32-bit scalar, such as a file descriptor
/// - `u`: an unsigned 32-bit scalar, such as an open-file option set
/// - `w`: a 64-bit scalar, such as a byte count or an offset
/// - `b`: a boolean flag
///
/// The call site names the two functions the expansion defines, so they
/// stand in the module under those names.
macro linked_calls {
    (
        $linked_call:ident, $is_linked:ident;
        $($variant:ident, $symbol:literal, $($kind:ident)*;)+
    ) => {
        /// Executes one link-stage call, or reports an unserved identity.
        ///
        /// Each arm declares its own symbol. The host process exports one
        /// only while an eDMA module is linked, and stops the call
        /// otherwise, so a guest reaches an operating-system provider only
        /// through a symbol that resolved to one.
        #[inline(always)]
        fn $linked_call(
            id: Id,
            args: &[u64],
            mut window: Window<'_>,
        ) -> Option<i32> {
            let mut args = args.iter().copied();
            match id {
                $(Id::$variant => {
                    unsafe extern "C" {
                        #[link_name = $symbol]
                        unsafe fn call($(_: linked_calls!(@ty $kind)),*)
                            -> i32;
                    }

                    // SAFETY: the arity and the scalar domain of every
                    // argument are held against the closed numeric
                    // descriptor before this dispatch, so a slot declared
                    // thirty-two bits wide holds a value the guest
                    // zero-extended and its upper half is clear, which is
                    // what makes the narrowing below exact. Each offset is
                    // resolved inside the fixed guest memory.
                    Some(unsafe {
                        call($(linked_calls!(@arg $kind, window, args)),*)
                    })
                })+
                _ => None,
            }
        }

        /// Returns whether one numeric identity reaches the link stage.
        #[inline]
        const fn $is_linked(id: Id) -> bool {
            matches!(id, $(Id::$variant)|+)
        }
    },
    (@ty p) => { *mut c_void },
    (@ty i) => { i32 },
    (@ty u) => { u32 },
    (@ty w) => { u64 },
    (@ty b) => { bool },
    (@arg p, $window:expr, $args:expr) => {
        $window.pointer($args.next()?)?
    },
    (@arg i, $window:expr, $args:expr) => {
        $args.next()?.try_to_u32()?.to_signed()
    },
    (@arg u, $window:expr, $args:expr) => {
        $args.next()?.try_to_u32()?
    },
    (@arg w, $window:expr, $args:expr) => { $args.next()? },
    (@arg b, $window:expr, $args:expr) => { $args.next()? != 0 },
}

linked_calls! {
    linked_call, is_linked;
    PipePreadRaw, "wasm-direct::interface::pipe::pread-raw", p i w p w b;
    PipePwriteRaw, "wasm-direct::interface::pipe::pwrite-raw", p p i w w b;
    PipeCopyPiped, "wasm-direct::interface::pipe::copy-piped", p i w i w w;
    PipeClose, "wasm-direct::interface::pipe::close", p i;
    PipeGetMaxPipeSize, "wasm-direct::interface::pipe::get-max-pipe-size", p;
    PipeGetPipeSize, "wasm-direct::interface::pipe::get-pipe-size", p i;
    PipeReadRaw, "wasm-direct::interface::pipe::read-raw", p i p w b;
    PipeWriteRaw, "wasm-direct::interface::pipe::write-raw", p p i w b;
    // 교시: "wasm-direct-core task spawn + pipe2 로 ... 전용으로 만들어"
    Pipe2Raw, "wasm-direct::interface::pipe::pipe-2-raw", p i;
    SocketRecvRaw, "wasm-direct::interface::socket::recv-raw", p i p w b;
    SocketSendRaw, "wasm-direct::interface::socket::send-raw", p p i w b;
    SocketAcceptMultishotRaw,
        "wasm-direct::interface::socket-stream::accept-multishot-raw", p i;
    SocketBindTcpRaw, "wasm-direct::interface::socket::bind-tcp-raw", p w;
    SocketConnectTcpRaw,
        "wasm-direct::interface::socket::connect-tcp-raw", p w;
    SocketListen, "wasm-direct::interface::socket::listen", p i i;
    SocketConnectUnixRaw,
        "wasm-direct::interface::socket::connect-unix-raw", p p w;
    SocketBindUdpRaw, "wasm-direct::interface::socket::bind-udp-raw", p w;
    SocketConnectUdpRaw,
        "wasm-direct::interface::socket::connect-udp-raw", p w;
    SocketAcceptRaw, "wasm-direct::interface::socket::accept-raw", p i;
    SocketBindUnixRaw,
        "wasm-direct::interface::socket::bind-unix-raw", p p w;
    FilesystemOpenFileRaw,
        "wasm-direct::interface::filesystem::open-file-raw", p p w u;
    FilesystemOpenFileWithStatxRaw,
        "wasm-direct::interface::filesystem::open-file-with-statx-raw",
        p p w u;
    FilesystemStatxRaw, "wasm-direct::interface::filesystem::statx-raw",
        p p w;
    FilesystemMkdirRaw, "wasm-direct::interface::filesystem::mkdir-raw",
        p p w u b;
    FilesystemUnlinkRaw, "wasm-direct::interface::filesystem::unlink-raw",
        p p w;
    FilesystemFsync, "wasm-direct::interface::filesystem::fsync", p i;
    FilesystemRmdirRaw, "wasm-direct::interface::filesystem::rmdir-raw",
        p p w;
    FilesystemFlock, "wasm-direct::interface::filesystem::flock", p i i;
    FilesystemReadLinkRaw,
        "wasm-direct::interface::filesystem::read-link-raw", p p w p w;
    FilesystemRenameRaw, "wasm-direct::interface::filesystem::rename-raw",
        p p w p w;
    FilesystemStreamListdirRaw,
        "wasm-direct::interface::filesystem-stream::listdir-raw", p p w;
    ClockWallClockNowRaw,
        "wasm-direct::interface::clock::wall-clock-now-raw", p;
    TimeSleepRaw, "wasm-direct::interface::time::sleep-raw", p w u;
    ClockFillRandomRaw, "wasm-direct::interface::clock::fill-random-raw",
        p p w;
    EpipeSpawnRaw, "wasm-direct::interface::e-pipe::spawn-raw",
        p p w p w p p p;
    ProcessSpawnRaw, "wasm-direct::interface::process::spawn-raw",
        p p w p w p w p w p w;
    ProcessStatus, "wasm-direct::interface::process::status", p w;
    ProcessWait, "wasm-direct::interface::process::wait", p w u;
    ProcessTerminate, "wasm-direct::interface::process::terminate", p w;
    ProcessRelease, "wasm-direct::interface::process::release", p w;
}

/// The fixed linear memory one guest offset is resolved against.
///
/// PolyASM pins its guest memory for the whole work lifetime, so an offset
/// resolved here stays valid for as long as the operation the host spawned
/// keeps it, and a host pointer is what every `wasm-direct-core` interface
/// symbol takes.
struct Window<'a> {
    memory: &'a mut dyn PortableGuestMemory,
}

impl Window<'_> {
    #[inline]
    fn pointer(&mut self, offset: u64) -> Option<*mut c_void> {
        let bytes = self.memory.read(offset, 1, None).ok()?;
        Some(bytes.as_ptr().cast_mut().cast())
    }
}

/// Answers how many bytes from the linear base resolve a guest offset by
/// addition alone.
///
/// The linear memory always does. The private stack does too where it sits
/// at its own guest address directly above the linear memory, inside the same
/// reservation: the last stack byte then stands at its offset from the base.
#[inline]
fn span(memory: &dyn PortableGuestMemory) -> usize {
    let base = memory.linear_base_ptr();
    let linear = memory.len();
    ::polytime_core::geometry::stack_bytes()
        .and_then(|stack| linear.checked_add(stack)?.checked_sub(1))
        .filter(|&last| {
            memory
                .read(u64::from_usize(last), 1, None)
                .is_ok_and(|byte| {
                    ::core::ptr::eq(byte.as_ptr(), base.wrapping_add(last))
                })
        })
        .and_then(|last| last.checked_add(1))
        .unwrap_or(linear)
}

/// Calls `f` with the guest memory layout of the `size` bytes from `base`.
///
/// The `wasm-direct-core` operations map every guest pointer they read inside
/// a call (an ePipe buffer queue, a graph node, a ring) against the current
/// guest memory layout, so the call runs with the guest memory as that layout,
/// and the host's own operations outside the call keep their host pointers.
#[inline]
fn mlock<F, R>(base: *const u8, size: usize, f: F) -> R
where
    F: FnOnce() -> R,
{
    let align = ::polytime_core::geometry::guest_page_bytes();
    // SAFETY: Valid memory layout
    let layout = unsafe { GuestLayout::new_unchecked(size, align) };

    // SAFETY: The guest memory holds the layout for the whole call.
    unsafe { CURRENT_GUEST.set_memory(base, layout) };

    // handle
    let ret = f();

    // SAFETY: The call returns with its guest pointers mapped.
    unsafe { CURRENT_GUEST.clear_memory() };

    // return
    ret
}

/// The link-stage core provider a `wasm-direct` process installs.
///
/// Polytime owns its own scheduler, so a guest reaches the host only here:
/// every numeric call is served against `wasm-direct-core`'s public surface
/// or stopped, and nothing in this path touches the host's work tree.
#[derive(Copy, Clone, Debug, Default)]
pub struct LinkedCoreAbi {
    inner: UnavailableCoreAbi,
}

impl LinkedCoreAbi {
    /// Creates a provider that serves the linked core surface.
    #[inline]
    pub const fn new() -> Self {
        Self {
            inner: UnavailableCoreAbi,
        }
    }
}

impl CoreAbi for LinkedCoreAbi {
    /// Answers one core call against the symbols this process links.
    ///
    /// Dedicated ePipe and runtime-work instructions stay outside this
    /// numeric provider. Their native call sites bind straight to their
    /// role-specific C symbols, leaving this boundary solely for the closed
    /// set of unrelated `CallIndirectHost` operations.
    #[inline(always)]
    fn call(
        &mut self,
        id: Id,
        args: &[u64],
        memory: &mut dyn PortableGuestMemory,
        site: Option<::polytime_core::portable::site::Site>,
    ) -> Result<u64> {
        ::wasm_direct_core::tracing::debug!(
            "Polytime guest raised a core call: id={id:?} args={} \
             site={site:?}",
            args.len(),
        );

        let base = memory.linear_base_ptr();
        let size = self::span(memory);
        self::mlock(base, size, || {
            let window = Window { memory };
            match self::linked_call(id, args, window) {
                Some(work_id) => Ok(u64::from(work_id.cast_unsigned())),
                None => self.inner.call(id, args, memory, site),
            }
        })
    }

    #[inline]
    fn supports(&self, id: Id) -> bool {
        ::wasm_direct_core::tracing::debug!(
            "Polytime module asks for a core call: {id:?}"
        );

        self::is_linked(id) || self.inner.supports(id)
    }

    /// Performs one runtime-work row against the runtime this process
    /// links, through the same host entries an emitted body calls.
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
        site: Option<::polytime_core::portable::site::Site>,
    ) -> Result<u64> {
        use ::polyasm_format::executable::Opcode;
        unsafe extern "C" {
            #[link_name = "wasm-direct::runtime::abort"]
            safe fn abort(work: i32);
            #[link_name = "wasm-direct::runtime::current::id"]
            safe fn current() -> i32;
            #[link_name = "wasm-direct::runtime::wake"]
            safe fn wake(work: i32);
            #[link_name = "wasm-direct::runtime::current::wake"]
            safe fn wake_current();
        }
        let [a, b, c, d, ..] = operand.to_le_bytes();
        let work = i32::from_le_bytes([a, b, c, d]);
        match opcode {
            Opcode::RuntimeWorkRead => Ok(u64::from(current().cast_unsigned())),
            Opcode::RuntimeWorkAbort => {
                abort(work);
                Ok(0)
            }
            Opcode::RuntimeWorkWake => {
                wake(work);
                Ok(0)
            }
            Opcode::RuntimeWorkWakeCurrent => {
                wake_current();
                Ok(0)
            }
            _ => self.inner.runtime_work(opcode, operand, site),
        }
    }
}
