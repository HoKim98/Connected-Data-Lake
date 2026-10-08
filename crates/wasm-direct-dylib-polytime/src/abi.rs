use core::ffi::c_void;

use crate::core_host::{CoreAbi, UnavailableCoreAbi};
use polyasm_format::syscall::Id;
use polytime_core::portable::error::Result;
use polytime_machine_host::PortableGuestMemory;
use wasm_direct_core::primitive::{Primitive, UnsignedPrimitive};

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
macro_rules! linked_calls {
    ($($variant:ident, $symbol:literal, $($kind:ident)*;)+) => {
        /// Executes one link-stage call, or reports an unserved identity.
        ///
        /// Each arm declares its own symbol. The host process exports one
        /// only while an eDMA module is linked, and refuses the call
        /// otherwise, so a guest never reaches an absent operating-system
        /// provider through a symbol that resolved to nothing.
        #[inline(always)]
        fn linked_call(id: Id, args: &[u64], mut window: Window<'_>) -> Option<i32> {
            let mut args = args.iter().copied();
            match id {
                $(Id::$variant => {
                    unsafe extern "C" {
                        #[link_name = $symbol]
                        unsafe fn call($(_: linked_calls!(@ty $kind)),*)
                            -> i32;
                    }

                    // SAFETY: the arity and the scalar domain of every
                    // argument are validated against the closed numeric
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
        const fn is_linked(id: Id) -> bool {
            matches!(id, $(Id::$variant)|+)
        }
    };
    (@ty p) => { *mut c_void };
    (@ty i) => { i32 };
    (@ty u) => { u32 };
    (@ty w) => { u64 };
    (@ty b) => { bool };
    (@arg p, $window:expr, $args:expr) => {
        $window.pointer($args.next()?)?
    };
    (@arg i, $window:expr, $args:expr) => {
        $args.next()?.try_to_u32()?.to_signed()
    };
    (@arg u, $window:expr, $args:expr) => {
        $args.next()?.try_to_u32()?
    };
    (@arg w, $window:expr, $args:expr) => { $args.next()? };
    (@arg b, $window:expr, $args:expr) => { $args.next()? != 0 };
}

linked_calls! {
    PipePreadRaw, "wasm-direct::interface::pipe::pread-raw", p i w p w b;
    PipePwriteRaw, "wasm-direct::interface::pipe::pwrite-raw", p p i w w b;
    PipeCopyPiped, "wasm-direct::interface::pipe::copy-piped", p i w i w w;
    PipeClose, "wasm-direct::interface::pipe::close", p i;
    PipeGetMaxPipeSize, "wasm-direct::interface::pipe::get-max-pipe-size", p;
    PipeGetPipeSize, "wasm-direct::interface::pipe::get-pipe-size", p i;
    PipeReadRaw, "wasm-direct::interface::pipe::read-raw", p i p w b;
    PipeWriteRaw, "wasm-direct::interface::pipe::write-raw", p p i w b;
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

/// The link-stage core provider a `wasm-direct` process installs.
///
/// Polytime owns its own scheduler, so a guest reaches the host only here:
/// every numeric call is served against `wasm-direct-core`'s public surface
/// or refused, and nothing in this path touches the host's work tree.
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
    /// Dedicated ePipe and runtime-work instructions do not reach this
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
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Polytime guest raised a core call: id={id:?} args={} site={site:?}",
            args.len(),
        );

        let window = Window { memory };
        match self::linked_call(id, args, window) {
            Some(work_id) => Ok(u64::from(work_id.cast_unsigned())),
            None => self.inner.call(id, args, memory, site),
        }
    }

    #[inline]
    fn supports(&self, id: Id) -> bool {
        #[cfg(feature = "tracing")]
        ::tracing::debug!("Polytime module asks for a core call: {id:?}");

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
            Opcode::RuntimeWorkAbort => { abort(work); Ok(0) }
            Opcode::RuntimeWorkWake => { wake(work); Ok(0) }
            Opcode::RuntimeWorkWakeCurrent => { wake_current(); Ok(0) }
            _ => self.inner.runtime_work(opcode, operand, site),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::LinkedCoreAbi;
    use crate::{consts::CORE_IDS, core_host::CoreAbi};

    /// Every operation in the core inventory is served.
    ///
    /// `time::sleep-raw` sat outside the link table with nothing saying so.
    /// The provider answered `UnsupportedSyscall`, the dispatch turned that
    /// into the trapped status, and the emitted call site drops the status,
    /// so a guest that slept read a stale answer as its eDMA identity and
    /// waited on a handle nothing would ever complete. The run did not fail:
    /// it span in the host's poll loop until something killed it.
    #[test]
    fn every_core_operation_is_served() {
        let abi = LinkedCoreAbi::new();
        for &id in CORE_IDS {
            assert!(
                abi.supports(id),
                "{id:?} is declared in the core inventory but this provider \
                 does not serve it",
            );
        }
    }
}
