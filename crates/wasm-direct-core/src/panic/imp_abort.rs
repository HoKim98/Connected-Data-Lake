use core::{
    fmt::{self, Write as _},
    panic::PanicInfo,
};

use crate::primitive::Primitive;

#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86_64"
    )
))]
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() {}

/// Bytes of one panic record kept in guest memory.
const PANIC_RECORD_BYTES: usize =
    PANIC_RECORD_BYTES_RAW.try_to_usize().unwrap();
const PANIC_RECORD_BYTES_RAW: u32 = 512;

/// The message and source location of the panic that aborted this guest.
///
/// A guest abort reaches its host as a bare trap naming a function index and a
/// program counter, and nothing else: the message and the location that name
/// the fault live in `PanicInfo` alone and are gone the moment the handler
/// returns. They are recorded here, in the fixed guest allocation the host
/// still owns after the abort, and not written to a sink: every sink a guest
/// can reach is a host call the eDMA may complete asynchronously, and a panic
/// handler cannot await one (`block_on` spins on a child work only the host can
/// drive), so writing would replace the panic with a trap on the write.
///
/// The record is fixed-size and written without allocating, so it survives the
/// panic an exhausted heap raises, which is the panic most worth reading.
#[unsafe(no_mangle)]
pub static mut __polyasm_panic_record: PanicRecord = PanicRecord {
    len: 0,
    message: [0; PANIC_RECORD_BYTES],
};

/// One truncating panic record.
#[repr(C)]
pub struct PanicRecord {
    /// Bytes of `message` that are written.
    pub len: u32,
    /// The formatted `panicked at <file>:<line>:<column>: <message>` text.
    pub message: [u8; PANIC_RECORD_BYTES],
}

impl fmt::Write for PanicRecord {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let start = self.len.to_usize_or_max();
        let count = s.len();
        let taken = count.min(PANIC_RECORD_BYTES - start);
        self.message[start..start + taken]
            .copy_from_slice(&s.as_bytes()[..taken]);
        // SAFETY: The record is `PANIC_RECORD_BYTES` long and `taken` is
        // clamped to what remains of it, so the sum is a length that record
        // names and its width holds.
        self.len = unsafe { (start + taken).to_u32_unchecked() };
        // A full record is complete, not failed: the prefix that fits
        // names the file, the line and the column.
        Ok(())
    }
}

/// Whether a panic stands under recording.
///
/// A panic raised while recording one re-enters this handler, so the second
/// entry aborts immediately instead of recursing.
static mut IS_RECORDING: bool = false;

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let recording = &raw mut IS_RECORDING;
    let slot = &raw mut __polyasm_panic_record;
    // SAFETY: a panic handler diverges, so both statics are only ever reached
    // on the way to `abort` in one execution context. Each is taken as a raw
    // pointer first, so no reference to either outlives the block below.
    unsafe {
        if !*recording {
            *recording = true;
            let record = &mut *slot;
            record.len = 0;
            let _ = write!(record, "{info}");
        }
    }
    crate::intrinsics::abort()
}
