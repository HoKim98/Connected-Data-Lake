// SPDX-License-Identifier: GPL-2.0
//! The recording of one function's traffic: every host transfer's bytes and
//! every PE request, in the order the function served them.
//!
//! A recorder arms a function by writing `arm <bytes>` to the management
//! device's `capture` file; from then on each completed host-to-device and
//! device-to-host scatter transfer appends one record carrying the device
//! address, the length and the bytes, and each PE request appends one record
//! carrying the request words, until the armed bytes run out. Reading the
//! `capture` file answers the records from its offset; `disarm` frees them.
//! The goal-2 binder reads the official port buffers of a served stage from
//! these records.
//!
//! One record is a 48-byte little-endian header, `RCAP`, header bytes,
//! sequence, nanoseconds, kind (0 transfer, 1 PE request), direction (0 to
//! the device, 1 to the host), device address, length and payload bytes,
//! followed by the payload.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::consts::capture::{HEADER, INVALID, MAGIC, NO_MEMORY};

unsafe extern "C" {
    fn furiosa_capture_alloc(bytes: usize) -> *mut c_void;
    fn furiosa_capture_free(buffer: *mut c_void);
    fn ktime_get_mono_fast_ns() -> u64;
}

/// One function's recording.
struct Capture {
    lock: AtomicBool,
    armed: AtomicBool,
    state: UnsafeCell<State>,
}

struct State {
    buffer: *mut u8,
    capacity: usize,
    length: usize,
    dropped: u64,
}

// SAFETY: `state` is read and written only while `lock` is held.
unsafe impl Sync for Capture {}

impl Capture {
    fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            armed: AtomicBool::new(false),
            state: UnsafeCell::new(State {
                buffer: ptr::null_mut(),
                capacity: 0,
                length: 0,
                dropped: 0,
            }),
        }
    }

    fn with<T>(&self, work: impl FnOnce(&mut State) -> T) -> T {
        while self
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: `lock` admits one holder at a time.
        let answer = work(unsafe { &mut *self.state.get() });
        self.lock.store(false, Ordering::Release);
        answer
    }
}

static CAPTURES: crate::table::Table<Capture> =
    crate::table::Table::new(Capture::new);
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Whether `chip` records now; one load on every transfer.
pub(crate) fn armed(chip: u32) -> bool {
    CAPTURES
        .get(chip)
        .is_some_and(|capture| capture.armed.load(Ordering::Acquire))
}

/// Appends one record whose payload `fill` writes into the slice it is
/// given, at most `length` bytes; a record past the armed bytes is counted
/// as dropped.
pub(crate) fn record(
    chip: u32,
    kind: u32,
    direction: u32,
    device: u64,
    length: u64,
    fill: impl FnOnce(&mut [u8]) -> Result<(), i32>,
) {
    let Some(capture) = CAPTURES.get(chip) else {
        return;
    };
    if !capture.armed.load(Ordering::Acquire) {
        return;
    }
    let Ok(payload) = usize::try_from(length) else {
        return;
    };
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    // SAFETY: the symbol takes and answers plain integers.
    let now = unsafe { ktime_get_mono_fast_ns() };
    capture.with(|state| {
        let Some(end) = state
            .length
            .checked_add(HEADER)
            .and_then(|end| end.checked_add(payload))
        else {
            return;
        };
        if state.buffer.is_null() || end > state.capacity {
            state.dropped += 1;
            return;
        }
        // SAFETY: `buffer` spans `capacity` bytes this record lies inside.
        let place = unsafe {
            core::slice::from_raw_parts_mut(
                state.buffer.add(state.length),
                HEADER + payload,
            )
        };
        let (header, body) = place.split_at_mut(HEADER);
        if fill(body).is_err() {
            state.dropped += 1;
            return;
        }
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            header[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        put(&MAGIC.to_le_bytes());
        put(&(HEADER as u32).to_le_bytes());
        put(&sequence.to_le_bytes());
        put(&now.to_le_bytes());
        put(&kind.to_le_bytes());
        put(&direction.to_le_bytes());
        put(&device.to_le_bytes());
        put(&length.to_le_bytes());
        state.length = end;
    });
}

/// Arms `chip` with `bytes` of record space, replacing any earlier records.
pub(crate) fn arm(chip: u32, bytes: usize) -> Result<(), i32> {
    if bytes < HEADER {
        return Err(INVALID);
    }
    let capture = CAPTURES.ensure(chip)?;
    disarm(chip);
    // SAFETY: the helper answers `bytes` zeroed bytes or null.
    let buffer = unsafe { furiosa_capture_alloc(bytes) }.cast::<u8>();
    if buffer.is_null() {
        return Err(NO_MEMORY);
    }
    capture.with(|state| {
        *state = State {
            buffer,
            capacity: bytes,
            length: 0,
            dropped: 0,
        };
    });
    capture.armed.store(true, Ordering::Release);
    Ok(())
}

/// Stops recording on `chip` and frees its records.
pub(crate) fn disarm(chip: u32) {
    let Some(capture) = CAPTURES.get(chip) else {
        return;
    };
    capture.armed.store(false, Ordering::Release);
    let (buffer, dropped) = capture.with(|state| {
        let taken = (state.buffer, state.dropped);
        *state = State {
            buffer: ptr::null_mut(),
            capacity: 0,
            length: 0,
            dropped: 0,
        };
        taken
    });
    if dropped != 0 {
        kernel::pr_info!(
            "capture: npu{chip} dropped {dropped} records past its armed bytes\n"
        );
    }
    if !buffer.is_null() {
        // A record in flight holds the lock until it lands; the swap above
        // took the buffer under it.
        // SAFETY: the buffer came from `furiosa_capture_alloc`.
        unsafe { furiosa_capture_free(buffer.cast()) };
    }
}

/// Copies records from `offset` into `target` and answers the bytes copied.
pub(crate) fn read(chip: u32, offset: usize, target: &mut [u8]) -> usize {
    let Some(capture) = CAPTURES.get(chip) else {
        return 0;
    };
    capture.with(|state| {
        if state.buffer.is_null() || offset >= state.length {
            return 0;
        }
        let count = (state.length - offset).min(target.len());
        // SAFETY: `offset + count` lies inside the recorded bytes.
        unsafe {
            ptr::copy_nonoverlapping(
                state.buffer.add(offset),
                target.as_mut_ptr(),
                count,
            )
        };
        count
    })
}

/// Carries one request a recorder wrote to the `capture` file:
/// `arm <bytes>` or `disarm`.
pub(crate) fn command(chip: u32, written: &[u8]) -> Result<(), i32> {
    let mut words = written
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|word| !word.is_empty());
    match words.next() {
        Some(b"arm") => {
            let digits = words.next().ok_or(INVALID)?;
            let mut bytes = 0usize;
            for digit in digits {
                if !digit.is_ascii_digit() {
                    return Err(INVALID);
                }
                bytes = bytes
                    .checked_mul(10)
                    .and_then(|value| {
                        value.checked_add(usize::from(digit - b'0'))
                    })
                    .ok_or(INVALID)?;
            }
            arm(chip, bytes)
        }
        Some(b"disarm") => {
            disarm(chip);
            Ok(())
        }
        _ => Err(INVALID),
    }
}

/// Frees every recording at module unload.
pub(crate) fn release() {
    CAPTURES.each(|chip, _| disarm(chip));
    // SAFETY: every function left and every transfer completed before the
    // module root calls this.
    unsafe { CAPTURES.release() };
}
