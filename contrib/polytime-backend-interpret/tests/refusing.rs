//! Which of its two reasons a refused store answers with.
//!
//! An environment lends a span for reading, for writing, or not at all, and a
//! store that is turned away is turned away for one of two facts: the span is
//! outside what the environment lent, or the environment lends it for reading
//! and not for writing. [`::polytime_core::environment::Environment`] answers
//! a write as an absence, so a caller that reported the absence reported both
//! facts at once and stated as true the half that may be false. A report like
//! that sends a reader looking for a lost base where the base was right and
//! the span was read-only, which is the hour this file is here to refuse.
//!
//! So the reading half is asked where the write was already turned away, and
//! the two reasons become two answers: `PermissionDenied` where the span is
//! readable and not writable, `InvalidInput` where it is neither. Both are
//! asserted here against one environment that lends all three kinds of span,
//! and the writable one is asserted too: a run that refused every store would
//! pass the two refusals and mean nothing.
//!
//! Every body here is shaped by [`ShapeOptions::inert`], which is the policy
//! that decides nothing. The passes this backend shapes with drop a store no
//! load can observe, and every store below is exactly that, so a shaped body
//! would carry no store to refuse and the refusals would be the absence of an
//! instruction rather than an answer about one.

mod fixture;

use ::wasm_direct_core::{
    error::{Error, ErrorKind},
    primitive::BigPrimitive,
};

use ::polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use ::polytime_backend_interpret::{
    Calling, Environment, InterpretBackend, InterpretOptions, Ranged, Reach,
};
use ::polytime_backend_jit::analysis::{Bodies, ShapeOptions};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    machine::Emitter,
};

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, OPERAND_OFFSET,
    STACK_BASE, STACK_BYTES,
};

/// The guest register file every body here runs against.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// The register a body below forms its address in.
const ADDRESS: Register = Register::R1;

/// The register a body below holds the value it stores in.
const VALUE: Register = Register::R2;

/// Where the environment below stops lending for writing.
///
/// A quarter of the way into the window, which leaves a writable span below it
/// and a lent window above it, so an address inside it is refused for what the
/// span is and never for where the window ends.
const READ_ONLY_AT: usize = LINEAR / 4;

/// The address the writable half of this file stores to.
///
/// The bottom of the window, which the environment lends for writing and which
/// no span below marks otherwise.
const WRITABLE_AT: usize = 0;

/// The bytes one store of this file writes.
const WIDTH: usize = 8;

/// The value every store below writes, as one distinct byte per position.
///
/// Every byte differs from every other, so a store that landed byte-reversed,
/// short or shifted answers differently from one that landed whole.
const WRITTEN: i64 = 0x0102_0304_0506_0708;

/// The state one run is handed, and the whole of what it is handed.
///
/// The one thing it has that the other fixtures of this crate do not is a span
/// it lends for reading and refuses for writing, which is the distinction
/// every assertion here is about.
struct Bounded {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
}

impl Default for Bounded {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTERS],
        }
    }
}

impl Bounded {
    /// Answers whether `start..end` meets the span lent for reading alone.
    fn forbidden(start: usize, end: usize) -> bool {
        start < READ_ONLY_AT.saturating_add(WIDTH) && READ_ONLY_AT < end
    }
}

impl Environment for Bounded {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::from_usize(LINEAR),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: u64::from_usize(WIDTH),
                max_access_bytes: MAX_ACCESS_BYTES,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    /// Refuses, because no body here reaches a host operation.
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    /// Lends the window for writing, less the one span it lends for reading.
    ///
    /// The reading half is left to the trait, which lends the whole window,
    /// so the span below is readable and not writable and that is the only
    /// way the two answers can differ at all.
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        let Ranged { at, len } = ranged;
        let start = usize::try_from(at).ok()?;
        let end = start.checked_add(len)?;
        if Self::forbidden(start, end) {
            return None;
        }
        self.linear.get_mut(start..end)
    }
}

/// Answers what one store of [`WRITTEN`] to `at` did, or the refusal it earned.
fn stored(at: u64, lent: &mut Bounded) -> Result<()> {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: ADDRESS,
                file: IntegerFile,
            },
            immediate: i64::try_from(at).unwrap_or_default(),
        }),
    )?;
    Emitter::emit(
        &mut body,
        &OpCode::Xconst64(operands::Xconst64 {
            into: Banked {
                register: VALUE,
                file: IntegerFile,
            },
            immediate: WRITTEN,
        }),
    )?;
    Emitter::emit(
        &mut body,
        &OpCode::XStore64LeO32(operands::XStore64LeO32 {
            value: Banked {
                register: VALUE,
                file: IntegerFile,
            },
            base: Banked {
                register: ADDRESS,
                file: IntegerFile,
            },
            displacement: 0,
        }),
    )?;
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))?;

    let mut guest = Guest::default();
    let record = guest.record("refusing/one", body);
    guest.enter(record);
    let program = guest.build().expect("a guest that will not be written");
    let bodies = Bodies::open(&program).expect("a program opened");
    let entry = bodies.entry().expect("a program with an entry record");
    let policy = InterpretOptions {
        shape: ShapeOptions::inert(),
        ..InterpretOptions::default()
    };

    InterpretBackend::new(policy)
        .perform::<Bounded>(&bodies, Reach::Entered(entry), lent)
        .map(|_ran| ())
}

#[test]
fn a_store_the_environment_lends_for_writing_lands_whole() {
    let mut lent = Bounded::default();
    let at = u64::from_usize(WRITABLE_AT);

    self::stored(at, &mut lent).expect("a store into a span lent for writing");

    let landed = lent
        .linear
        .get(WRITABLE_AT..WRITABLE_AT.saturating_add(WIDTH))
        .expect("a window wider than one store");
    assert_eq!(landed, WRITTEN.to_le_bytes());
}

#[test]
fn a_store_into_a_span_lent_for_reading_answers_that_it_is_not_writable() {
    let mut lent = Bounded::default();
    let at = u64::from_usize(READ_ONLY_AT);

    let Err(refusal) = self::stored(at, &mut lent) else {
        assert!(
            false,
            "a store into a span lent for reading alone is refused"
        );
        return;
    };

    assert_eq!(
        *refusal.kind(),
        ErrorKind::PermissionDenied,
        "a span this environment lends for reading and not for writing is \
         refused for what it is, and not as an address outside the window: \
         {refusal}",
    );
}

#[test]
fn a_store_past_the_window_answers_that_it_is_outside_what_was_lent() {
    let mut lent = Bounded::default();
    let at = u64::from_usize(LINEAR.saturating_add(WIDTH));

    let Err(refusal) = self::stored(at, &mut lent) else {
        assert!(false, "a store past the lent window is refused");
        return;
    };

    assert_eq!(
        *refusal.kind(),
        ErrorKind::InvalidInput,
        "an address the environment lends nothing at is refused as the \
         address it is: {refusal}",
    );
}

#[test]
fn the_two_reasons_a_store_is_refused_answer_differently() {
    let mut inside = Bounded::default();
    let mut beyond = Bounded::default();

    let Err(readable) =
        self::stored(u64::from_usize(READ_ONLY_AT), &mut inside)
    else {
        assert!(false, "a store into a span lent for reading is refused");
        return;
    };
    let Err(unlent) = self::stored(
        u64::from_usize(LINEAR.saturating_add(WIDTH)),
        &mut beyond,
    ) else {
        assert!(false, "a store past the lent window is refused");
        return;
    };

    assert_ne!(
        *readable.kind(),
        *unlent.kind(),
        "two reasons folded into one answer are two facts a reader cannot \
         tell apart: {readable} against {unlent}",
    );
}
