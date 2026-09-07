//! Structural judge for a compiler-emitted PolyASM evidence guest.
//!
//! A target build succeeding proves that its requested bounds were selected.
//! This judge independently decodes the resulting container and proves those
//! selections survived as function, closure, and statement metadata.  It is a
//! host-only binary because reading an artifact path is its entire dependency
//! on `std`; the guest library remains freestanding.

use ::std::{env, fs, process::ExitCode};

use ::polyasm::{ALWAYS_CAPABILITY_MASK, AlwaysScopeKind};

/// One stable failure status for each boundary the validation script names.
#[derive(Copy, Clone)]
enum Refusal {
    Arguments,
    Read,
    Decode,
    Entry,
    Universal,
    Closure,
    Statement,
    Negative,
}

impl Refusal {
    /// Converts this refusal into the process protocol the shell consumes.
    fn exit(self) -> ExitCode {
        let status = match self {
            Self::Arguments => 2,
            Self::Read => 3,
            Self::Decode => 4,
            Self::Entry => 5,
            Self::Universal => 6,
            Self::Closure => 7,
            Self::Statement => 8,
            Self::Negative => 9,
        };
        ExitCode::from(status)
    }
}

/// Decodes and judges exactly one artifact path.
fn validate() -> Result<(), Refusal> {
    let mut arguments = env::args_os().skip(1);
    let artifact = arguments.next().ok_or(Refusal::Arguments)?;
    if arguments.next().is_some() {
        return Err(Refusal::Arguments);
    }

    let bytes = fs::read(artifact).map_err(|_| Refusal::Read)?;
    let module = ::polyasm::decode(&bytes).map_err(|_| Refusal::Decode)?;
    let entry = module.entry.ok_or(Refusal::Entry)?;
    if usize::try_from(entry)
        .ok()
        .is_none_or(|entry| entry >= module.functions.len())
    {
        return Err(Refusal::Entry);
    }

    let universal = module
        .functions
        .iter()
        .find(|function| function.name().contains("universal"))
        .ok_or(Refusal::Universal)?;
    if !universal.always_scopes().iter().any(|scope| {
        scope.kind == AlwaysScopeKind::Function
            && scope.block.is_none()
            && scope.instruction.is_none()
            && scope.capabilities == ALWAYS_CAPABILITY_MASK
    }) {
        return Err(Refusal::Universal);
    }

    if !module.functions.iter().any(|function| {
        function.always_scopes().iter().any(|scope| {
            scope.kind == AlwaysScopeKind::Closure
                && scope.block.is_none()
                && scope.instruction.is_none()
        })
    }) {
        return Err(Refusal::Closure);
    }
    if !module.functions.iter().any(|function| {
        function.always_scopes().iter().any(|scope| {
            matches!(
                scope.kind,
                AlwaysScopeKind::Statement | AlwaysScopeKind::StatementRange
            )
        })
    }) {
        return Err(Refusal::Statement);
    }
    if !module.functions.iter().any(|function| {
        function.always_scopes().iter().any(|scope| {
            scope.block.is_none()
                && scope.instruction.is_none()
                && scope.capabilities != ALWAYS_CAPABILITY_MASK
        })
    }) {
        return Err(Refusal::Negative);
    }
    Ok(())
}

fn main() -> ExitCode {
    match validate() {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => refusal.exit(),
    }
}
