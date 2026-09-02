use ::polytime_core::portable::error::{Error, ErrorKind, Result};

/// The lane a portable artifact retires its linked instructions on.
///
/// A guest that quietly drops from a compiled lane to an interpreted one
/// reports the interpreter's time under the compiled lane's name, so the lane
/// is named rather than inferred. Selecting a lane this build did not compile
/// is an error, never a substitution.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PortableLane {
    /// The `portable/machine` switch loop, compiled by `interpreter`.
    Interpreter,
    /// The `portable/native` Cranelift lane, compiled by `jit`.
    Native,
}

impl Default for PortableLane {
    /// Returns the lane an artifact retires on when no caller names one.
    ///
    /// The default follows what the build compiled rather than a fixed
    /// preference: naming a lane this build left out would refuse every
    /// artifact whose caller never set one. The switch loop wins when both
    /// are present, so adding the Cranelift lane to a build does not silently
    /// move existing callers onto it.
    #[inline]
    fn default() -> Self {
        if cfg!(all(
            feature = "runtime-interpreter",
            not(feature = "runtime-jit")
        )) {
            Self::Interpreter
        } else {
            Self::Native
        }
    }
}

impl PortableLane {
    /// Returns whether this build emitted the lane's machine code.
    #[inline]
    pub const fn is_compiled(self) -> bool {
        match self {
            Self::Interpreter => {
                cfg!(all(
                    feature = "runtime-interpreter",
                    not(feature = "runtime-jit")
                ))
            }
            Self::Native => cfg!(feature = "runtime-jit"),
        }
    }

    /// Returns this lane, or the reason a caller may not select it.
    ///
    /// The error is deliberate: a lane the build left out is a build the
    /// caller has to change, and answering it with the other lane would make
    /// every later measurement name an engine that never ran.
    #[inline]
    pub const fn compiled(self) -> Result<Self> {
        if self.is_compiled() {
            Ok(self)
        } else {
            Err(Error::new(ErrorKind::LaneUnavailable, u32::MAX, u32::MAX))
        }
    }
}
