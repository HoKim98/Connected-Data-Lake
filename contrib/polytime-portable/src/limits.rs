/// Deterministic execution limits for untrusted PolyASM bytecode.
///
/// The fields are unconditional because a budget is a run-time property of
/// one invocation, not a build-time one: the switch loop reads
/// [`Limits::metered`] on every instruction and charges or does not charge
/// accordingly, so an engine turns metering off with the flag rather than by
/// being compiled without it. What the `guard-fuel` and `guard-call-depth`
/// features decide is narrower -- whether the *compiled* lane emits the
/// counters that honour these numbers -- and that is a question about one
/// lane's code generation, not about whether a caller may state a budget.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The call depth one invocation may reach, in frames.
    pub call_depth: u32,
    /// The instructions one invocation may retire.
    pub fuel: u64,
    /// Whether `fuel` is spent at all.
    ///
    /// Carried rather than derived from `fuel`: an unmetered guest and one
    /// given an enormous budget are different requests, and only the flag
    /// tells them apart once a single instruction has retired.
    pub metered: bool,
}

impl Limits {
    /// Returns limits that spend an exact instruction budget.
    #[inline]
    pub const fn metered(call_depth: u32, fuel: u64) -> Self {
        Self {
            call_depth,
            fuel,
            metered: true,
        }
    }

    /// Returns limits that spend no instruction budget at all.
    ///
    /// `fuel` is left at the sentinel so a lane that reports the remainder
    /// hands back exactly what it was given.
    #[inline]
    pub const fn unmetered(call_depth: u32) -> Self {
        Self {
            call_depth,
            fuel: u64::MAX,
            metered: false,
        }
    }
}

impl Default for Limits {
    #[inline]
    fn default() -> Self {
        Self::metered(64, 10_000_000)
    }
}
