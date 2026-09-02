/// Deterministic execution limits for untrusted PolyASM bytecode.
///
/// Each ceiling is an `Option` and absence is `None`. A maximum standing for
/// "no limit" fails three ways, and a budget is where all three bite: the
/// distinction vanishes wherever the maximum can genuinely occur, an unchecked
/// path treats the sentinel as a real ceiling, and one subtraction turns a live
/// budget into "unlimited" or the reverse. A guard that stops firing because an
/// arithmetic operation wrapped is precisely the failure the guard exists to
/// prevent, so the type refuses to spell it.
///
/// That is also why there is no `metered` flag beside `fuel`. A boolean saying
/// whether the value next to it counts is the same mistake wearing a different
/// hat -- two fields that can disagree, where one that cannot say it already.
/// `None` is unmetered and `Some` is a budget, and nothing has to be kept in
/// step.
///
/// The fields are unconditional because a budget is a run-time property of one
/// invocation, not a build-time one: a lane reads them and charges or does not
/// charge accordingly, so an engine turns metering off by supplying `None`
/// rather than by being compiled without it. What the `guard-fuel` and
/// `guard-call-depth` features decide is narrower -- whether the *compiled*
/// lane emits the counters that honour these numbers -- and that is a question
/// about one lane's code generation, not about whether a caller may state a
/// budget.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The call depth one invocation may reach in frames, or `None` for no
    /// ceiling.
    ///
    /// `None` rather than a maximum because a guest that genuinely recurses
    /// four thousand million frames deep is not a guest anyone runs, but a
    /// depth *counter* that reaches the sentinel is one wrapping subtraction
    /// away from claiming there is no ceiling at all.
    pub call_depth: Option<u32>,

    /// The instructions one invocation may retire, or `None` to spend no
    /// budget at all.
    ///
    /// A lane that meters decrements this and hands the remainder back, so the
    /// same `Some` travels through an instance rather than being handed in
    /// fresh per call -- fuel is spent, and a budget refilled on every call
    /// could never be exhausted.
    pub fuel: Option<u64>,
}

impl Limits {
    /// Returns limits that spend an exact instruction budget under an exact
    /// call-depth ceiling.
    #[inline]
    pub const fn metered(call_depth: u32, fuel: u64) -> Self {
        Self {
            call_depth: Some(call_depth),
            fuel: Some(fuel),
        }
    }

    /// Returns limits with no ceiling of either kind.
    ///
    /// Takes no argument, unlike the metered form: "unmetered with a call
    /// depth" is a mixture a caller states by naming the fields, and giving it
    /// a constructor would suggest the two ceilings are one decision.
    #[inline]
    pub const fn unmetered() -> Self {
        Self {
            call_depth: None,
            fuel: None,
        }
    }
}

impl Default for Limits {
    /// A budget rather than no budget, because the default is what an
    /// embedder gets when it has not thought about untrusted bytecode, and the
    /// safe answer there is a ceiling it can raise rather than none it must
    /// remember to impose.
    #[inline]
    fn default() -> Self {
        Self::metered(64, 10_000_000)
    }
}
