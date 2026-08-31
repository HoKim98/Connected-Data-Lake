/// Deterministic execution limits for untrusted PolyASM bytecode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum nested function-call depth.
    pub call_depth: u32,
    /// Maximum instructions executed by one invocation.
    pub fuel: u64,
    /// Whether a lane spends `fuel` at all.
    ///
    /// The engine this runtime is measured against turns its own fuel off
    /// with a boolean -- `Config::consume_fuel(false)` -- and not by handing
    /// it a number too large to reach. A lane that inferred the answer from
    /// the number instead loses it the moment a caller threads its remainder
    /// onward: a domain call that passes `fuel - k` looks metered however the
    /// caller configured it, and every instruction of the guest then pays a
    /// load, a compare, a branch and a store that the other engine never
    /// pays. The engine says so here, and every lane below reads the flag
    /// rather than the value.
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
