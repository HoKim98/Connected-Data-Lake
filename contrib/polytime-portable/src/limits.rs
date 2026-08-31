/// Deterministic execution limits for untrusted PolyASM bytecode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    #[cfg(feature = "guard-call-depth")]
    pub call_depth: u32,
    #[cfg(feature = "guard-fuel")]
    pub fuel: u64,
    #[cfg(feature = "guard-fuel")]
    pub metered: bool,
}

impl Limits {
    /// Returns limits that spend an exact instruction budget.
    #[inline]
    pub const fn metered(call_depth: u32, fuel: u64) -> Self {
        let _ = (call_depth, fuel);
        Self {
            #[cfg(feature = "guard-call-depth")]
            call_depth,
            #[cfg(feature = "guard-fuel")]
            fuel,
            #[cfg(feature = "guard-fuel")]
            metered: true,
        }
    }

    /// Returns limits that spend no instruction budget at all.
    ///
    /// `fuel` is left at the sentinel so a lane that reports the remainder
    /// hands back exactly what it was given.
    #[inline]
    pub const fn unmetered(call_depth: u32) -> Self {
        let _ = call_depth;
        Self {
            #[cfg(feature = "guard-call-depth")]
            call_depth,
            #[cfg(feature = "guard-fuel")]
            fuel: u64::MAX,
            #[cfg(feature = "guard-fuel")]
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
