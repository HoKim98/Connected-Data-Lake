/// Deterministic execution limits for untrusted PolyASM bytecode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum nested function-call depth.
    pub call_depth: u32,
    /// Maximum instructions executed by one invocation.
    pub fuel: u64,
}

impl Default for Limits {
    #[inline]
    fn default() -> Self {
        Self {
            call_depth: 64,
            fuel: 10_000_000,
        }
    }
}
