use polyasm::HintKind;

/// A source-derived hint ready for bytecode emission.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoweredHint {
    pub(crate) end: u32,
    pub(crate) kind: HintKind,
    pub(crate) start: u32,
    pub(crate) value: u64,
}

impl LoweredHint {
    /// Creates a predictable branch hint for one branch instruction.
    #[inline]
    pub(crate) const fn compiler(
        instruction: u32,
        prediction: BranchPrediction,
    ) -> Option<Self> {
        let Some(end) = instruction.checked_add(1) else {
            return None;
        };
        Some(Self {
            end,
            kind: HintKind::Compiler,
            start: instruction,
            value: prediction as u64,
        })
    }

    /// Creates a finite static execution-bound hint.
    #[inline]
    pub(crate) const fn machine(
        start: u32,
        end: u32,
        bound: u64,
    ) -> Option<Self> {
        if start >= end || bound == 0 {
            return None;
        }
        Some(Self {
            end,
            kind: HintKind::Machine,
            start,
            value: bound,
        })
    }

    /// Creates a function-wide telemetry overlay key.
    #[inline]
    pub(crate) fn runtime(end: u32, name: &str) -> Option<Self> {
        if end == 0 {
            return None;
        }
        Some(Self {
            end,
            kind: HintKind::Runtime,
            start: 0,
            value: runtime_key(name),
        })
    }
}

/// A branch direction justified by source control-flow structure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u64)]
pub(crate) enum BranchPrediction {
    False = 0,
    True = 1,
}

/// Derives a stable, transport-independent telemetry key.
fn runtime_key(name: &str) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    const NAMESPACE: &[u8] = b"polyasm.runtime\0";

    let mut key = FNV_OFFSET;
    for byte in NAMESPACE.iter().chain(name.as_bytes()) {
        key ^= u64::from(*byte);
        key = key.wrapping_mul(FNV_PRIME);
    }
    if key == 0 { 1 } else { key }
}

#[cfg(test)]
mod tests {
    use polyasm::HintKind;

    use crate::hint::{BranchPrediction, LoweredHint, runtime_key};

    #[test]
    fn invalid_machine_ranges_fail_closed() {
        assert!(LoweredHint::machine(1, 1, 1).is_none());
        assert!(LoweredHint::machine(0, 1, 0).is_none());
        assert_eq!(
            LoweredHint::machine(2, 5, 7).unwrap().kind,
            HintKind::Machine
        );
    }

    #[test]
    fn compiler_hint_covers_only_its_branch() {
        let hint = LoweredHint::compiler(3, BranchPrediction::True).unwrap();
        assert_eq!((hint.start, hint.end, hint.value), (3, 4, 1));
        assert!(
            LoweredHint::compiler(u32::MAX, BranchPrediction::False).is_none()
        );
    }

    #[test]
    fn runtime_keys_are_stable_namespaced_and_nonzero() {
        assert_eq!(runtime_key("run"), runtime_key("run"));
        assert_ne!(runtime_key("run"), runtime_key("other"));
        assert_ne!(runtime_key("run"), 0);
    }
}
