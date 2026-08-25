use crate::error::{Error, ErrorKind, Result};

use crate::performance::feriver::{
    FeriverErrorRate, FeriverProgram, FunctionalIss, RV32_STATE_WORDS,
    RtlMachine, Rv32State,
};

/// Maximum mismatch records retained without allocating or reconstructing.
pub const CHECKPOINT_CAPACITY: usize = 64;

const MAX_RETIRED_INSTRUCTIONS: u64 = 1_000_000;

/// Whether co-verification stops or repairs the DUT checkpoint and continues.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MismatchPolicy {
    FailFast,
    FailThrough,
}

/// First architectural word that differs at an instruction boundary.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Rv32Difference {
    ProgramCounter,
    Register(u8),
}

/// One bounded instruction-level ISS/RTL mismatch checkpoint.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rv32Checkpoint {
    difference: Rv32Difference,
    expected: Rv32State,
    instruction: u64,
    instruction_word: u32,
    observed: Rv32State,
}

impl Rv32Checkpoint {
    const EMPTY: Self = Self {
        difference: Rv32Difference::ProgramCounter,
        expected: Rv32State::ZERO,
        instruction: 0,
        instruction_word: 0,
        observed: Rv32State::ZERO,
    };

    /// Returns the first differing architectural location.
    #[inline]
    pub const fn difference(&self) -> Rv32Difference {
        self.difference
    }

    /// Returns the function-accurate ISS state.
    #[inline]
    pub const fn expected(&self) -> &Rv32State {
        &self.expected
    }

    /// Returns the zero-based retired instruction index.
    #[inline]
    pub const fn instruction(&self) -> u64 {
        self.instruction
    }

    /// Returns the raw RV32I instruction executed by both models.
    #[inline]
    pub const fn instruction_word(&self) -> u32 {
        self.instruction_word
    }

    /// Returns the RTL state observed by the lockstep arbiter.
    #[inline]
    pub const fn observed(&self) -> &Rv32State {
        &self.observed
    }
}

/// Summary of one actual dual-model RV32I verification pass.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rv32Verification {
    compared_state_words: u64,
    complete: bool,
    dropped_checkpoints: u64,
    first_mismatch: Option<u64>,
    iss_instructions: u64,
    mismatches: u64,
    recorded_checkpoints: usize,
    rtl_cycles: u64,
    rtl_instructions: u64,
}

impl Rv32Verification {
    /// Returns 33 times the number of instruction boundaries visited.
    #[inline]
    pub const fn compared_state_words(self) -> u64 {
        self.compared_state_words
    }

    /// Returns whether both models reached the workload halt instruction.
    #[inline]
    pub const fn is_complete(self) -> bool {
        self.complete
    }

    /// Returns mismatch records omitted after the fixed trace filled.
    #[inline]
    pub const fn dropped_checkpoints(self) -> u64 {
        self.dropped_checkpoints
    }

    /// Returns the first mismatching retired instruction, when present.
    #[inline]
    pub const fn first_mismatch(self) -> Option<u64> {
        self.first_mismatch
    }

    /// Returns instructions retired by the function-accurate ISS.
    #[inline]
    pub const fn iss_instructions(self) -> u64 {
        self.iss_instructions
    }

    /// Returns all mismatches, including records beyond fixed capacity.
    #[inline]
    pub const fn mismatches(self) -> u64 {
        self.mismatches
    }

    /// Returns mismatch checkpoints retained in fixed storage.
    #[inline]
    pub const fn recorded_checkpoints(self) -> usize {
        self.recorded_checkpoints
    }

    /// Returns explicit RTL fetch/decode/execute/memory/writeback cycles.
    #[inline]
    pub const fn rtl_cycles(self) -> u64 {
        self.rtl_cycles
    }

    /// Returns instructions retired by the RTL state machine.
    #[inline]
    pub const fn rtl_instructions(self) -> u64 {
        self.rtl_instructions
    }

    /// Returns dual-model instructions eligible for the MIPS numerator.
    #[inline]
    pub const fn verified_instructions(self) -> u64 {
        if self.iss_instructions == self.rtl_instructions {
            self.iss_instructions
        } else {
            0
        }
    }
}

/// Fixed-storage lockstep arbiter over independent ISS and RTL models.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualModelVerifier<'program> {
    checkpoints: [Rv32Checkpoint; CHECKPOINT_CAPACITY],
    checkpoint_len: usize,
    dropped_checkpoints: u64,
    error_rate: FeriverErrorRate,
    iss: FunctionalIss,
    program: &'program FeriverProgram,
    rtl: RtlMachine,
}

impl<'program> DualModelVerifier<'program> {
    /// Creates two independent models over the same immutable RV32I image.
    pub fn new(
        program: &'program FeriverProgram,
        error_rate: FeriverErrorRate,
    ) -> Self {
        Self {
            checkpoints: [Rv32Checkpoint::EMPTY; CHECKPOINT_CAPACITY],
            checkpoint_len: 0,
            dropped_checkpoints: 0,
            error_rate,
            iss: FunctionalIss::new(program),
            program,
            rtl: RtlMachine::new(program),
        }
    }

    /// Returns retained mismatch records without copying them.
    #[inline]
    pub fn checkpoints(&self) -> &[Rv32Checkpoint] {
        &self.checkpoints[..self.checkpoint_len]
    }

    /// Returns whether both independent memories contain the expected result.
    pub fn outputs_valid(&self) -> bool {
        self.program.validates(self.iss.memory())
            && self.program.validates(self.rtl.memory())
            && self.iss.memory() == self.rtl.memory()
    }

    /// Restores both models and the bounded trace without allocating.
    pub fn reset(&mut self) {
        self.iss = FunctionalIss::new(self.program);
        self.rtl = RtlMachine::new(self.program);
        self.checkpoint_len = 0;
        self.dropped_checkpoints = 0;
    }

    /// Co-executes and compares 32 GPRs plus PC after every retirement.
    pub fn verify(
        &mut self,
        policy: MismatchPolicy,
    ) -> Result<Rv32Verification> {
        let mut compared_state_words = 0_u64;
        let mut first_mismatch = None;
        let mut mismatches = 0_u64;
        while !self.iss.halted() {
            if self.iss.retired() >= MAX_RETIRED_INSTRUCTIONS {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
            let expected_word = self.iss.step(self.program)?;
            let observed_word = self.rtl.retire(self.program)?;
            if expected_word != observed_word {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
            let retired = self.iss.retired();
            if self.error_rate.injects(retired) {
                self.rtl.inject_monitor_fault();
            }
            compared_state_words = compared_state_words
                .checked_add(RV32_STATE_WORDS as u64)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            let expected = self.iss.state();
            let observed = self.rtl.state();
            if let Some(difference) = compare(expected, observed) {
                mismatches = mismatches
                    .checked_add(1)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                first_mismatch.get_or_insert(retired - 1);
                self.record(Rv32Checkpoint {
                    difference,
                    expected,
                    instruction: retired - 1,
                    instruction_word: expected_word,
                    observed,
                })?;
                if policy == MismatchPolicy::FailFast {
                    return Ok(self.summary(
                        compared_state_words,
                        false,
                        first_mismatch,
                        mismatches,
                    ));
                }
                self.rtl.synchronize(expected);
            }
        }
        if !self.rtl.halted()
            || self.iss.retired() != self.rtl.retired()
            || self.iss.state() != self.rtl.state()
        {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
        Ok(
            self.summary(
                compared_state_words,
                true,
                first_mismatch,
                mismatches,
            ),
        )
    }

    fn record(&mut self, checkpoint: Rv32Checkpoint) -> Result<()> {
        if let Some(slot) = self.checkpoints.get_mut(self.checkpoint_len) {
            *slot = checkpoint;
            self.checkpoint_len += 1;
        } else {
            self.dropped_checkpoints = self
                .dropped_checkpoints
                .checked_add(1)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Ok(())
    }

    fn summary(
        &self,
        compared_state_words: u64,
        complete: bool,
        first_mismatch: Option<u64>,
        mismatches: u64,
    ) -> Rv32Verification {
        Rv32Verification {
            compared_state_words,
            complete,
            dropped_checkpoints: self.dropped_checkpoints,
            first_mismatch,
            iss_instructions: self.iss.retired(),
            mismatches,
            recorded_checkpoints: self.checkpoint_len,
            rtl_cycles: self.rtl.cycles(),
            rtl_instructions: self.rtl.retired(),
        }
    }
}

fn compare(expected: Rv32State, observed: Rv32State) -> Option<Rv32Difference> {
    let mut difference = None;
    for register in 0..super::RV32_REGISTER_COUNT {
        if expected.registers()[register] != observed.registers()[register]
            && difference.is_none()
        {
            difference = Some(Rv32Difference::Register(register as u8));
        }
    }
    if expected.pc() != observed.pc() && difference.is_none() {
        difference = Some(Rv32Difference::ProgramCounter);
    }
    difference
}

#[cfg(test)]
mod tests {
    use crate::performance::feriver::verify::{
        CHECKPOINT_CAPACITY, DualModelVerifier, MismatchPolicy, compare,
    };
    use crate::performance::{
        FERIVER_SCENARIOS, FeriverErrorRate, FeriverWorkload, RV32_STATE_WORDS,
        Rv32Difference,
    };

    #[test]
    fn independent_models_complete_real_workloads() {
        for workload in [
            FeriverWorkload::Ssort,
            FeriverWorkload::Qsort,
            FeriverWorkload::Md5,
        ] {
            let program = workload.program();
            let mut verifier =
                DualModelVerifier::new(&program, FeriverErrorRate::None);
            let result = verifier.verify(MismatchPolicy::FailThrough).unwrap();
            assert!(result.is_complete(), "{}", workload.name());
            assert!(verifier.outputs_valid(), "{}", workload.name());
            assert_eq!(result.mismatches(), 0);
            assert_eq!(result.iss_instructions(), result.rtl_instructions());
            assert_eq!(
                result.compared_state_words(),
                result.verified_instructions() * RV32_STATE_WORDS as u64,
            );
            assert!(result.rtl_cycles() >= result.rtl_instructions() * 4);
        }
    }

    #[test]
    fn paper_five_instruction_example_detects_the_fourth_and_recovers() {
        let program = FeriverWorkload::Qsort.program();
        let mut verifier =
            DualModelVerifier::new(&program, FeriverErrorRate::None);
        let mut mismatch = None;

        for retired in 1..=5 {
            let expected_word = verifier.iss.step(&program).unwrap();
            let observed_word = verifier.rtl.retire(&program).unwrap();
            assert_eq!(observed_word, expected_word);
            if retired == 4 {
                verifier.rtl.inject_monitor_fault();
            }
            let difference =
                compare(verifier.iss.state(), verifier.rtl.state());
            if let Some(difference) = difference {
                assert_eq!(retired, 4);
                assert_eq!(difference, Rv32Difference::Register(31));
                assert_eq!(mismatch, None);
                mismatch = Some(retired);
                verifier.rtl.synchronize(verifier.iss.state());
            }
        }

        assert_eq!(mismatch, Some(4));
        assert_eq!(verifier.iss.retired(), 5);
        assert_eq!(verifier.rtl.retired(), 5);
        assert_eq!(verifier.iss.state(), verifier.rtl.state());
    }

    #[test]
    fn fail_through_covers_all_twelve_cells_with_bounded_records() {
        for (workload, error_rate) in FERIVER_SCENARIOS {
            let program = workload.program();
            let mut verifier = DualModelVerifier::new(&program, error_rate);
            let result = verifier.verify(MismatchPolicy::FailThrough).unwrap();
            let expected =
                error_rate.mismatch_interval().map_or(0, |interval| {
                    result.verified_instructions() / interval
                });
            assert!(result.is_complete());
            assert!(verifier.outputs_valid());
            assert_eq!(result.mismatches(), expected);
            assert_eq!(
                result.recorded_checkpoints(),
                expected.min(CHECKPOINT_CAPACITY as u64) as usize,
            );
            assert_eq!(
                result.dropped_checkpoints(),
                expected.saturating_sub(CHECKPOINT_CAPACITY as u64),
            );
            assert!(verifier.checkpoints().iter().all(|checkpoint| {
                checkpoint.difference() == Rv32Difference::Register(31)
                    && checkpoint.expected().pc() == checkpoint.observed().pc()
                    && checkpoint.instruction_word() & 3 == 3
            }));
        }
    }

    #[test]
    fn fail_fast_stops_at_the_first_scheduled_dut_mismatch() {
        for (workload, error_rate) in FERIVER_SCENARIOS {
            let program = workload.program();
            let mut verifier = DualModelVerifier::new(&program, error_rate);
            let result = verifier.verify(MismatchPolicy::FailFast).unwrap();
            match error_rate.mismatch_interval() {
                Some(interval) => {
                    assert!(!result.is_complete());
                    assert_eq!(result.verified_instructions(), interval);
                    assert_eq!(result.first_mismatch(), Some(interval - 1));
                    assert_eq!(result.mismatches(), 1);
                    assert_eq!(result.recorded_checkpoints(), 1);
                }
                None => {
                    assert!(result.is_complete());
                    assert!(verifier.outputs_valid());
                    assert_eq!(result.first_mismatch(), None);
                }
            }
        }
    }
}
