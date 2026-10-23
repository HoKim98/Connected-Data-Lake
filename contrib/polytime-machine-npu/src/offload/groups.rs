//! Hinted calls over several plan groups, each group holding the
//! file-backed constants of its segment.
//!
//! The plan cuts the warm-up step into segments and gives each segment a
//! group ([`super::deploy`]); every group loads every compiled stage and
//! keeps the constants its segment's tasks name (`homes`). A call runs on
//! the group that holds most of its constant bytes; a call over buffers
//! alone follows the group that holds its device-written inputs, else the
//! group of the previous call. Bytes a call writes live on its group: a
//! call on another group reads them after the runtime brings them back to
//! the guest, and the copies the other groups held stop standing for them.
//! Each group keeps its own queue of device calls: a call returns once its
//! group queued it, and the end of a work completes every group's queue
//! side by side.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use std::collections::BTreeMap;

use super::{
    InputResidency, InputTensor, OutputTensor, Piece, ResidentExecution,
};

pub(super) struct Groups {
    programs: Vec<Box<dyn ResidentExecution>>,
    /// Group of each constant host range: start to end and group.
    homes: BTreeMap<u64, (u64, usize)>,
    /// Group whose device copy holds the latest bytes a call wrote.
    held: BTreeMap<u64, usize>,
    /// Group of the call in progress.
    current: usize,
    calls: Vec<u64>,
}

impl Groups {
    pub(super) fn new(
        programs: Vec<Box<dyn ResidentExecution>>,
        homes: BTreeMap<u64, (u64, usize)>,
    ) -> Self {
        let calls = vec![0; programs.len()];
        Self {
            programs,
            homes,
            held: BTreeMap::new(),
            current: 0,
            calls,
        }
    }

    fn holder(&self, identity: u64) -> usize {
        self.held.get(&identity).copied().unwrap_or(self.current)
    }

    /// The call on the current group changes the bytes of `identity`: the
    /// other groups' copies stop standing for them.
    fn claim(&mut self, identity: u64, written: bool) {
        let card = self.current;
        for (other, program) in self.programs.iter_mut().enumerate() {
            if other != card {
                program.invalidate(identity);
            }
        }
        if written {
            self.held.insert(identity, card);
        }
    }

    /// Bookkeeping of one call on the current group.
    fn enter(
        &mut self,
        inputs: &[InputTensor<'_>],
        outputs: &[OutputTensor<'_>],
    ) {
        for input in inputs {
            match input.residency {
                InputResidency::ReadOnly => {}
                InputResidency::Mutable
                | InputResidency::DeviceResidentMutable => {
                    self.claim(input.identity, true)
                }
                InputResidency::HostUpdated
                | InputResidency::DeviceResident => {
                    if !input.unwritten {
                        self.claim(input.identity, false)
                    }
                }
            }
        }
        for output in outputs {
            self.claim(output.identity, true);
        }
        self.calls[self.current] += 1;
    }
}

impl Drop for Groups {
    fn drop(&mut self) {
        ::wasm_direct_core::tracing::info!(
            "Polytime calls per plan group {:?}",
            self.calls
        );
    }
}

impl ResidentExecution for Groups {
    fn place(&mut self, _stage: usize, ports: &[(u64, u64, bool)]) {
        let mut weights = vec![0u64; self.programs.len()];
        for &(identity, bytes, _) in ports.iter().filter(|port| port.2) {
            let end = identity.saturating_add(bytes);
            let first = self
                .homes
                .range(..=identity)
                .next_back()
                .map_or(identity, |(&start, _)| start);
            for (&start, &(stop, card)) in self.homes.range(first..end) {
                let overlap = stop.min(end).saturating_sub(start.max(identity));
                weights[card] = weights[card].saturating_add(overlap);
            }
        }
        if weights.iter().all(|&weight| weight == 0) {
            for &(identity, bytes, _) in ports.iter().filter(|port| !port.2) {
                if let Some(&card) = self.held.get(&identity) {
                    weights[card] = weights[card].saturating_add(bytes.max(1));
                }
            }
        }
        if let Some((card, _)) = weights
            .iter()
            .enumerate()
            .filter(|(_, weight)| **weight > 0)
            .max_by_key(|(card, weight)| (**weight, core::cmp::Reverse(*card)))
        {
            self.current = card;
        }
    }

    fn invoke_and_download(
        &mut self,
        stage: usize,
        inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        self.enter(inputs, outputs);
        let card = self.current;
        self.programs[card]
            .invoke_and_download(stage, inputs, outputs, targets, ranges)
            .map_err(|error| format!("group {card} stage {stage}: {error}"))
    }

    fn invoke(
        &mut self,
        stage: usize,
        inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>],
    ) -> Result<(), String> {
        self.enter(inputs, outputs);
        let card = self.current;
        self.programs[card]
            .invoke(stage, inputs, outputs)
            .map_err(|error| format!("group {card} stage {stage}: {error}"))
    }

    fn download_results(
        &mut self,
        stage: usize,
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
    ) -> Result<(), String> {
        self.programs[self.current].download_results(stage, outputs, targets)
    }

    fn download_result_spans(
        &mut self,
        stage: usize,
        outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>,
    ) -> Result<(), String> {
        self.programs[self.current]
            .download_result_spans(stage, outputs, targets, ranges)
    }

    fn download_output_range(
        &mut self,
        stage: usize,
        output: &mut OutputTensor<'_>,
        offset: u64,
        length: u64,
    ) -> Result<(), String> {
        let card = self.holder(output.identity);
        self.programs[card].download_output_range(stage, output, offset, length)
    }

    fn can_reuse_device_input(
        &self,
        stage: usize,
        port: usize,
        identity: u64,
        active_bytes: u64,
    ) -> bool {
        self.holder(identity) == self.current
            && self.programs[self.current].can_reuse_device_input(
                stage,
                port,
                identity,
                active_bytes,
            )
    }

    fn mark_whole_output(&mut self, stage: usize, port: usize) {
        for program in &mut self.programs {
            program.mark_whole_output(stage, port);
        }
    }

    fn can_defer_output(&self, stage: usize, port: usize) -> bool {
        self.programs[self.current].can_defer_output(stage, port)
    }

    fn downloads_cover(&self, stage: usize, port: usize, bytes: u64) -> bool {
        self.programs[self.current].downloads_cover(stage, port, bytes)
    }

    fn can_reuse_mutable_input(
        &self,
        stage: usize,
        port: usize,
        identity: u64,
    ) -> bool {
        self.holder(identity) == self.current
            && self.programs[self.current]
                .can_reuse_mutable_input(stage, port, identity)
    }

    fn relayout_mutable_input(
        &mut self,
        stage: usize,
        port: usize,
        identity: u64,
    ) -> Result<bool, String> {
        if self.holder(identity) != self.current {
            return Ok(false);
        }
        self.programs[self.current]
            .relayout_mutable_input(stage, port, identity)
    }

    fn invalidate(&mut self, identity: u64) {
        for program in &mut self.programs {
            program.invalidate(identity);
        }
    }

    fn retire(&mut self, identity: u64) {
        for program in &mut self.programs {
            program.retire(identity);
        }
    }

    fn input_layouts_agree(
        &self,
        stage: usize,
        port: usize,
        other_stage: usize,
        other_port: usize,
    ) -> bool {
        self.programs[self.current].input_layouts_agree(
            stage,
            port,
            other_stage,
            other_port,
        )
    }

    fn download_input_range(
        &mut self,
        stage: usize,
        port: usize,
        identity: u64,
        bytes: &mut [u8],
        offset: u64,
        length: u64,
    ) -> Result<(), String> {
        let card = self.holder(identity);
        self.programs[card]
            .download_input_range(stage, port, identity, bytes, offset, length)
    }

    fn output_shares_input_block(&self, stage: usize, port: usize) -> bool {
        self.programs[self.current].output_shares_input_block(stage, port)
    }

    fn holds_output(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.programs[self.current].holds_output(stage, port, identity)
    }

    fn input_unchanged(&self, stage: usize, port: usize) -> bool {
        self.programs[self.current].input_unchanged(stage, port)
    }

    fn holds_input(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.holder(identity) == self.current
            && self.programs[self.current].holds_input(stage, port, identity)
    }

    fn input_current(
        &self,
        stage: usize,
        port: usize,
        identity: u64,
        bytes: u64,
    ) -> bool {
        self.programs[self.current].input_current(stage, port, identity, bytes)
    }

    /// Every group completes its own queue of device calls, the groups side
    /// by side.
    fn flush(&mut self) -> Result<(), String> {
        std::thread::scope(|scope| {
            let flushing = self
                .programs
                .iter_mut()
                .enumerate()
                .map(|(group, program)| {
                    scope.spawn(move || {
                        program
                            .flush()
                            .map_err(|error| format!("group {group}: {error}"))
                    })
                })
                .collect::<Vec<_>>();
            flushing.into_iter().try_for_each(|flush| {
                flush.join().map_err(|_| {
                    String::from("group flush thread completed with a panic")
                })?
            })
        })
    }

    fn moved(&self) -> (u64, u64) {
        self.programs
            .iter()
            .map(|program| program.moved())
            .fold((0, 0), |(read_only, other), moved| {
                (read_only + moved.0, other + moved.1)
            })
    }

    fn download_pieces(&mut self, pieces: &[Piece]) -> Result<(), String> {
        let mut cards = BTreeMap::<usize, Vec<Piece>>::new();
        for piece in pieces {
            cards
                .entry(self.holder(piece.identity))
                .or_default()
                .push(*piece);
        }
        for (card, pieces) in cards {
            self.programs[card].download_pieces(&pieces)?;
        }
        Ok(())
    }

    fn release(&mut self, released: &dyn Fn(u64) -> bool) {
        for program in &mut self.programs {
            program.release(released);
        }
        self.held.retain(|&identity, _| !released(identity));
    }
}
