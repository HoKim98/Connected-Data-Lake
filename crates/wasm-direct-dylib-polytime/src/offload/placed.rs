//! Hinted calls over several cards, each card holding a share of the
//! file-backed constants.
//!
//! A deployment whose constants exceed one card's memory loads every EDF
//! stage on each leased card and places the constants in warm-up order: the
//! constants a call names first go to the card at the call's position in
//! the running byte total, so consecutive layers share a card. A call runs
//! on the card that holds most of its constant bytes; a call without
//! constants follows the card that holds its device-written inputs, else
//! the card of the previous call. Bytes a call writes live on its card: a
//! call on another card reads them after the runtime brings them back to
//! the guest, and the copies the other cards held stop standing for them.

use alloc::{format, string::String, vec, vec::Vec};
use std::collections::BTreeMap;

use polytime_machine_npu::runtime::resident::ResidentProgram;

use super::{InputResidency, InputTensor, OutputTensor, Piece, ResidentExecution};

/// Card of each constant: `order` lists `(identity, bytes, call)` in
/// warm-up order, and the new constants of one call share the card at that
/// call's middle byte of the running total.
pub(super) fn homes(order: &[(u64, u64, u64)], cards: usize) -> BTreeMap<u64, usize> {
    let total = order.iter().map(|&(_, bytes, _)| u128::from(bytes)).sum::<u128>().max(1);
    let mut homes = BTreeMap::new();
    let mut before = 0u128;
    let mut index = 0;
    while index < order.len() {
        let call = order[index].2;
        let end = order[index..].iter().position(|&(_, _, other)| other != call).map_or(order.len(), |at| index + at);
        let bytes = order[index..end].iter().map(|&(_, bytes, _)| u128::from(bytes)).sum::<u128>();
        let middle = before + bytes / 2;
        let card = usize::try_from(middle * cards as u128 / total).unwrap_or(usize::MAX).min(cards - 1);
        for &(identity, _, _) in &order[index..end] { homes.entry(identity).or_insert(card); }
        before += bytes;
        index = end;
    }
    homes
}

pub(super) struct PlacedResident {
    programs: Vec<ResidentProgram>,
    /// Card of each constant identity.
    homes: BTreeMap<u64, usize>,
    /// Card whose device copy holds the latest bytes a call wrote.
    held: BTreeMap<u64, usize>,
    /// Card of the call in progress.
    current: usize,
    calls: Vec<u64>,
}

impl PlacedResident {
    pub(super) fn new(programs: Vec<ResidentProgram>, homes: BTreeMap<u64, usize>) -> Self {
        let calls = vec![0; programs.len()];
        Self { programs, homes, held: BTreeMap::new(), current: 0, calls }
    }

    fn holder(&self, identity: u64) -> usize {
        self.held.get(&identity).copied().unwrap_or(self.current)
    }

    /// The call on the current card changes the bytes of `identity`: the
    /// other cards' copies stop standing for them.
    fn claim(&mut self, identity: u64, written: bool) {
        let card = self.current;
        for (other, program) in self.programs.iter_mut().enumerate() {
            if other != card { program.invalidate(identity); }
        }
        if written { self.held.insert(identity, card); }
    }

    /// Bookkeeping of one call on the current card.
    fn enter(&mut self, inputs: &[InputTensor<'_>], outputs: &[OutputTensor<'_>]) {
        for input in inputs {
            match input.residency {
                InputResidency::ReadOnly => {}
                InputResidency::Mutable | InputResidency::DeviceResidentMutable => self.claim(input.identity, true),
                InputResidency::HostUpdated | InputResidency::DeviceResident =>
                    if !input.unwritten { self.claim(input.identity, false) },
            }
        }
        for output in outputs { self.claim(output.identity, true); }
        self.calls[self.current] += 1;
    }
}

impl Drop for PlacedResident {
    fn drop(&mut self) {
        std::eprintln!("Polytime placed calls per card {:?}", self.calls);
    }
}

impl ResidentExecution for PlacedResident {
    fn place(&mut self, _stage: usize, ports: &[(u64, u64, bool)]) {
        let mut weights = vec![0u64; self.programs.len()];
        for &(identity, bytes, _) in ports.iter().filter(|port| port.2) {
            if let Some(&card) = self.homes.get(&identity) { weights[card] = weights[card].saturating_add(bytes); }
        }
        if weights.iter().all(|&weight| weight == 0) {
            for &(identity, bytes, _) in ports.iter().filter(|port| !port.2) {
                if let Some(&card) = self.held.get(&identity) { weights[card] = weights[card].saturating_add(bytes.max(1)); }
            }
        }
        if let Some((card, _)) = weights.iter().enumerate().filter(|(_, weight)| **weight > 0)
            .max_by_key(|(card, weight)| (**weight, core::cmp::Reverse(*card))) {
            self.current = card;
        }
    }

    fn invoke_and_download(&mut self, stage: usize, inputs: &[InputTensor<'_>],
        outputs: &mut [OutputTensor<'_>], targets: &mut [(usize, &mut [u8])],
        ranges: &BTreeMap<usize, Vec<(u64, u64)>>) -> Result<(), String>
    {
        self.enter(inputs, outputs);
        let card = self.current;
        self.programs[card].invoke_and_download(stage, inputs, outputs, targets, ranges)
            .map_err(|error| format!("card {card} stage {stage}: {error}"))
    }

    fn invoke(&mut self, stage: usize, inputs: &[InputTensor<'_>], outputs: &mut [OutputTensor<'_>])
        -> Result<(), String>
    {
        self.enter(inputs, outputs);
        let card = self.current;
        ResidentExecution::invoke(&mut self.programs[card], stage, inputs, outputs)
            .map_err(|error| format!("card {card} stage {stage}: {error}"))
    }

    fn download_results(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])]) -> Result<(), String>
    {
        ResidentExecution::download_results(&mut self.programs[self.current], stage, outputs, targets)
    }

    fn download_result_spans(&mut self, stage: usize, outputs: &mut [OutputTensor<'_>],
        targets: &mut [(usize, &mut [u8])], ranges: &BTreeMap<usize, Vec<(u64, u64)>>) -> Result<(), String>
    {
        ResidentExecution::download_result_spans(&mut self.programs[self.current], stage, outputs, targets, ranges)
    }

    fn download_output_range(&mut self, stage: usize, output: &mut OutputTensor<'_>, offset: u64, length: u64)
        -> Result<(), String>
    {
        let card = self.holder(output.identity);
        ResidentExecution::download_output_range(&mut self.programs[card], stage, output, offset, length)
    }

    fn can_reuse_device_input(&self, stage: usize, port: usize, identity: u64, active_bytes: u64) -> bool {
        self.holder(identity) == self.current
            && ResidentExecution::can_reuse_device_input(&self.programs[self.current], stage, port, identity, active_bytes)
    }

    fn can_defer_output(&self, stage: usize, port: usize) -> bool {
        ResidentExecution::can_defer_output(&self.programs[self.current], stage, port)
    }

    fn can_reuse_mutable_input(&self, stage: usize, port: usize, identity: u64) -> bool {
        self.holder(identity) == self.current
            && ResidentExecution::can_reuse_mutable_input(&self.programs[self.current], stage, port, identity)
    }

    fn relayout_mutable_input(&mut self, stage: usize, port: usize, identity: u64) -> Result<bool, String> {
        if self.holder(identity) != self.current { return Ok(false); }
        ResidentExecution::relayout_mutable_input(&mut self.programs[self.current], stage, port, identity)
    }

    fn invalidate(&mut self, identity: u64) {
        for program in &mut self.programs { program.invalidate(identity); }
    }

    fn input_layouts_agree(&self, stage: usize, port: usize, other_stage: usize, other_port: usize) -> bool {
        ResidentExecution::input_layouts_agree(&self.programs[self.current], stage, port, other_stage, other_port)
    }

    fn download_input_range(&mut self, stage: usize, port: usize, identity: u64, bytes: &mut [u8], offset: u64,
        length: u64) -> Result<(), String>
    {
        let card = self.holder(identity);
        ResidentExecution::download_input_range(&mut self.programs[card], stage, port, identity, bytes, offset, length)
    }

    fn output_shares_input_block(&self, stage: usize, port: usize) -> bool {
        ResidentExecution::output_shares_input_block(&self.programs[self.current], stage, port)
    }

    fn holds_output(&self, stage: usize, port: usize, identity: u64) -> bool {
        ResidentExecution::holds_output(&self.programs[self.current], stage, port, identity)
    }

    fn input_current(&self, stage: usize, port: usize, identity: u64, bytes: u64) -> bool {
        ResidentExecution::input_current(&self.programs[self.current], stage, port, identity, bytes)
    }

    fn flush(&mut self) -> Result<(), String> {
        for program in &mut self.programs { ResidentExecution::flush(program)?; }
        Ok(())
    }

    fn download_pieces(&mut self, pieces: &[Piece]) -> Result<(), String> {
        let mut cards = BTreeMap::<usize, Vec<Piece>>::new();
        for piece in pieces { cards.entry(self.holder(piece.identity)).or_default().push(*piece); }
        for (card, pieces) in cards {
            ResidentExecution::download_pieces(&mut self.programs[card], &pieces)?;
        }
        Ok(())
    }

    fn release(&mut self, released: &dyn Fn(u64) -> bool) {
        for program in &mut self.programs { ResidentExecution::release(program, released); }
        self.held.retain(|&identity, _| !released(identity));
    }
}
