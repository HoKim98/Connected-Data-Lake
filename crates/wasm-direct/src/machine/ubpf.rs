//! Execute the raw instruction artifact produced by the independent machine.

use super::*;

pub(super) struct Execution<'a> {
    pub source: &'a Path,
    pub samples: usize,
}

impl Selection {
    pub(super) fn execute_ubpf_artifact(
        &self,
        execution: Execution<'_>,
    ) -> Result<Vec<f64>> {
        let Execution { source, samples } = execution;
        if self.machine_record.is_some() {
            bail!(
                InvalidInput,
                "a raw BPF artifact starts at its first instruction and has no record table"
            )
        }
        let bytes = std::fs::read(source)?;
        let (words, remainder) =
            bytes.as_chunks::<{ polytime_machine_ebpf::INSTRUCTION_BYTES }>();
        if words.is_empty() || !remainder.is_empty() {
            bail!(
                InvalidData,
                "a BPF artifact requires complete instruction words"
            )
        }
        let instructions: Vec<_> = words
            .iter()
            .copied()
            .map(polytime_machine_ebpf::Insn::from_bytes)
            .collect();
        // Raw code has no data section or memory-size declaration. Any guest
        // memory, including space used by local frames, is explicitly lent.
        let initial = self
            .machine_memory
            .as_deref()
            .map(std::fs::read)
            .transpose()?
            .unwrap_or_default();
        let mut memory = initial.clone();
        let packet = self.packet.read()?;
        let contexts: Vec<_> = packet
            .as_deref()
            .map(|bytes| self.packet.context(bytes))
            .into_iter()
            .collect();
        let mut machine =
            polytime_machine_ubpf::UbpfMachine::<10, 4096, 64>::new(
                &mut memory,
                polytime_machine_ubpf::UbpfMachineOptions::default(),
            );
        machine.adopt(0, &instructions)?;
        machine.bind_packets(polytime_machine_ubpf::Packets {
            contexts: &contexts,
        })?;
        let timings = self.measure(Measuring {
            machine: &mut machine,
            entry: 0,
            initial: contexts.first().map(|context| RegisterValue {
                register: Register::R0,
                value: context.address.value,
            }),
            memory: &initial,
            samples,
        })?;
        if let Some(packet) = packet.as_deref() {
            self.packet.save(packet)?;
        }
        Ok(timings)
    }
}
