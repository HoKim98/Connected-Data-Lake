//! Execute the raw instruction artifact produced by the independent machine.

use super::*;
use polytime_backend_jit::allocation::{self, Allocating};

pub(super) struct ProgramExecution<'a> {
    pub program: &'a Program,
    pub samples: usize,
}

pub(super) fn artifact(program: &Program) -> Result<Vec<u8>> {
    let allocated = allocation::allocate(Allocating {
        program: program.bodies(),
        target: allocation::Target::IndependentBpf,
        entry: program.entry,
    })?;
    let mut memory = program.memory.clone();
    let mut stack = vec![
        0;
        polytime_core::geometry::stack_bytes().ok_or_else(
            || Error::from_kind(ErrorKind::Unsupported)
        )?
    ];
    let mut machine = polytime_machine_ubpf::UbpfMachine::<10, 4096, 64>::new(
        &mut memory,
        polytime_machine_ubpf::UbpfMachineOptions::default(),
    );
    machine.bind_stack(polytime_machine_ubpf::Stack {
        address: polytime_core::geometry::stack_base()
            .ok_or_else(|| Error::from_kind(ErrorKind::Unsupported))?,
        bytes: &mut stack,
    })?;
    program.emit_bodies(program::Emission {
        bodies: &allocated.program,
        machine: &mut machine,
    })?;
    bpf::relocate(bpf::Relocating {
        instructions: machine.instructions(),
        opened: machine.opened(),
        relocations: machine.relocations(),
        entry: program.entry,
    })
}

pub(super) struct Execution<'a> {
    pub source: &'a Path,
    pub samples: usize,
}

impl Selection {
    pub(super) fn execute_ubpf(
        &self,
        execution: ProgramExecution<'_>,
    ) -> Result<Vec<f64>> {
        let ProgramExecution { program, samples } = execution;
        if self
            .machine_expect
            .iter()
            .any(|value| value.register != Register::R0)
        {
            bail!(
                InvalidInput,
                "an allocated uBPF record exposes its R0 return value"
            )
        }
        let allocated = allocation::allocate(Allocating {
            program: program.bodies(),
            target: allocation::Target::IndependentBpf,
            entry: program.entry,
        })?;
        let entry = allocated
            .records
            .iter()
            .find(|record| record.record == program.entry)
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
        let mut registers = Vec::with_capacity(self.machine_register.len());
        for value in &self.machine_register {
            let Some(input) = entry
                .inputs
                .iter()
                .find(|input| input.value == value.register)
            else {
                bail!(
                    InvalidInput,
                    "{:?} is not an input of this record",
                    value.register
                )
            };
            registers.push(RegisterValue {
                register: input.register,
                value: value.value,
            });
        }
        let packet = self.packet.read()?;
        let contexts: Vec<_> = packet
            .as_deref()
            .map(|bytes| self.packet.context(bytes))
            .into_iter()
            .collect();
        let initial = contexts.first().and_then(|context| {
            entry
                .inputs
                .iter()
                .find(|input| input.value == Register::R0)
                .map(|input| RegisterValue {
                    register: input.register,
                    value: context.address.value,
                })
        });
        let mut memory = program.memory.clone();
        let mut stack = vec![
            0;
            polytime_core::geometry::stack_bytes().ok_or_else(
                || Error::from_kind(ErrorKind::Unsupported)
            )?
        ];
        let mut machine =
            polytime_machine_ubpf::UbpfMachine::<10, 4096, 64>::new(
                &mut memory,
                polytime_machine_ubpf::UbpfMachineOptions::default(),
            );
        machine.bind_stack(polytime_machine_ubpf::Stack {
            address: polytime_core::geometry::stack_base()
                .ok_or_else(|| Error::from_kind(ErrorKind::Unsupported))?,
            bytes: &mut stack,
        })?;
        program.emit_bodies(program::Emission {
            bodies: &allocated.program,
            machine: &mut machine,
        })?;
        machine.bind_packets(polytime_machine_ubpf::Packets {
            contexts: &contexts,
        })?;
        let timings = self.measure(Measuring {
            machine: &mut machine,
            entry: program.entry,
            initial,
            registers: &registers,
            memory: &program.memory,
            samples,
        })?;
        if let Some(packet) = packet.as_deref() {
            self.packet.save(packet)?;
        }
        Ok(timings)
    }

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
        // Raw code has no data section or linear-memory declaration. The
        // runner lends the stack at the same guest address used by the linker.
        let initial = self
            .machine_memory
            .as_deref()
            .map(std::fs::read)
            .transpose()?
            .unwrap_or_default();
        let mut memory = initial.clone();
        let mut stack = vec![
            0;
            polytime_core::geometry::stack_bytes().ok_or_else(
                || Error::from_kind(ErrorKind::Unsupported)
            )?
        ];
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
        machine.bind_stack(polytime_machine_ubpf::Stack {
            address: polytime_core::geometry::stack_base()
                .ok_or_else(|| Error::from_kind(ErrorKind::Unsupported))?,
            bytes: &mut stack,
        })?;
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
            registers: &self.machine_register,
            memory: &initial,
            samples,
        })?;
        if let Some(packet) = packet.as_deref() {
            self.packet.save(packet)?;
        }
        Ok(timings)
    }
}
