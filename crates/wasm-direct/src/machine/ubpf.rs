//! Execute independent instruction artifacts with their owned guest memory.

use super::*;
use crate::consts::machine::ubpf::UBPF_INSTRUCTION_CAPACITY;

/// Answers the register map the independent BPF machine states.
const fn map() -> polytime::backend_jit::allocation::RegisterMap {
    polytime::backend_jit::allocation::RegisterMap {
        kernel: polytime_machine_ubpf::KERNEL_CALLS,
        parameters: polytime_machine_ubpf::ARGUMENT_REGISTERS,
        registers: polytime_machine_ubpf::ALLOCATED_REGISTERS,
    }
}

pub(super) struct ProgramExecution<'a> {
    pub program: &'a Program,
    pub samples: usize,
}

pub(super) fn artifact(program: &Program) -> Result<Vec<u8>> {
    let symbols = program.data_symbols()?;
    let allocated = program.allocated(map())?;
    let mut memory = program.memory.clone();
    let mut stack = vec![
        0;
        polytime_core::geometry::stack_bytes().ok_or_else(
            || Error::from_kind(ErrorKind::Unsupported)
        )?
    ];
    let mut machine = polytime_machine_ubpf::UbpfMachine::<
        10,
        UBPF_INSTRUCTION_CAPACITY,
        64,
    >::new(
        &mut memory,
        polytime_machine_ubpf::UbpfMachineOptions::default(),
    );
    machine.bind_stack(polytime_machine_ubpf::Stack {
        address: polytime_core::geometry::stack_base()
            .ok_or_else(|| Error::from_kind(ErrorKind::Unsupported))?,
        bytes: &mut stack,
    })?;
    machine.bind_data_symbols(polytime_machine_ubpf::DataSymbols {
        symbols: &symbols,
    })?;
    program.emit_bodies(program::Emission {
        bodies: &allocated.program,
        machine: &mut machine,
    })?;
    let mut bytes = bpf::linked(machine.instructions());
    polytime_machine_ebpf::link(polytime_machine_ebpf::Linking {
        entry: program.entry,
        instructions: machine.instructions(),
        into: &mut bytes,
        opened: machine.opened(),
        relocations: machine.relocations(),
    })?;
    if program.memory.is_empty() {
        return Ok(bytes);
    }
    let instructions = polytime_machine_linux::Program::decode(&bytes)?;
    Ok(polytime_machine_linux::Program::linked(
        polytime_machine_linux::LinkedProgram {
            instructions: instructions.instructions().to_vec(),
            data: polytime_machine_linux::LinkedData {
                // Preserve the whole declared window, including zero-filled
                // storage beyond the initialized linker allocation.
                bytes: program.memory.clone(),
                relocations: Vec::new(),
            },
        },
    )?
    .encode())
}

pub(super) struct Execution<'a> {
    pub source: &'a Path,
    pub samples: usize,
}

impl Program {
    fn data_symbols(&self) -> Result<Vec<polytime_machine_ubpf::DataSymbol>> {
        self.data_placements
            .iter()
            .map(|placement| {
                let narrow = |address: u64| {
                    u32::try_from(address)
                        .map_err(|_| Error::from_kind(ErrorKind::InvalidData))
                };
                let guest_address = narrow(placement.start.address)?;
                Ok(polytime_machine_ubpf::DataSymbol {
                    target_index: placement.record.ordinal,
                    guest_address,
                    byte_length: narrow(placement.end.address)?
                        .checked_sub(guest_address)
                        .ok_or_else(|| {
                            Error::from_kind(ErrorKind::InvalidData)
                        })?,
                })
            })
            .collect()
    }
}

impl Selection {
    pub(super) fn execute_ubpf(
        &self,
        execution: ProgramExecution<'_>,
    ) -> Result<Vec<f64>> {
        let ProgramExecution { program, samples } = execution;
        let symbols = program.data_symbols()?;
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
        let allocated = program.allocated(map())?;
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
                    "{:?} lies outside the inputs of this record",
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
        let mut machine = polytime_machine_ubpf::UbpfMachine::<
            10,
            UBPF_INSTRUCTION_CAPACITY,
            64,
        >::new(
            &mut memory,
            polytime_machine_ubpf::UbpfMachineOptions::default(),
        );
        machine.bind_stack(polytime_machine_ubpf::Stack {
            address: polytime_core::geometry::stack_base()
                .ok_or_else(|| Error::from_kind(ErrorKind::Unsupported))?,
            bytes: &mut stack,
        })?;
        machine.bind_data_symbols(polytime_machine_ubpf::DataSymbols {
            symbols: &symbols,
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
                "a raw BPF artifact starts at its first instruction and has no \
                 record table"
            )
        }
        let bytes = std::fs::read(source)?;
        let image = polytime_machine_linux::Program::decode(&bytes)?;
        if image
            .linked_data()
            .is_some_and(|data| !data.relocations.is_empty())
        {
            bail!(
                InvalidData,
                "Linux map-value relocations run on the Linux eBPF machine alone"
            )
        }
        let mut initial = image
            .linked_data()
            .map(|data| data.bytes.clone())
            .unwrap_or_default();
        // An explicit memory input has the same prefix-override semantics
        // as direct .poly execution, retaining the rest of the owned window.
        if let Some(input) = self
            .machine_memory
            .as_deref()
            .map(std::fs::read)
            .transpose()?
        {
            initial.resize(initial.len().max(input.len()), 0);
            initial[..input.len()].copy_from_slice(&input);
        }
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
        let mut machine = polytime_machine_ubpf::UbpfMachine::<
            10,
            UBPF_INSTRUCTION_CAPACITY,
            64,
        >::new(
            &mut memory,
            polytime_machine_ubpf::UbpfMachineOptions::default(),
        );
        machine.bind_stack(polytime_machine_ubpf::Stack {
            address: polytime_core::geometry::stack_base()
                .ok_or_else(|| Error::from_kind(ErrorKind::Unsupported))?,
            bytes: &mut stack,
        })?;
        machine.adopt(0, image.instructions())?;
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
