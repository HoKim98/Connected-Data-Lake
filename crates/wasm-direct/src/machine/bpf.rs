//! eBPF artifacts and their execution through the Linux kernel loader.

use super::*;
use polyasm_format::register::Register;

/// Answers the register map the kernel eBPF machine states.
pub(super) const fn map() -> polytime::backend_jit::allocation::RegisterMap {
    polytime::backend_jit::allocation::RegisterMap {
        kernel: polytime_machine_ebpf::consts::KERNEL_CALLS,
        parameters: polytime_machine_ebpf::consts::ARGUMENT_REGISTERS,
        registers: polytime_machine_ebpf::consts::ALLOCATED_REGISTERS,
    }
}

/// Answers the bytes one emitted BPF program links into.
pub(super) fn linked(instructions: &[polytime_machine_ebpf::Insn]) -> Vec<u8> {
    vec![0; instructions.len() * polytime_machine_ebpf::INSTRUCTION_BYTES]
}

pub(super) fn artifact(program: &Program) -> Result<Vec<u8>> {
    let mut machine = polytime_machine_ebpf::BpfMachine::<9, 4096>::default();
    let allocated = program.allocated(map())?;
    program.emit_bodies(program::Emission {
        bodies: &allocated.program,
        machine: &mut machine,
    })?;
    for placement in &program.data_placements {
        machine.bind_data(polytime_machine_ebpf::DataBinding {
            target_index: placement.record.ordinal,
            base_offset: u32::try_from(placement.start.address)
                .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?,
        })?;
    }
    if !machine.symbol_relocations().is_empty() {
        bail!(
            InvalidData,
            "eBPF data symbols have no linked object placement: {:?}",
            machine.symbol_relocations()
        )
    }
    let mut bytes = linked(machine.instructions());
    machine.link(program.entry, &mut bytes)?;
    let instructions = polytime_machine_linux::Program::decode(&bytes)?;
    if program.linked_data_bytes == 0 {
        if !machine.data_relocations().is_empty() {
            bail!(
                InvalidData,
                "eBPF data references have no linked allocation"
            )
        }
        return Ok(instructions.encode());
    }
    let relocations = machine
        .data_relocations()
        .iter()
        .map(|relocation| {
            Ok(polytime_machine_linux::MapValueRelocation {
                instruction: usize::try_from(relocation.at)
                    .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?,
                data_offset: relocation.data_offset,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(polytime_machine_linux::Program::linked(
        polytime_machine_linux::LinkedProgram {
            instructions: instructions.instructions().to_vec(),
            data: polytime_machine_linux::LinkedData {
                bytes: program.memory[..program.linked_data_bytes].to_vec(),
                relocations,
            },
        },
    )?
    .encode())
}

#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Linux {
    /// Attach XDP to this interface for --machine-hold-ms.
    #[arg(long, value_name = "INTERFACE")]
    machine_interface: Option<String>,
    /// Lifetime of the owned XDP attachment; required with an interface.
    #[arg(long, default_value_t = 0)]
    machine_hold_ms: u64,
}
pub(super) struct Execution<'a> {
    pub packet: &'a packet::Options,
    pub bytes: &'a [u8],
    pub target: Target,
    pub samples: usize,
    pub expected: &'a [RegisterValue],
}
impl Linux {
    pub(super) fn check(&self, target: Target) -> Result<()> {
        if self.machine_interface.is_some()
            && (target != Target::Xdp || self.machine_hold_ms == 0)
        {
            bail!(
                InvalidInput,
                "--machine-interface requires xdp and a positive \
                 --machine-hold-ms"
            )
        }
        if self.machine_hold_ms != 0 && self.machine_interface.is_none() {
            bail!(InvalidInput, "--machine-hold-ms requires an interface")
        }
        Ok(())
    }

    /// Runs the program on the host kernel; a host off Linux carries zero
    /// eBPF kernels.
    pub(super) fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        cfg_select! {
            target_os = "linux" => self.execute_linux(execution),
            _ => {
                let _ = execution;
                bail!(
                    Unsupported,
                    "Linux eBPF execution requires a Linux kernel host"
                )
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn execute_linux(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        use polytime_machine_linux::{
            Interface, LinuxProgram, Load, ProgramRun, ProgramType,
        };
        let Execution {
            packet,
            bytes,
            target,
            samples,
            expected,
        } = execution;
        if expected.iter().any(|value| value.register != Register::R0) {
            bail!(InvalidInput, "Linux exposes only the R0 return value")
        }
        let image = polytime_machine_linux::Program::decode(bytes)?;
        let loaded = LinuxProgram::load(Load {
            program: &image,
            program_type: if target == Target::Xdp {
                ProgramType::Xdp
            } else {
                ProgramType::SocketFilter
            },
        })?;
        let interface = self
            .machine_interface
            .as_deref()
            .map(Interface::named)
            .transpose()?;
        let attachment = interface
            .as_ref()
            .map(|interface| {
                LinuxProgram::attach_automatic(&image, interface)
            })
            .transpose()?;
        if let Some(attachment) = &attachment {
            ::wasm_direct_core::tracing::info!(mode = ?attachment.link.mode(), "XDP placement selected");
        }
        let input = packet.read()?.unwrap_or_else(|| vec![0; 64]);
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let result = loaded.run(ProgramRun {
                input: &input,
                repeat: 1,
            })?;
            for expected in expected {
                if u64::from(result.return_value) != expected.value {
                    bail!(
                        InvalidData,
                        "Linux returned R0={}, expected {}",
                        result.return_value,
                        expected.value
                    )
                }
            }
            timings.push(f64::from(result.duration_ns));
            packet.save(&result.bytes)?;
            ::wasm_direct_core::tracing::info!(
                r0 = result.return_value,
                kernel_ns = result.duration_ns,
                "Linux BPF program completed"
            );
        }
        if attachment.is_some() {
            std::thread::sleep(std::time::Duration::from_millis(
                self.machine_hold_ms,
            ));
        }
        drop(attachment);
        Ok(timings)
    }
}
