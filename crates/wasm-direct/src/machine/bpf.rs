//! eBPF call/data relocation and real Linux verifier/test-run execution.

use super::*;
use polyasm_format::register::Register;
use polytime_backend_jit::allocation::{self, Allocating};

pub(super) struct Relocating<'a> {
    pub instructions: &'a [polytime_machine_ebpf::Insn],
    pub opened: &'a [polytime_machine_ebpf::Opened],
    pub relocations: &'a [polytime_machine_ebpf::Relocation],
    pub entry: u32,
}
pub(super) fn artifact(program: &Program) -> Result<Vec<u8>> {
    let mut machine = polytime_machine_ebpf::BpfMachine::<9, 4096>::new(
        polytime_machine_ebpf::BpfMachineOptions::default(),
    );
    let allocated = allocation::allocate(Allocating {
        program: program.bodies(),
        target: allocation::Target::LinuxEbpf,
        entry: program.entry,
    })?;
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
    let bytes = relocate(Relocating {
        instructions: machine.instructions(),
        opened: machine.opened(),
        relocations: machine.relocations(),
        entry: program.entry,
    })?;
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

pub(super) fn relocate(relocating: Relocating<'_>) -> Result<Vec<u8>> {
    let Relocating {
        instructions,
        opened,
        relocations,
        entry,
    } = relocating;
    if opened.first().is_none_or(|record| record.record != entry) {
        bail!(
            Unsupported,
            "a raw eBPF artifact must start with its entry record"
        )
    }
    let mut instructions = instructions.to_vec();
    for relocation in relocations {
        let Some(target) = opened
            .iter()
            .find(|record| record.record == relocation.record)
        else {
            bail!(InvalidData, "eBPF call names an absent record")
        };
        let displacement =
            i64::from(target.first) - i64::from(relocation.at) - 1;
        let Ok(displacement) = i32::try_from(displacement) else {
            bail!(InvalidData, "eBPF local call displacement overflowed")
        };
        let Ok(relocation_index) = usize::try_from(relocation.at) else {
            bail!(InvalidData, "eBPF relocation index exceeds the host")
        };
        let Some(instruction) = instructions.get_mut(relocation_index) else {
            bail!(InvalidData, "eBPF relocation names an absent instruction")
        };
        instruction.immediate = displacement;
    }
    Ok(instructions
        .iter()
        .flat_map(|instruction| instruction.bytes())
        .collect())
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
    pub(super) fn validate(&self, target: Target) -> Result<()> {
        if self.machine_interface.is_some()
            && (target != Target::Xdp || self.machine_hold_ms == 0)
        {
            bail!(
                InvalidInput,
                "--machine-interface requires xdp and a positive --machine-hold-ms"
            )
        }
        if self.machine_hold_ms != 0 && self.machine_interface.is_none() {
            bail!(InvalidInput, "--machine-hold-ms requires an interface")
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        use polytime_machine_linux::{
            AttachXdp, Interface, LinuxProgram, Load, ProgramType, TestRun,
            XdpMode,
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
                loaded.attach_xdp(AttachXdp {
                    interface,
                    mode: XdpMode::Skb,
                })
            })
            .transpose()?;
        let input = packet.read()?.unwrap_or_else(|| vec![0; 64]);
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let result = loaded.test_run(TestRun {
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
            #[cfg(feature = "tracing")]
            tracing::info!(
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

    #[cfg(not(target_os = "linux"))]
    pub(super) fn execute(
        &self,
        _execution: Execution<'_>,
    ) -> Result<Vec<f64>> {
        bail!(
            Unsupported,
            "Linux eBPF execution requires a Linux kernel host"
        )
    }
}
