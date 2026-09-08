//! Raw eBPF relocation and real Linux verifier/test-run execution.

use super::*;
use polyasm_format::{
    bank::Bank,
    executable::{Opcode, STACK_POINTER, STACK_SLOT_BYTES},
    register::Register,
};
use polytime_backend_jit::analysis::Bodies;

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
    let bodies = narrow_entry_registers(program.bodies(), program.entry)?;
    program.emit_bodies(&bodies, &mut machine)?;
    let image = relocate(Relocating {
        instructions: machine.instructions(),
        opened: machine.opened(),
        relocations: machine.relocations(),
        entry: program.entry,
    })?;
    let entry_context = polytime_machine_ebpf::Insn {
        opcode: 0xbf,
        registers: Register::R0.number() | (Register::R1.number() << 4),
        offset: 0,
        immediate: 0,
    };
    let mut adapted = Vec::with_capacity(
        image
            .len()
            .saturating_add(polytime_machine_ebpf::INSTRUCTION_BYTES),
    );
    adapted.extend_from_slice(&entry_context.bytes());
    adapted.extend_from_slice(&image);
    Ok(adapted)
}

fn narrow_entry_registers(bodies: &Bodies, entry: u32) -> Result<Bodies> {
    const MACHINE_REGISTERS: usize = 9;

    let mut narrowed = bodies.clone();
    let Some(body) = narrowed
        .bodies()
        .iter()
        .find(|body| body.record == entry)
        .cloned()
    else {
        bail!(InvalidData, "the eBPF entry has no decoded body")
    };
    let range = Bodies::range(&body);
    let Some(steps) = narrowed.steps_mut().get_mut(range) else {
        bail!(InvalidData, "the eBPF entry exceeds its step arena")
    };
    let mut occupied = [false; MACHINE_REGISTERS];
    let mut wanted = [false; Register::WIDTH];
    for step in &*steps {
        for (bank, register) in
            step.opcode.banks().slots().iter().zip(step.regs)
        {
            if *bank != Some(Bank::Integer) {
                continue;
            }
            let Some(register) = register else {
                continue;
            };
            let index = usize::from(register.number());
            wanted[index] = true;
            if index < MACHINE_REGISTERS {
                occupied[index] = true;
            }
        }
    }
    if !wanted[MACHINE_REGISTERS..].iter().any(|wanted| *wanted) {
        return Ok(narrowed);
    }
    if steps
        .iter()
        .any(|step| polyasm_format::transfer::calls(step.opcode))
    {
        bail!(
            Unsupported,
            "an eBPF entry using the wide PolyASM register bank cannot contain calls"
        )
    }
    let mut renamed = [None; Register::WIDTH];
    for source in Register::EVERY {
        let source_index = usize::from(source.number());
        if !wanted[source_index]
            || source_index < MACHINE_REGISTERS
            || source == STACK_POINTER
        {
            continue;
        }
        let Some((destination_index, destination)) = Register::EVERY
            [..MACHINE_REGISTERS]
            .iter()
            .copied()
            .enumerate()
            .find(|(index, _)| !occupied[*index])
        else {
            bail!(
                Unsupported,
                "the eBPF entry needs more than ten simultaneous PolyASM register names"
            )
        };
        occupied[destination_index] = true;
        renamed[source_index] = Some(destination);
    }
    for step in steps {
        for (bank, register) in
            step.opcode.banks().slots().iter().zip(&mut step.regs)
        {
            if *bank != Some(Bank::Integer) {
                continue;
            }
            let Some(source) = *register else {
                continue;
            };
            if let Some(destination) = renamed[usize::from(source.number())] {
                *register = Some(destination);
            }
        }
        if matches!(
            step.opcode,
            Opcode::PushFrameSave | Opcode::PopFrameRestore
        ) {
            let slot_bytes = u32::try_from(STACK_SLOT_BYTES)
                .map_err(|_| Error::from_kind(ErrorKind::InvalidData))?;
            let saved_bytes = polyasm_format::saved::counted(step.aux)
                .checked_mul(slot_bytes)
                .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
            let extent = u32::try_from(step.immediate)
                .ok()
                .and_then(|extent| extent.checked_sub(saved_bytes))
                .ok_or_else(|| Error::from_kind(ErrorKind::InvalidData))?;
            step.immediate = i64::from(extent);
            step.aux = 0;
        }
    }
    Ok(narrowed)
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
    /// Packet supplied to the Linux eBPF/XDP test-run syscall.
    #[arg(long, value_name = "FILE")]
    machine_packet: Option<PathBuf>,
    /// Save packet bytes returned by the Linux test-run syscall.
    #[arg(long, value_name = "FILE")]
    machine_packet_output: Option<PathBuf>,
    /// Attach XDP to this interface for --machine-hold-ms.
    #[arg(long, value_name = "INTERFACE")]
    machine_interface: Option<String>,
    /// Lifetime of the owned XDP attachment; required with an interface.
    #[arg(long, default_value_t = 0)]
    machine_hold_ms: u64,
}
pub(super) struct Execution<'a> {
    pub bytes: &'a [u8],
    pub target: Target,
    pub samples: usize,
    pub expected: &'a [RegisterValue],
}
impl Linux {
    pub(super) fn validate(&self, target: Target) -> Result<()> {
        if (self.machine_packet.is_some()
            || self.machine_packet_output.is_some())
            && !matches!(target, Target::Ebpf | Target::Xdp)
        {
            bail!(
                InvalidInput,
                "packet input/output requires Linux ebpf or xdp"
            )
        }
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
        let packet = self
            .machine_packet
            .as_deref()
            .map(std::fs::read)
            .transpose()?
            .unwrap_or_else(|| vec![0; 64]);
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let result = loaded.test_run(TestRun {
                input: &packet,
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
            if let Some(output) = &self.machine_packet_output {
                std::fs::write(output, &result.bytes)?;
            }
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
