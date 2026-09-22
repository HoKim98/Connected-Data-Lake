//! RNGD tensor records lower through polytime-machine-npu and execute on a
//! device session bound to one reserved chip.
//!
//! Selection reads the guest tensor base addresses out of the initial integer
//! registers, so the registers are placed before the container is lowered. The
//! emitted image is a native RNGD task, produced without a vendor compiler.
//! Execution binds that image to a live session; a host without an RNGD device
//! answers the absence through `Result`.

use super::*;
use polytime_machine_npu::arch::furiosa::rngd::machine::{
    Bindings, NpuMachine, Selected, TensorWindow,
};

/// Device arena windows accepted by an RNGD session reservation.
const DEFAULT_DEVICE_INPUT: u64 = 0x00c0_1030_0000;
const DEFAULT_DEVICE_OUTPUT: u64 = 0x00c0_1040_0000;
const DEFAULT_DEVICE_SCRATCH: u64 = 0x00c0_1050_0000;
/// Guest tensor windows of the eight-lane integer record ABI.
const DEFAULT_GUEST_INPUT: u32 = 0;
const DEFAULT_GUEST_OUTPUT: u32 = 32;
const DEFAULT_GUEST_SCRATCH: u32 = 64;
/// One task image holds up to sixteen lowered tensor layers per record.
const OBJECT_BYTES: usize = 16 * 1024 * 1024;
/// A sixteen-layer record selects eight lanes of four scalars, plus a return.
const PENDING_SELECTIONS: usize = 16 * 8 * 4 + 1;
const DEFAULT_TIMEOUT_SECONDS: u64 = 10;

fn device_address(input: &str) -> core::result::Result<u64, String> {
    let parsed = match input.strip_prefix("0x") {
        Some(hexadecimal) => u64::from_str_radix(hexadecimal, 16),
        None => input.parse(),
    };
    parsed.map_err(|_| {
        String::from("device addresses are unsigned decimal or 0x hexadecimal")
    })
}

fn guest_address(input: &str) -> core::result::Result<u32, String> {
    let parsed = match input.strip_prefix("0x") {
        Some(hexadecimal) => u32::from_str_radix(hexadecimal, 16),
        None => input.parse(),
    };
    parsed.map_err(|_| {
        String::from("guest addresses are unsigned decimal or 0x hexadecimal")
    })
}

/// Named RNGD session and tensor binding arguments.
#[derive(Debug, Args)]
#[group(skip)]
pub(super) struct Options {
    /// RNGD chip index reserved for this session.
    #[arg(long, value_name = "INDEX", default_value_t = 0)]
    machine_npu_chip: u8,
    /// Pinned RNGD bootloader image accepted by the session hash check.
    #[arg(long, value_name = "FILE")]
    machine_npu_bootloader: Option<PathBuf>,
    /// Pinned RNGD firmware image accepted by the session hash check.
    #[arg(long, value_name = "FILE")]
    machine_npu_firmware: Option<PathBuf>,
    /// Deadline in seconds for each device IPC exchange.
    #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_TIMEOUT_SECONDS)]
    machine_npu_timeout_s: u64,
    /// Device arena address of the bound input tensor.
    #[arg(long, value_name = "ADDRESS", value_parser = device_address, default_value_t = DEFAULT_DEVICE_INPUT)]
    machine_npu_device_input: u64,
    /// Device arena address of the bound output tensor.
    #[arg(long, value_name = "ADDRESS", value_parser = device_address, default_value_t = DEFAULT_DEVICE_OUTPUT)]
    machine_npu_device_output: u64,
    /// Device arena address of the bound scratch tensor.
    #[arg(long, value_name = "ADDRESS", value_parser = device_address, default_value_t = DEFAULT_DEVICE_SCRATCH)]
    machine_npu_device_scratch: u64,
    /// Guest linear-memory address of the input tensor.
    #[arg(long, value_name = "ADDRESS", value_parser = guest_address, default_value_t = DEFAULT_GUEST_INPUT)]
    machine_npu_guest_input: u32,
    /// Guest linear-memory address of the output tensor.
    #[arg(long, value_name = "ADDRESS", value_parser = guest_address, default_value_t = DEFAULT_GUEST_OUTPUT)]
    machine_npu_guest_output: u32,
    /// Guest linear-memory address of the scratch tensor.
    #[arg(long, value_name = "ADDRESS", value_parser = guest_address, default_value_t = DEFAULT_GUEST_SCRATCH)]
    machine_npu_guest_scratch: u32,
}

pub(super) struct Artifact<'a> {
    pub program: &'a Program,
    pub registers: &'a [RegisterValue],
}
pub(super) struct Execution<'a> {
    pub program: &'a Program,
    pub registers: &'a [RegisterValue],
    pub memory_output: Option<&'a Path>,
    pub samples: usize,
}
struct Bound<'a> {
    program: &'a Program,
    registers: &'a [RegisterValue],
    memory_output: Option<&'a Path>,
    samples: usize,
    bindings: Bindings,
}

fn place(
    machine: &mut NpuMachine<'_>,
    registers: &[RegisterValue],
) -> Result<()> {
    machine.registers().fill(0);
    for RegisterValue { register, value } in registers.iter().copied() {
        let Some(slot) =
            machine.registers().get_mut(usize::from(register.number()))
        else {
            bail!(
                InvalidInput,
                "{register:?} is outside the RNGD register file"
            )
        };
        *slot = value;
    }
    Ok(())
}

impl Options {
    fn selected(&self) -> bool {
        self.machine_npu_chip != 0
            || self.machine_npu_bootloader.is_some()
            || self.machine_npu_firmware.is_some()
            || self.machine_npu_timeout_s != DEFAULT_TIMEOUT_SECONDS
            || self.machine_npu_device_input != DEFAULT_DEVICE_INPUT
            || self.machine_npu_device_output != DEFAULT_DEVICE_OUTPUT
            || self.machine_npu_device_scratch != DEFAULT_DEVICE_SCRATCH
            || self.machine_npu_guest_input != DEFAULT_GUEST_INPUT
            || self.machine_npu_guest_output != DEFAULT_GUEST_OUTPUT
            || self.machine_npu_guest_scratch != DEFAULT_GUEST_SCRATCH
    }

    pub(super) fn validate(&self, target: Target) -> Result<()> {
        if target != Target::Rngd && self.selected() {
            bail!(
                InvalidInput,
                "RNGD session and tensor binding options require --machine rngd"
            )
        }
        if self.machine_npu_timeout_s == 0 || self.machine_npu_timeout_s > 60 {
            bail!(
                InvalidInput,
                "the RNGD device deadline is 1 through 60 seconds"
            )
        }
        Ok(())
    }

    fn bindings(&self) -> Bindings {
        Bindings {
            input: TensorWindow {
                guest: self.machine_npu_guest_input,
                device: self.machine_npu_device_input,
            },
            output: TensorWindow {
                guest: self.machine_npu_guest_output,
                device: self.machine_npu_device_output,
            },
            scratch: TensorWindow {
                guest: self.machine_npu_guest_scratch,
                device: self.machine_npu_device_scratch,
            },
        }
    }

    /// Lower the reachable records into one directly encoded RNGD task image.
    pub(super) fn artifact(&self, artifact: Artifact<'_>) -> Result<Vec<u8>> {
        let Artifact { program, registers } = artifact;
        let mut object = vec![0; OBJECT_BYTES];
        let mut pending = vec![Selected::Empty; PENDING_SELECTIONS];
        let mut machine =
            NpuMachine::new(self.bindings(), &mut object, &mut pending)?;
        place(&mut machine, registers)?;
        program.emit(&mut machine)?;
        Ok(machine.emitted().to_vec())
    }

    pub(super) fn execute(&self, execution: Execution<'_>) -> Result<Vec<f64>> {
        let Execution {
            program,
            registers,
            memory_output,
            samples,
        } = execution;
        if samples == 0 {
            bail!(InvalidInput, "an RNGD execution needs samples")
        }
        self.bound(Bound {
            program,
            registers,
            memory_output,
            samples,
            bindings: self.bindings(),
        })
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn bound(&self, bound: Bound<'_>) -> Result<Vec<f64>> {
        use polytime_machine_npu::arch::furiosa::rngd::runtime::Session;

        let Bound {
            program,
            registers,
            memory_output,
            samples,
            bindings,
        } = bound;
        let (Some(bootloader), Some(firmware)) = (
            self.machine_npu_bootloader.as_deref(),
            self.machine_npu_firmware.as_deref(),
        ) else {
            bail!(
                InvalidInput,
                "an RNGD session needs --machine-npu-bootloader and --machine-npu-firmware"
            )
        };
        let bootloader = std::fs::read(bootloader)?;
        let firmware = std::fs::read(firmware)?;
        let mut session = match Session::open(
            self.machine_npu_chip,
            &bootloader,
            &firmware,
            std::time::Duration::from_secs(self.machine_npu_timeout_s),
        ) {
            Ok(session) => session,
            Err(error) => bail!(
                Unsupported,
                "no RNGD session on chip {}: {error}",
                self.machine_npu_chip
            ),
        };
        let mut object = vec![0; OBJECT_BYTES];
        let mut pending = vec![Selected::Empty; PENDING_SELECTIONS];
        let mut memory = program.memory.clone();
        let mut machine =
            NpuMachine::new(bindings, &mut object, &mut pending)?
                .with_session(&mut session, &mut memory)?;
        place(&mut machine, registers)?;
        program.emit(&mut machine)?;
        let mut timings = Vec::with_capacity(samples);
        for _ in 0..samples {
            let started = std::time::Instant::now();
            std::hint::black_box(machine.enter(program.entry)?);
            timings.push(started.elapsed().as_secs_f64() * 1_000_000_000.0);
        }
        if let Some(output) = memory_output {
            std::fs::write(output, machine.linear())?;
        }
        #[cfg(feature = "tracing")]
        tracing::info!(
            record = program.entry,
            chip = self.machine_npu_chip,
            samples,
            "RNGD record completed"
        );
        Ok(timings)
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    fn bound(&self, bound: Bound<'_>) -> Result<Vec<f64>> {
        let Bound { .. } = bound;
        bail!(
            Unsupported,
            "an RNGD session is bound on Linux x86_64; this host reaches no device"
        )
    }
}
