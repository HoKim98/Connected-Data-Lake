//! The two PE backends behind one interface: the emulated PE
//! (`polydoom-rngd-emulate`, Unicorn) and the real PE over the own driver
//! (`polydoom-rngd-device`). Both hold one HBM arena and run the launcher
//! with launch words.

use std::time::Instant;

use polydoom_rngd_emulate::{Hooks, PeEmulator};

use crate::launch;

/// What one launch cost.
#[derive(Clone, Debug, Default)]
pub struct CallStats {
    /// Wall seconds of the launch as the host saw it.
    pub seconds: f64,
    /// Emulated AArch64 instructions (0 on the device).
    pub instructions: u64,
    /// Device-memory HBM loads and stores (emulator).
    pub hbm_loads: u64,
    pub hbm_stores: u64,
    /// Loads and stores through the write-back HBM alias (emulator).
    pub cached_loads: u64,
    pub cached_stores: u64,
    /// `exit` for a completed launch; otherwise the stop reason.
    pub reason: String,
    pub pc: u64,
    pub fault_address: u64,
}

pub trait Pe {
    fn name(&self) -> &'static str;
    /// PE physical address of arena byte 0.
    fn arena_base(&self) -> u64;
    fn write(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String>;
    fn read(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String>;
    fn launch(&mut self, words: &[u64]) -> Result<CallStats, String>;
}

/// Emulated PE: the arena starts at the HBM window base; every launch copies
/// the launcher to PE-local 0 the way the own bootstrap does.
pub struct Emulated {
    pe: PeEmulator,
    program: Vec<u8>,
    pub max_instructions: u64,
}

impl Emulated {
    pub fn new(
        arena_bytes: u64,
        hooks: Hooks,
        max_instructions: u64,
    ) -> Result<Self, String> {
        let pe = PeEmulator::with_hooks(arena_bytes, hooks)?;
        Ok(Self {
            pe,
            program: launch::launcher_bytes(),
            max_instructions,
        })
    }
}

impl Pe for Emulated {
    fn name(&self) -> &'static str {
        "emulate"
    }

    fn arena_base(&self) -> u64 {
        polydoom_rngd_emulate::HBM_BASE
    }

    fn write(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String> {
        self.pe.write(self.arena_base() + offset, bytes)
    }

    fn read(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String> {
        self.pe.read(self.arena_base() + offset, out)
    }

    fn launch(&mut self, words: &[u64]) -> Result<CallStats, String> {
        let started = Instant::now();
        let exit =
            self.pe
                .launch(&self.program, 0, words, self.max_instructions)?;
        Ok(CallStats {
            seconds: started.elapsed().as_secs_f64(),
            instructions: exit.instructions,
            hbm_loads: exit.hbm_loads,
            hbm_stores: exit.hbm_stores,
            cached_loads: exit.cached_loads,
            cached_stores: exit.cached_stores,
            reason: exit.reason,
            pc: exit.pc,
            fault_address: exit.fault_address,
        })
    }
}

/// Real PE over the own driver: one GiB-aligned HBM region, the stub
/// (launcher) resident as task [`polydoom_rngd_device::STUB_TASK`], one Run
/// per launch.
#[cfg(feature = "device")]
pub struct Device {
    pe: polydoom_rngd_device::PeDevice,
}

#[cfg(feature = "device")]
impl Device {
    pub fn open(
        config: polydoom_rngd_device::DeviceConfig,
    ) -> Result<Self, String> {
        let mut pe = polydoom_rngd_device::PeDevice::open(config)
            .map_err(|error| format!("device open: {error}"))?;
        pe.load_stub(&launch::launcher_bytes())
            .map_err(|error| format!("stub load: {error}"))?;
        eprintln!(
            "polydoom-rngd: device region {:#x}+{:#x}, write-back alias {:#x}, stub task {}",
            pe.region_base(),
            pe.region_bytes(),
            launch::alias(pe.region_base()),
            polydoom_rngd_device::STUB_TASK
        );
        Ok(Self { pe })
    }
}

#[cfg(feature = "device")]
impl Pe for Device {
    fn name(&self) -> &'static str {
        "device"
    }

    fn arena_base(&self) -> u64 {
        self.pe.region_base()
    }

    fn write(&mut self, offset: u64, bytes: &[u8]) -> Result<(), String> {
        self.pe
            .write_linear(offset, bytes)
            .map_err(|error| format!("device write {offset:#x}: {error}"))
    }

    fn read(&mut self, offset: u64, out: &mut [u8]) -> Result<(), String> {
        self.pe
            .read_linear(offset, out)
            .map_err(|error| format!("device read {offset:#x}: {error}"))
    }

    fn launch(&mut self, words: &[u64]) -> Result<CallStats, String> {
        let started = Instant::now();
        let status = self.pe.call(words);
        Ok(CallStats {
            seconds: started.elapsed().as_secs_f64(),
            reason: status.reason(),
            ..CallStats::default()
        })
    }
}
