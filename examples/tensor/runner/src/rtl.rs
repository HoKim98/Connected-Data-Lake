//! The Icarus Verilog bench around a `polytime_top` circuit and the memory
//! image it loads.

use std::{fmt::Write as _, io::Write, path::PathBuf};

use clap::Args;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    math::consts::{BENCH_RTL_CYCLES, ONE},
    result::Result,
};
use wasm_direct_example_tensor_guest::kernels;

use crate::consts::{
    DEFAULT_ARGUMENT, DEFAULT_RTL_BENCH, DEFAULT_RTL_HEX, RTL_BENCH,
};

/// Options of the RTL command.
#[derive(Clone, Debug, Args)]
pub struct Rtl {
    /// Initial linear memory, as `polytime --memory` writes it.
    memory: PathBuf,
    /// Record the circuit enters, as `inspect` lists it.
    record: u32,
    /// Integer argument the circuit receives.
    #[arg(long, default_value_t = DEFAULT_ARGUMENT)]
    argument: u64,
    /// Clock cycles the simulation runs at most.
    #[arg(long, default_value_t = BENCH_RTL_CYCLES)]
    cycles: u64,
    /// Verilog bench the command writes.
    #[arg(long, default_value = DEFAULT_RTL_BENCH)]
    bench: PathBuf,
    /// Hexadecimal memory image the bench loads.
    #[arg(long, default_value = DEFAULT_RTL_HEX)]
    hex: PathBuf,
}

impl Rtl {
    /// Writes the bench and its memory image, and the native value of the
    /// combined workload the simulation's status line sits beside.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let hex = self.hex.to_str().ok_or(ErrorKind::InvalidInput)?;
        if hex.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
            bail!(InvalidInput, "the hex path reads as a plain Verilog string")
        }
        let memory = std::fs::read(&self.memory)?;
        let Some(last) = memory.len().checked_sub(ONE) else {
            bail!(InvalidInput, "the initial memory holds at least one byte")
        };
        let populated = memory
            .iter()
            .rposition(|byte| *byte != u8::MIN)
            .map_or(ONE, |index| index + ONE);
        let mut image = String::new();
        for byte in memory.get(..populated).ok_or(ErrorKind::InvalidData)? {
            writeln!(image, "{byte:02x}")
                .map_err(|_| ErrorKind::OutOfMemory)?;
        }
        std::fs::write(&self.hex, image)?;
        let bench = RTL_BENCH
            .replace("{last}", &last.to_string())
            .replace("{length}", &memory.len().to_string())
            .replace("{populated_last}", &(populated - ONE).to_string())
            .replace("{record}", &self.record.to_string())
            .replace("{argument}", &self.argument.to_string())
            .replace("{cycles}", &self.cycles.to_string())
            .replace("{hex}", hex);
        std::fs::write(&self.bench, bench)?;
        let native = kernels::combined();
        writeln!(
            output,
            "{{\"bench\":\"{}\",\"hex\":\"{hex}\",\"record\":{},\
             \"native\":{native}}}",
            self.bench.display(),
            self.record,
        )?;
        Ok(())
    }
}
