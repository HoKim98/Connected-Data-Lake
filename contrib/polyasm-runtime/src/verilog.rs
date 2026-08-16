extern crate alloc;

mod elaborate;
mod execution;
mod lexer;
mod model;
mod parser;
mod syntax;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use polyasm_compiler::{
    emit::{FpgaBoard, VerilogEmitter},
    graph::Function,
};

use crate::{
    error::{Error, ErrorKind, Result},
    memory::GuestMemory,
    value::Value,
};

/// Result of one cycle-accounted execution of emitted Verilog semantics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerilogExecution {
    cycles: u64,
    outputs: Vec<Value>,
}

impl VerilogExecution {
    /// Returns the emitted RTL's observable execution-cycle contract.
    ///
    /// Pure combinational modules use their board static schedule. Modules
    /// containing atomics report request-acceptance through `ready`, including
    /// the emitted request-launch and completion-handshake cycles.
    #[inline]
    pub const fn cycles(&self) -> u64 {
        self.cycles
    }

    /// Returns function results in signature order.
    #[inline]
    pub fn outputs(&self) -> &[Value] {
        &self.outputs
    }

    /// Consumes the execution record and returns its values.
    #[inline]
    pub fn into_outputs(self) -> Vec<Value> {
        self.outputs
    }
}

/// Internally implemented emulator for the exact subset emitted as Verilog.
///
/// Admission emits the board RTL with [`VerilogEmitter`], then the internal
/// Verilog parser elaborates every emitted assignment, output binding, atomic
/// launch, and timing parameter. Execution consumes only that design; it
/// never reinterprets the source graph. The source graph is used solely as an
/// independent typed contract that must match the parsed design exactly.
/// This remains usable in `no_std` environments and uses no external Verilog
/// simulator, process, or `libc` call. External simulators are test-only
/// oracles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerilogEmulator {
    board: FpgaBoard,
}

impl VerilogEmulator {
    /// Creates an emulator for one stable FPGA board contract.
    #[inline]
    pub const fn new(board: FpgaBoard) -> Self {
        Self { board }
    }

    /// Returns the emulated board contract.
    #[inline]
    pub const fn board(&self) -> &FpgaBoard {
        &self.board
    }

    /// Executes only functions accepted by the corresponding Verilog emitter.
    pub fn execute<M>(
        &self,
        function: &Function,
        inputs: &[Value],
        memory: &mut M,
    ) -> Result<VerilogExecution>
    where
        M: GuestMemory + ?Sized,
    {
        let source = VerilogEmitter::new(self.board)
            .emit(function)
            .map_err(|_| failure(ErrorKind::UnsupportedInstruction, 0))?;
        let design = elaborate::parse(&source, function)?;
        if design.clock_hz != self.board.clock().clock_hz() {
            return Err(failure(ErrorKind::InvalidModule, 0));
        }
        elaborate::verify_contract(&design, function)?;
        let (cycles, outputs) =
            execution::execute(&design, function, inputs, memory)?;
        Ok(VerilogExecution { cycles, outputs })
    }
}

#[inline]
pub(super) fn failure(kind: ErrorKind, pc: usize) -> Error {
    Error::new(kind, u32::MAX, pc as u32)
}
