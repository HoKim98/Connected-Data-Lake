extern crate alloc;

use alloc::{format, string::String, vec};
use core::fmt::Write;

use polyasm_format::board::{self, FpgaBoard as BoardAbi};
pub use polyasm_format::board::{AtomicImplementation, FPGA_TARGET_NAMES};

use crate::{
    capability::{
        AnalysisHints, Capability, CapabilityReport, FunctionAnalyzer,
        InstructionClass, MachineClockHint,
    },
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, BinaryOperator, ByteOrder, CompareOperator, Function,
        Immediate, Instruction, MemoryAddress, MemoryWidth, Operand,
        Terminator, UnaryOperator, signed_integer_division_operators,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};
use ::wasm_direct_core::primitive::{SignedPrimitive};

const FPGA_LINEAR_MEMORY_BYTES: u32 = ::polyasm::PAGE_SIZE as u32;

macro_rules! emitln {
    ($output:expr $(, $argument:expr)* $(,)?) => {
        writeln!($output $(, $argument)*)
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))
    };
}

macro_rules! verilog_returns {
    ($terminator:expr) => {
        match $terminator {
            Terminator::Return(returns) => returns,
            Terminator::PortableFallback { .. } | Terminator::Unreachable => {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            Terminator::Jump(_) | Terminator::Branch { .. } => {
                return Err(Error::new(ErrorKind::InvalidControlFlow));
            }
        }
    };
}

/// One registered board-specific timing and atomic contract.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FpgaBoard {
    abi: &'static BoardAbi,
}

impl FpgaBoard {
    /// Resolves a stable board target to its immutable ABI contract.
    #[inline]
    pub fn from_target(name: &str) -> Option<Self> {
        board::from_target(name).map(|abi| Self { abi })
    }

    /// Returns the shared immutable board ABI.
    #[inline]
    pub const fn abi(&self) -> &'static BoardAbi {
        self.abi
    }

    /// Returns the mandatory atomic implementation.
    #[inline]
    pub const fn atomic(&self) -> AtomicImplementation {
        self.abi.atomic()
    }

    /// Returns the exact machine-clock hint derived from the shared ABI.
    #[inline]
    pub const fn clock(&self) -> MachineClockHint {
        MachineClockHint::from_fpga_board(self.abi)
    }

    /// Returns the stable target name.
    #[inline]
    pub const fn target(&self) -> &'static str {
        self.abi.target()
    }
}

/// Emits a pure straight-line function and a board atomic unit as Verilog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerilogEmitter {
    board: FpgaBoard,
}

impl VerilogEmitter {
    /// Creates a board-specific Verilog emitter.
    #[inline]
    pub const fn new(board: FpgaBoard) -> Self {
        Self { board }
    }

    /// Returns the board target.
    #[inline]
    pub const fn board(&self) -> &FpgaBoard {
        &self.board
    }

    /// Emits synthesizable Verilog and a mandatory atomic primitive.
    pub fn emit(&self, function: &Function) -> Result<String> {
        self.admit(function)?;
        let canonical = super::canonicalize_aot(function, 1)?;
        self.emit_canonical(&canonical)
    }

    fn admit(&self, function: &Function) -> Result<CapabilityReport> {
        let report = FunctionAnalyzer.analyze(
            function,
            AnalysisHints {
                machine_clock: Some(self.board.clock()),
            },
        )?;
        if !report.proves(Capability::Verilog) {
            return Err(Error::new(ErrorKind::TargetIneligible));
        }
        Ok(report)
    }

    fn emit_canonical(
        &self,
        canonical: &super::CanonicalAotFunction,
    ) -> Result<String> {
        if canonical.memory_pages() != 1 {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let function = canonical.function();
        let report = self.admit(function)?;
        let static_cycles = static_cycles(function, self.board.clock())?;
        if report.static_cycles() != Some(static_cycles) {
            return Err(Error::new(ErrorKind::MissingMachineClock));
        }
        let block = &function.blocks[function.entry.to_usize()];
        let returns = verilog_returns!(&block.terminator);
        let module_name = format!(
            "polyasm_{}_{}",
            identifier(self.board.target()),
            identifier(&function.name)
        );
        if block.instructions.iter().any(|instruction| {
            matches!(instruction, Instruction::Atomic { .. })
        }) {
            return emit_atomic_function(
                function,
                block,
                returns,
                &module_name,
                &self.board,
                static_cycles,
            );
        }
        let mut output = String::new();
        let mut ports = vec![
            String::from("input wire clk"),
            String::from("input wire reset_n"),
        ];
        for (index, &ty) in function.signature.params.iter().enumerate() {
            ports.push(format!("input wire [{}:0] in_{index}", ty.width() - 1));
        }
        for (index, &register) in returns.iter().enumerate() {
            let ty = function.registers[register.to_usize()];
            ports.push(format!(
                "output wire [{}:0] out_{index}",
                ty.width() - 1
            ));
        }
        emitln!(&mut output, "module {module_name} (")?;
        for (index, port) in ports.iter().enumerate() {
            emitln!(
                &mut output,
                "    {port}{}",
                if index + 1 == ports.len() { "" } else { "," }
            )?;
        }
        emitln!(&mut output, ");")?;
        emitln!(
            &mut output,
            "localparam [63:0] POLYASM_CLOCK_HZ = 64'd{};",
            self.board.clock().clock_hz()
        )?;
        emitln!(
            &mut output,
            "localparam [63:0] POLYASM_STATIC_CYCLES = 64'd{static_cycles};"
        )?;
        for (register, &ty) in function.registers.iter().enumerate() {
            if register < function.signature.params.len() {
                emitln!(
                    &mut output,
                    "wire [{}:0] r{register} = in_{register};",
                    ty.width() - 1
                )?;
            } else {
                emitln!(
                    &mut output,
                    "wire [{}:0] r{register};",
                    ty.width() - 1
                )?;
            }
        }
        let mut defined = vec![false; function.registers.len()];
        defined[..function.signature.params.len()].fill(true);
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            if let Some((dst, expression)) =
                lower_ssa_instruction(instruction, &mut defined).map_err(
                    |error| error.at_instruction_index(instruction_index),
                )?
            {
                emitln!(&mut output, "assign r{dst} = {expression};")?;
            }
        }
        for (index, &register) in returns.iter().enumerate() {
            if !defined[register.to_usize()] {
                return Err(Error::new(ErrorKind::InvalidRegister));
            }
            emitln!(&mut output, "assign out_{index} = r{register};")?;
        }
        emitln!(&mut output, "endmodule")?;
        emit_atomic_module(
            &module_name,
            self.board.clock().clock_hz(),
            self.board.abi().cycles(InstructionClass::Atomic),
            self.board.atomic(),
            &mut output,
        )?;
        Ok(output)
    }
}

pub(crate) fn validate_program(function: &Function) -> Result<()> {
    let block = function
        .blocks
        .get(function.entry.to_usize())
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    let returns = verilog_returns!(&block.terminator);
    let mut defined = vec![false; function.registers.len()];
    defined[..function.signature.params.len()].fill(true);
    for (instruction_index, instruction) in
        block.instructions.iter().enumerate()
    {
        validate_ssa_instruction(function, instruction, &mut defined)
            .map_err(|error| error.at_instruction_index(instruction_index))?;
    }
    if returns.iter().any(|&register| !defined[register.to_usize()]) {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    Ok(())
}

fn validate_ssa_instruction(
    function: &Function,
    instruction: &Instruction,
    defined: &mut [bool],
) -> Result<()> {
    if matches!(instruction, Instruction::Nop) {
        return Ok(());
    }
    ensure_ssa_inputs(instruction, defined)?;
    let dst = match instruction {
        Instruction::Atomic {
            operator,
            width,
            dst,
            address,
            src,
            expected,
            ..
        } => {
            validate_atomic(
                function, *operator, *width, *dst, *address, *src, *expected,
            )?;
            if !operator.defines_destination() {
                return Ok(());
            }
            *dst
        }
        _ => verilog_instruction(instruction)?.0,
    };
    if defined[dst.to_usize()] {
        return Err(Error::new(ErrorKind::DuplicateDefinition));
    }
    defined[dst.to_usize()] = true;
    Ok(())
}

fn lower_ssa_instruction(
    instruction: &Instruction,
    defined: &mut [bool],
) -> Result<Option<(u16, String)>> {
    if matches!(instruction, Instruction::Nop) {
        return Ok(None);
    }
    ensure_ssa_inputs(instruction, defined)?;
    let (dst, expression) = verilog_instruction(instruction)?;
    if defined[dst.to_usize()] {
        return Err(Error::new(ErrorKind::DuplicateDefinition));
    }
    defined[dst.to_usize()] = true;
    Ok(Some((dst, expression)))
}

fn validate_atomic(
    function: &Function,
    operator: AtomicOperator,
    width: MemoryWidth,
    dst: u16,
    address: MemoryAddress,
    src: u16,
    expected: Option<u16>,
) -> Result<()> {
    if matches!(width, MemoryWidth::U8 | MemoryWidth::U16) {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let bytes = u32::from(width.bytes());
    let MemoryAddress::Fixed(address) = address else {
        return Err(Error::new(ErrorKind::InvalidMemory));
    };
    if !address.is_multiple_of(bytes)
        || address
            .checked_add(bytes)
            .is_none_or(|end| end > FPGA_LINEAR_MEMORY_BYTES)
    {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let expected_required = operator == AtomicOperator::CompareExchange;
    if expected.is_some() != expected_required {
        return Err(Error::new(ErrorKind::InvalidRegister));
    }
    // A load names no source and a store names no destination, so the width is
    // measured against whichever register the operator actually uses.
    let value = if operator.defines_destination() {
        dst
    } else {
        src
    };
    let ty = function.registers[value.to_usize()];
    if !matches!(
        ty,
        crate::graph::ValueType::U32 | crate::graph::ValueType::U64
    ) || ty.width() / 8 != bytes as u8
    {
        return Err(Error::new(ErrorKind::InvalidSignature));
    }
    Ok(())
}

fn ensure_ssa_inputs(
    instruction: &Instruction,
    defined: &[bool],
) -> Result<()> {
    let mut invalid = false;
    instruction.visit_inputs(|register| {
        invalid |= !defined[register.to_usize()];
    });
    if invalid {
        Err(Error::new(ErrorKind::InvalidRegister))
    } else {
        Ok(())
    }
}

fn verilog_instruction(instruction: &Instruction) -> Result<(u16, String)> {
    match instruction {
        Instruction::Nop => Err(Error::new(ErrorKind::UnsupportedOpcode)),
        Instruction::Const { dst, value } => {
            Ok((*dst, verilog_immediate(*value)?))
        }
        Instruction::Move { dst, src } => Ok((*dst, format!("r{src}"))),
        Instruction::Unary {
            operator, dst, src, ..
        } => Ok((
            *dst,
            match operator {
                UnaryOperator::Not => format!("~r{src}"),
                UnaryOperator::Neg => format!("-r{src}"),
                UnaryOperator::Reinterpret(_) => {
                    return Err(Error::new(ErrorKind::UnsupportedOpcode));
                }
            },
        )),
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            validate_divisor(*operator, *rhs)?;
            let lhs = verilog_operand(*lhs)?;
            let rhs = verilog_operand(*rhs)?;
            let shift = format!("({rhs} & {}'d{})", ty.width(), ty.width() - 1);
            let expression = match operator {
                BinaryOperator::Add => format!("({lhs} + {rhs})"),
                BinaryOperator::Sub => format!("({lhs} - {rhs})"),
                BinaryOperator::Mul => format!("({lhs} * {rhs})"),
                BinaryOperator::DivSigned => {
                    format!("($signed({lhs}) / $signed({rhs}))")
                }
                BinaryOperator::DivUnsigned => format!("({lhs} / {rhs})"),
                BinaryOperator::RemSigned => {
                    format!("($signed({lhs}) % $signed({rhs}))")
                }
                BinaryOperator::RemUnsigned => format!("({lhs} % {rhs})"),
                BinaryOperator::And => format!("({lhs} & {rhs})"),
                BinaryOperator::Or => format!("({lhs} | {rhs})"),
                BinaryOperator::Xor => format!("({lhs} ^ {rhs})"),
                BinaryOperator::ShiftLeft => format!("({lhs} << {shift})"),
                BinaryOperator::ShiftRightSigned => {
                    format!("($signed({lhs}) >>> {shift})")
                }
                BinaryOperator::ShiftRightUnsigned => {
                    format!("({lhs} >> {shift})")
                }
            };
            Ok((*dst, expression))
        }
        Instruction::Compare {
            operator,
            dst,
            lhs,
            rhs,
            ..
        } => {
            let lhs = verilog_operand(*lhs)?;
            let rhs = verilog_operand(*rhs)?;
            let expression = match operator {
                CompareOperator::Equal => format!("({lhs} == {rhs})"),
                CompareOperator::NotEqual => format!("({lhs} != {rhs})"),
                CompareOperator::LessSigned => {
                    format!("($signed({lhs}) < $signed({rhs}))")
                }
                CompareOperator::LessUnsigned => format!("({lhs} < {rhs})"),
                CompareOperator::LessOrEqualSigned => {
                    format!("($signed({lhs}) <= $signed({rhs}))")
                }
                CompareOperator::LessOrEqualUnsigned => {
                    format!("({lhs} <= {rhs})")
                }
                CompareOperator::GreaterSigned => {
                    format!("($signed({lhs}) > $signed({rhs}))")
                }
                CompareOperator::GreaterUnsigned => format!("({lhs} > {rhs})"),
                CompareOperator::GreaterOrEqualSigned => {
                    format!("($signed({lhs}) >= $signed({rhs}))")
                }
                CompareOperator::GreaterOrEqualUnsigned => {
                    format!("({lhs} >= {rhs})")
                }
            };
            Ok((*dst, expression))
        }
        Instruction::Select {
            dst,
            condition,
            when_true,
            when_false,
            ..
        } => Ok((
            *dst,
            format!("(r{condition} ? r{when_true} : r{when_false})"),
        )),
        Instruction::Load { .. }
        | Instruction::Store { .. }
        | Instruction::Atomic { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::MemorySize { .. }
        | Instruction::HeapAlloc { .. } => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn verilog_operand(operand: Operand) -> Result<String> {
    match operand {
        Operand::Register(register) => Ok(format!("r{register}")),
        Operand::Immediate(value) => verilog_immediate(value),
    }
}

fn verilog_immediate(value: Immediate) -> Result<String> {
    match value {
        Immediate::I32(value) => {
            Ok(format!("32'h{:08x}", value.to_unsigned()))
        }
        Immediate::I64(value) => Ok(format!("64'h{:016x}", value.to_u64())),
        Immediate::U32(value) => Ok(format!("32'h{value:08x}")),
        Immediate::U64(value) => Ok(format!("64'h{value:016x}")),
        Immediate::F32(_) | Immediate::F64(_) => {
            Err(Error::new(ErrorKind::UnsupportedOpcode))
        }
    }
}

fn validate_divisor(operator: BinaryOperator, rhs: Operand) -> Result<()> {
    let signed = matches!(operator, signed_integer_division_operators!());
    if !signed
        && !matches!(
            operator,
            BinaryOperator::DivUnsigned | BinaryOperator::RemUnsigned
        )
    {
        return Ok(());
    }
    let Operand::Immediate(value) = rhs else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    let Some((zero, negative_one)) = value.integer_divisor_flags() else {
        return Err(Error::new(ErrorKind::UnsupportedOpcode));
    };
    if zero || (signed && negative_one) {
        Err(Error::new(ErrorKind::InvalidImmediate))
    } else {
        Ok(())
    }
}

fn static_cycles(function: &Function, clock: MachineClockHint) -> Result<u64> {
    let block = &function.blocks[function.entry.to_usize()];
    let mut total = 0_u64;
    for instruction in &block.instructions {
        let class = match instruction {
            Instruction::Nop | Instruction::Const { .. } => {
                crate::capability::InstructionClass::Constant
            }
            Instruction::Move { .. }
            | Instruction::Unary { .. }
            | Instruction::Binary { .. } => {
                crate::capability::InstructionClass::Integer
            }
            Instruction::Compare { .. } => {
                crate::capability::InstructionClass::Compare
            }
            Instruction::Select { .. } => {
                crate::capability::InstructionClass::Control
            }
            Instruction::Load { .. } | Instruction::Store { .. } => {
                crate::capability::InstructionClass::Memory
            }
            Instruction::Atomic { .. } => {
                crate::capability::InstructionClass::Atomic
            }
            Instruction::Call { .. } | Instruction::Syscall { .. } => {
                crate::capability::InstructionClass::Call
            }
            Instruction::MemoryGrow { .. }
            | Instruction::MemorySize { .. }
            | Instruction::HeapAlloc { .. } => {
                crate::capability::InstructionClass::Memory
            }
        };
        let cycles = clock
            .cycles(class)
            .filter(|&cycles| cycles != 0)
            .ok_or(Error::new(ErrorKind::MissingMachineClock))?;
        total = total
            .checked_add(u64::from(cycles))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    let control = clock
        .cycles(crate::capability::InstructionClass::Control)
        .filter(|&cycles| cycles != 0)
        .ok_or(Error::new(ErrorKind::MissingMachineClock))?;
    total
        .checked_add(u64::from(control))
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
}

fn emit_atomic_function(
    function: &Function,
    block: &crate::graph::BasicBlock,
    returns: &[u16],
    module_name: &str,
    board: &FpgaBoard,
    static_cycles: u64,
) -> Result<String> {
    let atomics = block
        .instructions
        .iter()
        .filter(|instruction| matches!(instruction, Instruction::Atomic { .. }))
        .collect::<::alloc::vec::Vec<_>>();
    let mut output = String::new();
    let mut ports = vec![
        String::from("input wire clk"),
        String::from("input wire reset_n"),
        String::from("input wire request"),
    ];
    for (index, &ty) in function.signature.params.iter().enumerate() {
        ports.push(format!("input wire [{}:0] in_{index}", ty.width() - 1));
    }
    for (index, &register) in returns.iter().enumerate() {
        let ty = function.registers[register.to_usize()];
        ports.push(format!("output wire [{}:0] out_{index}", ty.width() - 1));
    }
    ports.push(String::from("output reg ready"));
    emitln!(&mut output, "module {module_name} (")?;
    for (index, port) in ports.iter().enumerate() {
        emitln!(
            &mut output,
            "    {port}{}",
            if index + 1 == ports.len() { "" } else { "," }
        )?;
    }
    emitln!(&mut output, ");")?;
    emitln!(
        &mut output,
        "localparam [63:0] POLYASM_CLOCK_HZ = 64'd{};",
        board.clock().clock_hz()
    )?;
    emitln!(
        &mut output,
        "localparam [63:0] POLYASM_STATIC_CYCLES = 64'd{static_cycles};"
    )?;

    let mut atomic_destinations = vec![false; function.registers.len()];
    for instruction in &atomics {
        if let Instruction::Atomic { operator, dst, .. } = instruction
            && operator.defines_destination()
        {
            atomic_destinations[dst.to_usize()] = true;
        }
    }
    for (register, &ty) in function.registers.iter().enumerate() {
        if register < function.signature.params.len()
            || atomic_destinations[register]
        {
            emitln!(&mut output, "reg [{}:0] r{register};", ty.width() - 1)?;
        } else {
            emitln!(&mut output, "wire [{}:0] r{register};", ty.width() - 1)?;
        }
    }
    let mut defined = vec![false; function.registers.len()];
    defined[..function.signature.params.len()].fill(true);
    for (instruction_index, instruction) in
        block.instructions.iter().enumerate()
    {
        if matches!(instruction, Instruction::Atomic { .. }) {
            validate_ssa_instruction(function, instruction, &mut defined)
                .map_err(|error| {
                    error.at_instruction_index(instruction_index)
                })?;
        } else if let Some((dst, expression)) =
            lower_ssa_instruction(instruction, &mut defined).map_err(
                |error| error.at_instruction_index(instruction_index),
            )?
        {
            emitln!(&mut output, "assign r{dst} = {expression};")?;
        }
    }
    for (index, &register) in returns.iter().enumerate() {
        if !defined[register.to_usize()] {
            return Err(Error::new(ErrorKind::InvalidRegister));
        }
        emitln!(&mut output, "assign out_{index} = r{register};")?;
    }

    emitln!(&mut output, "reg atomic_busy;")?;
    emitln!(&mut output, "reg atomic_launch_pending;")?;
    emitln!(&mut output, "reg [31:0] atomic_step;")?;
    emitln!(&mut output, "reg atomic_request;")?;
    emitln!(&mut output, "reg [2:0] atomic_operation;")?;
    emitln!(&mut output, "reg atomic_width64;")?;
    emitln!(&mut output, "reg atomic_big_endian;")?;
    emitln!(&mut output, "reg [15:0] atomic_address;")?;
    emitln!(&mut output, "reg [63:0] atomic_operand;")?;
    emitln!(&mut output, "reg [63:0] atomic_expected;")?;
    emitln!(&mut output, "wire [63:0] atomic_old_value;")?;
    emitln!(&mut output, "wire atomic_ready;")?;
    emitln!(&mut output, "{module_name}_atomic atomic_unit (")?;
    emitln!(&mut output, "    .clk(clk),")?;
    emitln!(&mut output, "    .reset_n(reset_n),")?;
    emitln!(&mut output, "    .request(atomic_request),")?;
    emitln!(&mut output, "    .operation(atomic_operation),")?;
    emitln!(&mut output, "    .width64(atomic_width64),")?;
    emitln!(&mut output, "    .big_endian(atomic_big_endian),")?;
    emitln!(&mut output, "    .address(atomic_address),")?;
    emitln!(&mut output, "    .operand(atomic_operand),")?;
    emitln!(&mut output, "    .expected(atomic_expected),")?;
    emitln!(&mut output, "    .old_value(atomic_old_value),")?;
    emitln!(&mut output, "    .ready(atomic_ready)")?;
    emitln!(&mut output, ");")?;

    emitln!(&mut output, "always @(posedge clk) begin")?;
    emitln!(&mut output, "    if (!reset_n) begin")?;
    emitln!(&mut output, "        ready <= 1'b0;")?;
    emitln!(&mut output, "        atomic_busy <= 1'b0;")?;
    emitln!(&mut output, "        atomic_launch_pending <= 1'b0;")?;
    emitln!(&mut output, "        atomic_request <= 1'b0;")?;
    emitln!(&mut output, "        atomic_step <= 32'd0;")?;
    for register in 0..function.signature.params.len() {
        emitln!(&mut output, "        r{register} <= 'd0;")?;
    }
    for (register, atomic) in atomic_destinations.iter().enumerate() {
        if *atomic {
            emitln!(&mut output, "        r{register} <= 'd0;")?;
        }
    }
    emitln!(&mut output, "    end else begin")?;
    emitln!(&mut output, "        ready <= 1'b0;")?;
    emitln!(&mut output, "        atomic_request <= 1'b0;")?;
    emitln!(&mut output, "        if (!atomic_busy && request) begin")?;
    emitln!(&mut output, "            atomic_busy <= 1'b1;")?;
    emitln!(&mut output, "            atomic_launch_pending <= 1'b1;")?;
    emitln!(&mut output, "            atomic_step <= 32'd0;")?;
    for register in 0..function.signature.params.len() {
        emitln!(&mut output, "            r{register} <= in_{register};")?;
    }
    emitln!(
        &mut output,
        "        end else if (atomic_launch_pending) begin"
    )?;
    emitln!(&mut output, "            atomic_launch_pending <= 1'b0;")?;
    emitln!(&mut output, "            case (atomic_step)")?;
    for (step, instruction) in atomics.iter().enumerate() {
        emitln!(&mut output, "                32'd{step}: begin")?;
        emit_atomic_launch(&mut output, instruction, 20)?;
        emitln!(&mut output, "                end")?;
    }
    emitln!(&mut output, "                default: begin")?;
    emitln!(&mut output, "                    atomic_busy <= 1'b0;")?;
    emitln!(&mut output, "                end")?;
    emitln!(&mut output, "            endcase")?;
    emitln!(&mut output, "        end else if (atomic_ready) begin")?;
    emitln!(&mut output, "            case (atomic_step)")?;
    for (step, instruction) in atomics.iter().enumerate() {
        let Instruction::Atomic {
            operator,
            width,
            dst,
            ..
        } = instruction
        else {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        };
        emitln!(&mut output, "                32'd{step}: begin")?;
        if operator.defines_destination() {
            emitln!(
                &mut output,
                "                    r{dst} <= atomic_old_value[{}:0];",
                width.bytes() * 8 - 1
            )?;
        }
        if step + 1 < atomics.len() {
            emitln!(
                &mut output,
                "                    atomic_step <= 32'd{};",
                step + 1
            )?;
            emitln!(
                &mut output,
                "                    atomic_launch_pending <= 1'b1;"
            )?;
        } else {
            emitln!(&mut output, "                    atomic_busy <= 1'b0;")?;
            emitln!(&mut output, "                    ready <= 1'b1;")?;
        }
        emitln!(&mut output, "                end")?;
    }
    emitln!(&mut output, "                default: begin")?;
    emitln!(&mut output, "                    atomic_busy <= 1'b0;")?;
    emitln!(&mut output, "                end")?;
    emitln!(&mut output, "            endcase")?;
    emitln!(&mut output, "        end")?;
    emitln!(&mut output, "    end")?;
    emitln!(&mut output, "end")?;
    emitln!(&mut output, "endmodule")?;
    emit_atomic_module(
        module_name,
        board.clock().clock_hz(),
        board.abi().cycles(InstructionClass::Atomic),
        board.atomic(),
        &mut output,
    )?;
    Ok(output)
}

fn emit_atomic_launch(
    output: &mut String,
    instruction: &Instruction,
    indent: usize,
) -> Result<()> {
    let Instruction::Atomic {
        order,
        operator,
        width,
        address: MemoryAddress::Fixed(address),
        src,
        expected,
        ..
    } = instruction
    else {
        return Err(Error::new(ErrorKind::InvalidMemory));
    };
    let padding = " ".repeat(indent);
    emitln!(
        output,
        "{padding}atomic_operation <= 3'd{};",
        operator.wasm_marker()
    )?;
    emitln!(
        output,
        "{padding}atomic_width64 <= 1'b{};",
        u8::from(*width == MemoryWidth::U64)
    )?;
    emitln!(output, "{padding}atomic_address <= 16'd{address};")?;
    emitln!(
        output,
        "{padding}atomic_big_endian <= 1'b{};",
        u8::from(*order == ByteOrder::Big)
    )?;
    if operator.reads_source() {
        emitln!(output, "{padding}atomic_operand <= r{src};")?;
    } else {
        emitln!(output, "{padding}atomic_operand <= 64'd0;")?;
    }
    if let Some(expected) = expected {
        emitln!(output, "{padding}atomic_expected <= r{expected};")?;
    } else {
        emitln!(output, "{padding}atomic_expected <= 64'd0;")?;
    }
    emitln!(output, "{padding}atomic_request <= 1'b1;")?;
    Ok(())
}

fn emit_atomic_module(
    module_name: &str,
    clock_hz: u64,
    atomic_cycles: u16,
    implementation: AtomicImplementation,
    output: &mut String,
) -> Result<()> {
    emitln!(output)?;
    emitln!(output, "module {module_name}_atomic #(")?;
    emitln!(output, "    parameter ADDRESS_WIDTH = 16")?;
    emitln!(output, ") (")?;
    emitln!(output, "    input wire clk,")?;
    emitln!(output, "    input wire reset_n,")?;
    emitln!(output, "    input wire request,")?;
    emitln!(output, "    input wire [2:0] operation,")?;
    emitln!(output, "    input wire width64,")?;
    emitln!(output, "    input wire big_endian,")?;
    emitln!(output, "    input wire [15:0] address,")?;
    emitln!(output, "    input wire [63:0] operand,")?;
    emitln!(output, "    input wire [63:0] expected,")?;
    emitln!(output, "    output reg [63:0] old_value,")?;
    emitln!(output, "    output reg ready")?;
    emitln!(output, ");")?;
    emitln!(
        output,
        "localparam [63:0] POLYASM_CLOCK_HZ = 64'd{clock_hz};"
    )?;
    emitln!(
        output,
        "localparam [15:0] POLYASM_ATOMIC_CYCLES = 16'd{atomic_cycles};"
    )?;
    // LANG rule 12 puts the atomic unit in the board target, so the RAM
    // inference directive is the one this board's own vendor toolchain reads.
    match implementation {
        AtomicImplementation::Serialized => {}
        AtomicImplementation::InferredDualPort => {
            emitln!(output, "(* ram_style = \"block\" *)")?;
        }
        AtomicImplementation::InferredM20k => {
            emitln!(output, "(* ramstyle = \"M20K\" *)")?;
        }
    }
    emitln!(output, "reg [63:0] memory [0:8191];")?;
    emitln!(output, "reg busy;")?;
    emitln!(output, "reg [15:0] wait_cycles;")?;
    emitln!(output, "reg [2:0] captured_operation;")?;
    emitln!(output, "reg captured_width64;")?;
    emitln!(output, "reg captured_big_endian;")?;
    emitln!(output, "reg [15:0] captured_address;")?;
    emitln!(output, "reg [63:0] captured_operand;")?;
    emitln!(output, "reg [63:0] captured_expected;")?;
    emitln!(output, "reg captured_valid;")?;
    emitln!(
        output,
        "wire request_valid = width64 ? ((address[2:0] == 3'd0) && (address <= 16'd65528)) : ((address[1:0] == 2'd0) && (address <= 16'd65532));"
    )?;
    emitln!(
        output,
        "wire [12:0] captured_word_address = captured_address[15:3];"
    )?;
    emitln!(
        output,
        "wire [63:0] captured_word = memory[captured_word_address];"
    )?;
    emitln!(
        output,
        "wire [63:0] raw_current_value = captured_width64 ? captured_word : (captured_address[2] ? {{32'd0, captured_word[63:32]}} : {{32'd0, captured_word[31:0]}});"
    )?;
    emitln!(
        output,
        "wire [63:0] current_value = !captured_big_endian ? raw_current_value : (captured_width64 ? {{raw_current_value[7:0], raw_current_value[15:8], raw_current_value[23:16], raw_current_value[31:24], raw_current_value[39:32], raw_current_value[47:40], raw_current_value[55:48], raw_current_value[63:56]}} : {{32'd0, raw_current_value[7:0], raw_current_value[15:8], raw_current_value[23:16], raw_current_value[31:24]}});"
    )?;
    emitln!(output, "reg [63:0] next_value;")?;
    emitln!(
        output,
        "wire [63:0] stored_value = !captured_big_endian ? next_value : (captured_width64 ? {{next_value[7:0], next_value[15:8], next_value[23:16], next_value[31:24], next_value[39:32], next_value[47:40], next_value[55:48], next_value[63:56]}} : {{32'd0, next_value[7:0], next_value[15:8], next_value[23:16], next_value[31:24]}});"
    )?;
    emitln!(output, "reg write_enable;")?;
    emitln!(output, "always @* begin")?;
    emitln!(output, "    next_value = current_value;")?;
    emitln!(output, "    write_enable = captured_valid;")?;
    emitln!(output, "    case (captured_operation)")?;
    emitln!(
        output,
        "        3'd0: next_value = current_value + captured_operand;"
    )?;
    emitln!(
        output,
        "        3'd1: next_value = current_value & captured_operand;"
    )?;
    emitln!(
        output,
        "        3'd2: next_value = current_value | captured_operand;"
    )?;
    emitln!(
        output,
        "        3'd3: next_value = current_value ^ captured_operand;"
    )?;
    emitln!(output, "        3'd4: next_value = captured_operand;")?;
    emitln!(output, "        3'd5: begin")?;
    emitln!(output, "            next_value = captured_operand;")?;
    emitln!(
        output,
        "            write_enable = captured_valid && (current_value == captured_expected);"
    )?;
    emitln!(output, "        end")?;
    emitln!(output, "        3'd6: write_enable = 1'b0;")?;
    emitln!(output, "        3'd7: next_value = captured_operand;")?;
    emitln!(output, "        default: write_enable = 1'b0;")?;
    emitln!(output, "    endcase")?;
    emitln!(output, "end")?;
    emitln!(output, "always @(posedge clk) begin")?;
    emitln!(output, "    if (!reset_n) begin")?;
    emitln!(output, "        ready <= 1'b0;")?;
    emitln!(output, "        busy <= 1'b0;")?;
    emitln!(output, "        wait_cycles <= 16'd0;")?;
    emitln!(output, "    end else begin")?;
    emitln!(output, "        ready <= 1'b0;")?;
    emitln!(output, "        if (!busy && request) begin")?;
    emitln!(output, "            busy <= 1'b1;")?;
    emitln!(
        output,
        "            wait_cycles <= POLYASM_ATOMIC_CYCLES - 16'd1;"
    )?;
    emitln!(output, "            captured_operation <= operation;")?;
    emitln!(output, "            captured_width64 <= width64;")?;
    emitln!(output, "            captured_big_endian <= big_endian;")?;
    emitln!(output, "            captured_address <= address;")?;
    emitln!(output, "            captured_operand <= operand;")?;
    emitln!(output, "            captured_expected <= expected;")?;
    emitln!(output, "            captured_valid <= request_valid;")?;
    emitln!(output, "        end else if (busy) begin")?;
    emitln!(output, "            if (wait_cycles == 16'd0) begin")?;
    emitln!(output, "                busy <= 1'b0;")?;
    emitln!(output, "                ready <= 1'b1;")?;
    emitln!(
        output,
        "                old_value <= captured_valid ? current_value : 64'd0;"
    )?;
    emitln!(output, "                if (write_enable) begin")?;
    emitln!(output, "                    if (captured_width64)")?;
    emitln!(
        output,
        "                        memory[captured_word_address] <= stored_value;"
    )?;
    emitln!(output, "                    else if (captured_address[2])")?;
    emitln!(
        output,
        "                        memory[captured_word_address] <= {{stored_value[31:0], captured_word[31:0]}};"
    )?;
    emitln!(output, "                    else")?;
    emitln!(
        output,
        "                        memory[captured_word_address] <= {{captured_word[63:32], stored_value[31:0]}};"
    )?;
    emitln!(output, "                end")?;
    emitln!(output, "            end else begin")?;
    emitln!(
        output,
        "                wait_cycles <= wait_cycles - 16'd1;"
    )?;
    emitln!(output, "            end")?;
    emitln!(output, "        end")?;
    emitln!(output, "    end")?;
    emitln!(output, "end")?;
    emitln!(output, "endmodule")?;
    Ok(())
}

fn identifier(value: &str) -> String {
    let mut output = String::with_capacity(value.len().saturating_add(1));
    for (index, character) in value.chars().enumerate() {
        let valid = character == '_' || character.is_ascii_alphanumeric();
        if (index == 0 && character.is_ascii_digit()) || !valid {
            output.push('_');
        }
        if valid {
            output.push(character);
        }
    }
    if output.is_empty() {
        output.push('_');
    }
    output
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::vec;
    use std::{
        io::Write,
        process::{Command, Stdio},
        string::String,
    };

    use crate::{
        capability::{AnalysisHints, Capability, FunctionAnalyzer},
        emit::verilog::{
            AtomicImplementation, FPGA_TARGET_NAMES, FpgaBoard, VerilogEmitter,
        },
        graph::{
            BasicBlock, BinaryOperator, Function, Instruction, Operand,
            Signature, Terminator, ValueType,
        },
        target::Target,
    };

    #[test]
    fn emits_board_atomic_unit() {
        let board = FpgaBoard::from_target(FPGA_TARGET_NAMES[0]).unwrap();
        let mut function = Function::new("entry", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let verilog = VerilogEmitter::new(board).emit(&function).unwrap();
        assert!(
            verilog.contains("module polyasm_xilinx_zynq_7000_100mhz_entry")
        );
        assert!(
            verilog.contains(
                "module polyasm_xilinx_zynq_7000_100mhz_entry_atomic"
            )
        );
        assert!(
            verilog.contains("CompareExchange") || verilog.contains("3'd5")
        );
        validate_with_iverilog(&verilog);
    }

    #[test]
    fn stable_board_targets_have_distinct_hardware_contracts() {
        let zynq = FpgaBoard::from_target(FPGA_TARGET_NAMES[0]).unwrap();
        let alveo = FpgaBoard::from_target(FPGA_TARGET_NAMES[1]).unwrap();
        let agilex = FpgaBoard::from_target(FPGA_TARGET_NAMES[2]).unwrap();

        assert_ne!(zynq.clock().clock_hz(), alveo.clock().clock_hz());
        assert_ne!(alveo.clock().clock_hz(), agilex.clock().clock_hz());
        assert_eq!(zynq.atomic(), AtomicImplementation::Serialized);
        assert_eq!(alveo.atomic(), AtomicImplementation::InferredDualPort);
        assert_eq!(agilex.atomic(), AtomicImplementation::InferredM20k);
        assert!(FpgaBoard::from_target("unknown-board").is_none());

        let mut function = Function::new("empty", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let report = FunctionAnalyzer
            .analyze(
                &function,
                AnalysisHints {
                    machine_clock: Some(zynq.clock()),
                },
            )
            .unwrap();
        assert!(report.supports_target(&Target::Verilog(zynq.target().into())));
        assert!(
            !report.supports_target(&Target::Verilog(alveo.target().into()))
        );
        assert!(
            !report.supports_target(&Target::Verilog(String::from(
                "unknown-board"
            )))
        );
    }

    #[test]
    fn masks_shift_counts_and_reports_exact_cycles() {
        let board = FpgaBoard::from_target(FPGA_TARGET_NAMES[0]).unwrap();
        let mut function = Function::new(
            "shift",
            Signature {
                params: vec![ValueType::U32, ValueType::U32],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::ShiftLeft,
                ty: ValueType::U32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        let verilog = VerilogEmitter::new(board).emit(&function).unwrap();
        assert!(verilog.contains("& 32'd31"));
        assert!(verilog.contains("POLYASM_STATIC_CYCLES = 64'd2"));
    }

    #[test]
    fn rejects_dynamic_division_without_a_trap_abi() {
        let board = FpgaBoard::from_target(FPGA_TARGET_NAMES[0]).unwrap();
        let mut function = Function::new(
            "division",
            Signature {
                params: vec![ValueType::U32, ValueType::U32],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::DivUnsigned,
                ty: ValueType::U32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        let report = FunctionAnalyzer
            .analyze(
                &function,
                AnalysisHints {
                    machine_clock: Some(board.clock()),
                },
            )
            .unwrap();
        assert!(!report.proves(Capability::Verilog));
        assert!(!report.scopes()[1].proves(Capability::Verilog));
        assert!(VerilogEmitter::new(board).emit(&function).is_err());
    }

    fn validate_with_iverilog(verilog: &str) {
        let Ok(mut child) = Command::new("iverilog")
            .args(["-g2012", "-tnull", "/dev/stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(verilog.as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
