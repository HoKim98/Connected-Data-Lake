use alloc::{format, vec, vec::Vec};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{
        BasicBlock, BlockId, Function, Register, Signature, Terminator,
        ValueType,
    },
    partition::liveness::registers,
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

struct RegisterMap<'a> {
    source: &'a [ValueType],
    mapped: Vec<Option<Register>>,
    types: Vec<ValueType>,
}

impl<'a> RegisterMap<'a> {
    fn new(source: &'a [ValueType]) -> Self {
        Self {
            source,
            mapped: vec![None; source.len()],
            types: Vec::new(),
        }
    }

    fn insert(&mut self, register: Register) -> Result<Register> {
        if let Some(mapped) = self.mapped[register.to_usize()] {
            return Ok(mapped);
        }
        let mapped = Register::try_from(self.types.len())
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        self.types.push(self.source[register.to_usize()]);
        self.mapped[register.to_usize()] = Some(mapped);
        Ok(mapped)
    }

    fn get(&self, register: Register) -> Result<Register> {
        self.mapped[register.to_usize()]
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))
    }
}

pub(super) fn close_region(
    function: &Function,
    block: BlockId,
    inputs: &[bool],
    outputs: &[bool],
) -> Result<Function> {
    let source = &function.blocks[block.to_usize()];
    let input_registers = registers(inputs);
    let output_registers = registers(outputs);
    let mut map = RegisterMap::new(&function.registers);
    for &register in &input_registers {
        map.insert(register)?;
    }
    let mut defined = vec![false; function.registers.len()];
    for instruction in &source.instructions {
        instruction.visit_outputs(|register| {
            defined[register.to_usize()] = true;
        });
    }
    for (register, defined) in defined.into_iter().enumerate() {
        if defined {
            map.insert(
                Register::try_from(register)
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
            )?;
        }
    }
    let instructions = source
        .instructions
        .iter()
        .map(|instruction| {
            instruction.try_map_registers(|register| map.get(register))
        })
        .collect::<Result<Vec<_>>>()?;
    let returns = output_registers
        .iter()
        .map(|&register| map.get(register))
        .collect::<Result<Vec<_>>>()?;
    let signature = Signature {
        params: input_registers
            .iter()
            .map(|&register| function.registers[register.to_usize()])
            .collect(),
        returns: output_registers
            .iter()
            .map(|&register| function.registers[register.to_usize()])
            .collect(),
    };
    let terminator = match source.terminator {
        Terminator::PortableFallback { record } => {
            Terminator::PortableFallback { record }
        }
        _ => Terminator::Return(returns),
    };
    let region = Function::from_verified_parts(
        format!("{}__block_{block}", function.name),
        signature,
        map.types,
        vec![BasicBlock::new(instructions, terminator)],
        0,
        function.runtime_hints.clone(),
        function.call_contracts(),
    );
    // The enclosing function ceiling describes the complete callable, not an
    // independently closed block. `analyze` rederives every region property
    // from its instructions, inputs, outputs, memory bounds, and terminator;
    // inherited decoded metadata must neither grant nor deny admission here.
    Ok(region)
}
