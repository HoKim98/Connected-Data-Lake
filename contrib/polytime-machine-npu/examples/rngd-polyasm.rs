//! Lower scalar PolyASM affine layers into one directly encoded RNGD task.
use polyasm_format::{
    bank::IntegerFile,
    operands::carried,
    register::{Banked, Register},
};
use polytime_core::{environment::Environment, machine::Emitter};
use polytime_machine_npu::arch::furiosa::rngd::{
    machine::{Bindings, NpuMachine, Selected, TensorWindow},
    pipeline,
};
use std::{error::Error, io::Write};

fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let layers = std::env::args()
        .nth(1)
        .map(|arg| arg.parse::<usize>())
        .transpose()?
        .unwrap_or(2);
    if !(1..=16).contains(&layers) {
        return Err("layer count must be 1..=16".into());
    }
    let bindings = Bindings {
        input: TensorWindow {
            guest: 0,
            device: 0xc010300000,
        },
        output: TensorWindow {
            guest: 32,
            device: 0xc010400000,
        },
        scratch: TensorWindow {
            guest: 64,
            device: 0xc010500000,
        },
    };
    let mut object = vec![0; layers * pipeline::INTEGER_LAYER_BYTES];
    let mut pending = vec![Selected::Empty; layers * 32 + 1];
    let mut machine = NpuMachine::new(bindings, &mut object, &mut pending)?;
    machine.registers()[0..3].copy_from_slice(&[0, 32, 64]);
    machine.open(0)?;
    for layer in 0..layers {
        let source = integer(if layer == 0 {
            Register::R0
        } else {
            Register::R2
        });
        let destination = integer(if layer + 1 == layers {
            Register::R1
        } else {
            Register::R2
        });
        let value = integer(Register::R3);
        for lane in 0..8 {
            machine.emit_XLoad32LeO32(&carried::XLoad32LeO32 {
                value,
                base: source,
                displacement: lane * 4,
            })?;
            machine.emit_Xmul32S32(&carried::Xmul32S32 {
                into: value,
                from: value,
                immediate: 2,
            })?;
            machine.emit_Xadd32U32(&carried::Xadd32U32 {
                into: value,
                from: value,
                immediate: 2,
            })?;
            machine.emit_XStore32LeO32(&carried::XStore32LeO32 {
                value,
                base: destination,
                displacement: lane * 4,
            })?;
        }
    }
    machine.emit_Ret(&carried::Ret {})?;
    machine.close()?;
    std::io::stdout().lock().write_all(machine.emitted())?;
    Ok(())
}
