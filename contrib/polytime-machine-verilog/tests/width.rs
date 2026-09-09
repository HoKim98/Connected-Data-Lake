//! What width an arithmetic row is written at.
//!
//! PolyASM carries a thirty-two-bit family and a sixty-four-bit one, and the
//! two are different instructions over the same registers. `Xadd32` is
//! `wide(low(a) + low(b))`: the operands are read at thirty-two bits, the
//! carry stops at bit thirty-one, and the answer fills the register from a
//! zero above it. `Xadd64` is the whole register.
//!
//! A design that wrote both at the file's width is right about one family and
//! silently wrong about the other, and wrong only where an operand carries
//! something above bit thirty-one or a carry reaches bit thirty-two. Every
//! small fixture passes such a design.
//!
//! The width is not this file's to state. The registry owns which family a
//! row belongs to, and the design reads it there.

#![feature(const_trait_impl)]

use ::std::{string::String, vec, vec::Vec};

use ::polyasm_format::{
    bank::IntegerFile,
    executable::Opcode,
    operands,
    register::{Banked, Register},
};
use ::polytime_machine_verilog::{
    Emitter, VerilogMachine, VerilogMachineOptions,
};

mod fixture;

use fixture::program;

/// How much room an emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How wide a register file the design under test carries.
const REGISTERS: usize = 8;

fn options() -> VerilogMachineOptions {
    VerilogMachineOptions {
        address_bits: 32,
        identity: 7,
        module_prefix: "polytime".into(),
        register_bits: 64,
        reset_active_high: true,
        stack_bytes: 8 * 1024 * 1024,
        target: "xilinx-zynq-7000-100mhz".into(),
    }
}

/// Emits one record holding a single arithmetic row and answers its text.
fn arm(opcode: Opcode) -> String {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut design = VerilogMachine::<REGISTERS>::new(
        ::polytime_machine_verilog::machine::Creating {
            code: program.code(),
            bodies: program.bodies(),
            linear: &mut linear,
            object: &mut object,
            options: options(),
        },
    )
    .expect("the design takes the image");
    Emitter::open(&mut design, 0).expect("the record opens");
    let into = Banked {
        register: Register::R1,
        file: IntegerFile,
    };
    let lhs = Banked {
        register: Register::R2,
        file: IntegerFile,
    };
    let rhs = Banked {
        register: Register::R3,
        file: IntegerFile,
    };
    match opcode {
        Opcode::Xadd32 => Emitter::emit(
            &mut design,
            &operands::OpCode::Xadd32(operands::Xadd32 { into, lhs, rhs }),
        ),
        Opcode::Xadd64 => Emitter::emit(
            &mut design,
            &operands::OpCode::Xadd64(operands::Xadd64 { into, lhs, rhs }),
        ),
        Opcode::Xsub32 => Emitter::emit(
            &mut design,
            &operands::OpCode::Xsub32(operands::Xsub32 { into, lhs, rhs }),
        ),
        Opcode::Xsub64 => Emitter::emit(
            &mut design,
            &operands::OpCode::Xsub64(operands::Xsub64 { into, lhs, rhs }),
        ),
        Opcode::XMul32 => Emitter::emit(
            &mut design,
            &operands::OpCode::XMul32(operands::XMul32 { into, lhs, rhs }),
        ),
        Opcode::XMul64 => Emitter::emit(
            &mut design,
            &operands::OpCode::XMul64(operands::XMul64 { into, lhs, rhs }),
        ),
        Opcode::XBand32 => Emitter::emit(
            &mut design,
            &operands::OpCode::XBand32(operands::XBand32 { into, lhs, rhs }),
        ),
        Opcode::XBand64 => Emitter::emit(
            &mut design,
            &operands::OpCode::XBand64(operands::XBand64 { into, lhs, rhs }),
        ),
        Opcode::XBor32 => Emitter::emit(
            &mut design,
            &operands::OpCode::XBor32(operands::XBor32 { into, lhs, rhs }),
        ),
        Opcode::XBor64 => Emitter::emit(
            &mut design,
            &operands::OpCode::XBor64(operands::XBor64 { into, lhs, rhs }),
        ),
        Opcode::XBxor32 => Emitter::emit(
            &mut design,
            &operands::OpCode::XBxor32(operands::XBxor32 { into, lhs, rhs }),
        ),
        Opcode::XBxor64 => Emitter::emit(
            &mut design,
            &operands::OpCode::XBxor64(operands::XBxor64 { into, lhs, rhs }),
        ),
        _ => panic!("the width fixture names no {opcode:?}"),
    }
    .expect("the row emits");
    Emitter::close(&mut design).expect("the record closes");
    String::from_utf8(design.emitted().to_vec()).expect("it is text")
}

/// Answers the assignment one emitted arm makes, without its indent.
fn assignment(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| line.starts_with("x[1] <="))
        .map(String::from)
        .unwrap_or_else(|| {
            String::from("no arm writes the destination register")
        })
}

/// A sixty-four-bit row is the whole register, and says so plainly.
#[test]
fn a_sixty_four_bit_row_is_written_at_the_file_width() {
    assert_eq!(assignment(&arm(Opcode::Xadd64)), "x[1] <= x[2] + x[3];");
}

/// A thirty-two-bit row reads its operands at thirty-two bits and fills the
/// register above them.
///
/// The shape asserted is the one PolyASM states: the two operands are cut to
/// their low words, the sum is taken there so a carry out of bit thirty-one
/// is lost, and the register is filled with zeros above the result. A design
/// that wrote `x[1] <= x2 + x3` here answers a different number wherever either
/// operand carries anything above bit thirty-one.
#[test]
fn a_thirty_two_bit_row_is_cut_to_its_low_word() {
    let written = assignment(&arm(Opcode::Xadd32));
    assert!(
        written.contains("[31:0]"),
        "a thirty-two-bit row reads its operands at thirty-two bits, and \
         this design wrote {written}"
    );
    assert!(
        !written.contains("x[1] <= x[2] + x[3];"),
        "a thirty-two-bit row is not the file's width, and this design wrote \
         {written}"
    );
}

/// Icarus Verilog accepts the module this design writes.
///
/// Every assertion above this one is this tree reading its own text. A
/// simulator is a different claim: it says the file is Verilog, that every
/// identifier is declared, and that the widths on either side of an
/// assignment are ones the language admits. The narrowing this file exists
/// for is written as a concatenation over a part select, and a part select
/// past the end of a register or a concatenation that does not fill its
/// target are exactly the mistakes a reader of one's own output does not
/// catch.
///
/// `-t null` runs the front end and writes nothing, so this is the parse and
/// the elaboration and no simulation. What the design *computes* is a further
/// claim and a testbench's, and none is written here.
#[test]
fn a_simulator_accepts_the_module_this_design_writes() {
    let text = arm(Opcode::Xadd32);
    let path = ::std::env::temp_dir().join(format!(
        "polytime-width-{}-{}.v",
        ::std::process::id(),
        line!()
    ));
    ::std::fs::write(&path, &text).expect("the module is written");

    let judged = ::std::process::Command::new("iverilog")
        .arg("-t")
        .arg("null")
        .arg("-g2005-sv")
        .arg(&path)
        .output();
    let Ok(judged) = judged else {
        panic!(
            "no simulator answered, and an unanswered module is not an \
             accepted one"
        )
    };
    ::std::fs::remove_file(&path).expect("the module is taken away");
    assert!(
        judged.status.success(),
        "Icarus Verilog refused the module this design wrote:\n{}\n{text}",
        String::from_utf8_lossy(&judged.stderr)
    );
}

/// Every family the design spells names the width it belongs to.
///
/// One row per family, and a census is a further claim this leaves alone.
/// What this holds is that the two families are written differently at all. A
/// design that collapses them passes each row's own fixture and fails here.
#[test]
fn the_two_families_are_not_written_the_same_way() {
    let pairs: Vec<(Opcode, Opcode)> = vec![
        (Opcode::Xadd32, Opcode::Xadd64),
        (Opcode::Xsub32, Opcode::Xsub64),
        (Opcode::XMul32, Opcode::XMul64),
        (Opcode::XBand32, Opcode::XBand64),
        (Opcode::XBor32, Opcode::XBor64),
        (Opcode::XBxor32, Opcode::XBxor64),
    ];
    let collapsed: Vec<String> = pairs
        .into_iter()
        .filter(|(narrow, wide)| arm(*narrow) == arm(*wide))
        .map(|(narrow, _)| format!("{narrow:?}"))
        .collect();
    assert!(
        collapsed.is_empty(),
        "these rows are written exactly as their sixty-four-bit twins, so \
         the design answers the wrong number wherever an operand carries \
         anything above bit thirty-one: {}",
        collapsed.join(", ")
    );
}
