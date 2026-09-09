use polyasm_format::{
    bank::IntegerFile,
    ir::Site,
    operands::{Bswap16, OpCode, XRestore64, XSpill64},
    register::{Banked, Register},
    spill::Slot,
};
use polytime_frontend_c::{CFrontend, Frontend, Options, Program};

#[test]
fn private_slot_identity_survives_c_ir_replacement_and_insertion() {
    let mut ir = CFrontend::new(Options::default())
        .translate(b"unsigned long probe(unsigned long x) { return x; }")
        .unwrap();
    let register = Banked {
        register: Register::R31,
        file: IntegerFile,
    };
    let other = Banked {
        register: Register::R0,
        file: IntegerFile,
    };
    let site = Site {
        record: 0,
        index: 0,
    };
    for index in [0, 1, 255, 256, 32768, u16::MAX] {
        let slot = Slot { index };
        for opcode in [
            OpCode::XSpill64(XSpill64 {
                slot,
                value: register,
            }),
            OpCode::XRestore64(XRestore64 {
                answer: other,
                slot,
            }),
            OpCode::Bswap16(Bswap16 {
                into: other,
                from: register,
            }),
        ] {
            ir.replace(site, &opcode).unwrap();
            assert_eq!(ir.at(site).unwrap(), opcode);
            ir.stage(site, &opcode).unwrap();
            ir.commit().unwrap();
            assert_eq!(ir.at(site).unwrap(), opcode);
            assert_eq!(
                ir.at(Site {
                    record: 0,
                    index: 1
                })
                .unwrap(),
                opcode
            );
        }
    }
}
