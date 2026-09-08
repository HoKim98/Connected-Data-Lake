//! Linked-data address pairs and the typed sites they leave for a loader.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::{Emitter, Finishing, Selecting};
use polytime_machine_ebpf::{BpfMachine, DataRelocation, Insn, Relocation};

type Machine = BpfMachine<9, 256>;

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

const fn address(into: Register, address: u32) -> OpCode<'static> {
    OpCode::Xpcadd(operands::Xpcadd {
        into: integer(into),
        address,
    })
}

const PAIRS: [(Register, Register); 9] = [
    (Register::R0, Register::R1),
    (Register::R1, Register::R2),
    (Register::R2, Register::R3),
    (Register::R3, Register::R4),
    (Register::R4, Register::R5),
    (Register::R5, Register::R6),
    (Register::R6, Register::R7),
    (Register::R7, Register::R8),
    (Register::R8, Register::R9),
];

#[test]
fn every_destination_leaves_a_zeroed_scalar_pair_and_its_typed_site() {
    for (guest, native) in PAIRS {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        machine.emit(&address(guest, 24)).unwrap();
        machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
        machine.close().unwrap();
        let words = machine.instructions();
        assert_eq!(words[0].opcode, 0x18);
        assert_eq!(words[0].destination(), native.number());
        assert_eq!(words[0].source(), 0);
        assert_eq!(words[0].offset, 0);
        assert_eq!(words[0].immediate, 0);
        assert_eq!(words[1], Insn::EMPTY);
        assert_eq!(
            machine.data_relocations(),
            [DataRelocation {
                at: 0,
                data_offset: 24
            }]
        );
        assert!(machine.relocations().is_empty());
    }
}

#[test]
fn sites_stay_sorted_nonoverlapping_and_apart_from_call_relocations() {
    let mut machine = Machine::default();
    machine.open(7).unwrap();
    machine.emit(&address(Register::R2, 0)).unwrap();
    machine
        .emit(&OpCode::Call(operands::Call { record: 9 }))
        .unwrap();
    machine.emit(&address(Register::R0, 40)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    machine.open(9).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(
        machine.data_relocations(),
        [
            DataRelocation {
                at: 0,
                data_offset: 0
            },
            DataRelocation {
                at: 4,
                data_offset: 40
            }
        ]
    );
    let sites = machine.data_relocations();
    assert!(sites.windows(2).all(|pair| pair[0].at + 2 <= pair[1].at));
    assert_eq!(
        machine.relocations(),
        [Relocation {
            at: 2,
            record: 9,
            within: 7
        }]
    );
    let words = machine.instructions();
    assert_eq!(words[4].opcode, 0x18);
    assert_eq!(words[4].destination(), Register::R1.number());
    assert_eq!(words[5], Insn::EMPTY);
}

#[test]
fn refusals_leave_no_partial_pair_and_no_site() {
    let valid = address(Register::R0, 0);
    let mut unopened = Machine::default();
    assert!(unopened.emit(&valid).is_err());
    assert!(unopened.instructions().is_empty());
    assert!(unopened.data_relocations().is_empty());
    for register in [Register::R9, Register::R31] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        assert!(machine.emit(&address(register, 0)).is_err());
        assert!(machine.instructions().is_empty());
        assert!(machine.data_relocations().is_empty());
    }
    let mut short = BpfMachine::<9, 1>::default();
    short.open(0).unwrap();
    assert!(short.emit(&valid).is_err());
    assert!(short.instructions().is_empty());
    assert!(short.data_relocations().is_empty());
}

#[test]
fn forgetting_clears_the_sites_with_the_words() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&address(Register::R3, 16)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(machine.data_relocations().len(), 1);
    machine.forget();
    assert!(machine.data_relocations().is_empty());
    assert!(machine.instructions().is_empty());
}

/// The selection road writes into a caller's bytes with no relocation list
/// beside them, so there is nowhere for a typed site to travel and the
/// canonical refusal must hold.
#[test]
fn the_selection_road_still_refuses_a_relocated_address() {
    let machine = Machine::default();
    let mut selected = [Default::default()];
    machine
        .select(Selecting {
            into: &mut selected,
            opcode: &address(Register::R0, 8),
        })
        .unwrap();
    assert!(
        machine
            .finish(Finishing {
                emits: &selected,
                into: &mut [0_u8; 16]
            })
            .is_err()
    );
}
