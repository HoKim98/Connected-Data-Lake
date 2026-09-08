//! Data-object address pairs, their symbolic sites and their binding.
//!
//! `DataAddress` names a byte of one numbered data object; `Xpcadd` names a
//! byte of the linked allocation. The object's number is not that byte, so
//! these tests hold the two lists apart and watch a number cross from one to
//! the other only through `bind_data` with the object's actual beginning.

use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::{Banked, Register},
};
use polytime_core::machine::Emitter;
use polytime_machine_ebpf::{
    BpfMachine, DataBinding, DataRelocation, Insn, SymbolRelocation,
};

type Machine = BpfMachine<9, 256>;

const fn integer(register: Register) -> Banked<IntegerFile> {
    Banked {
        register,
        file: IntegerFile,
    }
}

const fn address(
    into: Register,
    target_index: u32,
    target_offset: u32,
) -> OpCode<'static> {
    OpCode::DataAddress(operands::DataAddress {
        into: integer(into),
        target_index,
        target_offset,
    })
}

#[test]
fn a_data_address_leaves_a_zeroed_pair_and_a_symbolic_site() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&address(Register::R2, 1, 4)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    let words = machine.instructions();
    assert_eq!(words[0].opcode, 0x18);
    assert_eq!(words[0].destination(), Register::R3.number());
    assert_eq!(words[0].source(), 0);
    assert_eq!(words[0].offset, 0);
    assert_eq!(words[0].immediate, 0);
    assert_eq!(words[1], Insn::EMPTY);
    assert_eq!(
        machine.symbol_relocations(),
        [SymbolRelocation {
            at: 0,
            target_index: 1,
            target_offset: 4
        }]
    );
    // The number one names the image's second object, not its second byte:
    // nothing reaches the resolved list until a binder says where object
    // one begins.
    assert!(machine.data_relocations().is_empty());
    assert!(machine.relocations().is_empty());
}

#[test]
fn binding_resolves_each_object_at_its_own_beginning() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&address(Register::R0, 0, 0)).unwrap();
    machine.emit(&address(Register::R1, 1, 4)).unwrap();
    machine.emit(&address(Register::R2, 0, 8)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(machine.symbol_relocations().len(), 3);
    assert_eq!(
        machine
            .bind_data(DataBinding {
                target_index: 1,
                base_offset: 16
            })
            .unwrap(),
        1
    );
    assert_eq!(
        machine.symbol_relocations(),
        [
            SymbolRelocation {
                at: 0,
                target_index: 0,
                target_offset: 0
            },
            SymbolRelocation {
                at: 4,
                target_index: 0,
                target_offset: 8
            }
        ]
    );
    assert_eq!(
        machine
            .bind_data(DataBinding {
                target_index: 0,
                base_offset: 32
            })
            .unwrap(),
        2
    );
    assert!(machine.symbol_relocations().is_empty());
    assert_eq!(
        machine.data_relocations(),
        [
            DataRelocation {
                at: 0,
                data_offset: 32
            },
            DataRelocation {
                at: 2,
                data_offset: 20
            },
            DataRelocation {
                at: 4,
                data_offset: 40
            }
        ]
    );
    let sites = machine.data_relocations();
    assert!(sites.windows(2).all(|pair| pair[0].at + 2 <= pair[1].at));
}

#[test]
fn binding_keeps_slot_order_beside_directly_relocated_addresses() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&address(Register::R0, 7, 0)).unwrap();
    machine
        .emit(&OpCode::Xpcadd(operands::Xpcadd {
            into: integer(Register::R1),
            address: 24,
        }))
        .unwrap();
    machine.emit(&address(Register::R2, 7, 4)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(
        machine
            .bind_data(DataBinding {
                target_index: 7,
                base_offset: 48
            })
            .unwrap(),
        2
    );
    assert_eq!(
        machine.data_relocations(),
        [
            DataRelocation {
                at: 0,
                data_offset: 48
            },
            DataRelocation {
                at: 2,
                data_offset: 24
            },
            DataRelocation {
                at: 4,
                data_offset: 52
            }
        ]
    );
}

#[test]
fn binding_an_object_no_row_named_resolves_nothing() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&address(Register::R0, 3, 0)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(
        machine
            .bind_data(DataBinding {
                target_index: 4,
                base_offset: 8
            })
            .unwrap(),
        0
    );
    assert_eq!(machine.symbol_relocations().len(), 1);
    assert!(machine.data_relocations().is_empty());
}

#[test]
fn an_overflowing_binding_refuses_and_moves_nothing() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&address(Register::R0, 2, 8)).unwrap();
    machine.emit(&address(Register::R1, 2, 16)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert!(
        machine
            .bind_data(DataBinding {
                target_index: 2,
                base_offset: u32::MAX - 8
            })
            .is_err()
    );
    assert_eq!(machine.symbol_relocations().len(), 2);
    assert!(machine.data_relocations().is_empty());
}

#[test]
fn refusals_leave_no_partial_pair_and_no_site() {
    let valid = address(Register::R0, 0, 0);
    let mut unopened = Machine::default();
    assert!(unopened.emit(&valid).is_err());
    assert!(unopened.instructions().is_empty());
    assert!(unopened.symbol_relocations().is_empty());
    for register in [Register::R9, Register::R31] {
        let mut machine = Machine::default();
        machine.open(0).unwrap();
        assert!(machine.emit(&address(register, 0, 0)).is_err());
        assert!(machine.instructions().is_empty());
        assert!(machine.symbol_relocations().is_empty());
    }
    let mut short = BpfMachine::<9, 1>::default();
    short.open(0).unwrap();
    assert!(short.emit(&valid).is_err());
    assert!(short.instructions().is_empty());
    assert!(short.symbol_relocations().is_empty());
}

#[test]
fn forgetting_clears_the_symbolic_sites_with_the_words() {
    let mut machine = Machine::default();
    machine.open(0).unwrap();
    machine.emit(&address(Register::R3, 1, 0)).unwrap();
    machine.emit(&OpCode::Ret(operands::Ret {})).unwrap();
    machine.close().unwrap();
    assert_eq!(machine.symbol_relocations().len(), 1);
    machine.forget();
    assert!(machine.symbol_relocations().is_empty());
    assert!(machine.instructions().is_empty());
}
