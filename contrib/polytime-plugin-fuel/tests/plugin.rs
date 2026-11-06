use ::polytime_core::{
    ir::{
        Access, Attributes, Binary, Bytes, Compare, Gemm, Instruction, Label,
        Matrix, Program, Record, Register, Type, Value,
    },
    plugin::{Asked, Guard, Plugin},
};
use ::polytime_plugin_fuel::FuelPlugin;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_fuel_guard() {
    let row = Instruction::Trap;
    let access = Access {
        address: self::narrow(0),
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let asked = [
        Asked::Record(0),
        Asked::Instruction(&row),
        Asked::Read(&access),
        Asked::Write(&access),
        Asked::Division,
        Asked::Depth(u32::MAX),
        Asked::Steps(u64::MAX),
    ];
    let fuel = FuelPlugin::from(Some(1));
    let guards: [&dyn Guard; 2] = [&fuel, &(fuel, ())];
    for guard in guards {
        let mut names = Vec::new();
        guard.names(&mut |name| names.push(name.to_owned()));
        assert_eq!(names, ["fuel"]);
        assert_eq!(guard.establish(0), Attributes::BOUNDED_STEPS);
        assert!(asked.into_iter().all(|asked| guard.admit(asked)));
        assert!(guard.settle(0).is_ok());
    }
    assert_eq!(FuelPlugin::from(None), FuelPlugin::default());
    assert_eq!(FuelPlugin::default().establish(0), Attributes::empty());
}

#[test]
fn test_fuel_default() {
    // The default plugin names zero budget and keeps every program as it
    // stands.
    let program = self::program(vec![self::countdown()]);
    let mut kept = program.clone();
    FuelPlugin::default().transform(&mut kept, &[]).unwrap();
    assert_eq!(kept, program);
}

#[test]
fn test_fuel_loop() {
    // The entry run holds one instruction and the run of the loop three, and
    // the fuel global holds the budget after the global of the program.
    let mut program = self::program(vec![self::countdown()]);
    program.globals.push(Value::I32(7));
    let (mut alone, mut chained) = (program.clone(), program);
    let fuel = FuelPlugin::from(Some(100));
    fuel.transform(&mut alone, &[]).unwrap();
    (fuel, ()).transform(&mut chained, &[]).unwrap();
    assert_eq!(alone.globals, [Value::I32(7), Value::I64(100)]);
    let body = self::countdown().body;
    let mut charged = self::head(2);
    charged.extend(self::charge(1, 2, 1));
    charged.extend_from_slice(&body[..2]);
    charged.extend(self::charge(1, 2, 3));
    charged.extend_from_slice(&body[2..]);
    assert_eq!(alone.records[0].body, charged);
    assert_eq!(chained, alone);
}

#[test]
fn test_fuel_landings() {
    // Two adjacent labels open a run of zero instructions, which takes zero
    // charges, the fresh numbers stand above every label, and records of
    // labels alone stay as they stand.
    let switch = Instruction::Switch {
        index: self::narrow(0),
        targets: vec![Label(7)],
        default: Label(5),
    };
    let body = vec![
        switch,
        Instruction::Label(Label(5)),
        Instruction::Label(Label(7)),
        Instruction::Return(Vec::new()),
    ];
    let labels = vec![Instruction::Label(Label(3))];
    let mut program = self::program(vec![
        self::record(vec![self::narrow(0)], body.clone()),
        self::record(Vec::new(), labels.clone()),
        self::record(Vec::new(), Vec::new()),
    ]);
    let fuel = FuelPlugin::from(Some(1));
    fuel.transform(&mut program, &[]).unwrap();
    let mut charged = self::head(8);
    charged.extend(self::charge(0, 8, 1));
    charged.extend_from_slice(&body[..3]);
    charged.extend(self::charge(0, 8, 1));
    charged.extend_from_slice(&body[3..]);
    assert_eq!(program.records[0].body, charged);
    assert_eq!(program.records[1].body, labels);
    assert!(program.records[2].body.is_empty());
    assert_eq!(program.globals, [Value::I64(1)]);
}

#[test]
fn test_fuel_names() {
    // The fresh numbers stand above the registers of every operand, those of
    // a matrix product and of an access included, up to `u32::MAX`.
    let matrix = |address, stride| Matrix {
        address: self::narrow(address),
        stride: self::narrow(stride),
    };
    let gemm = Instruction::Gemm(Gemm {
        element: Type::F32,
        rows: self::narrow(0),
        columns: self::narrow(1),
        depth: self::narrow(2),
        a: matrix(3, 4),
        b: matrix(5, 6),
        c: matrix(7, 20),
    });
    let load = |address| Instruction::Load {
        to: self::narrow(0),
        access: Access {
            address: self::narrow(address),
            offset: 0,
            bytes: Bytes::One,
            atomic: false,
        },
        signed: false,
    };
    let (fuel, last) = (FuelPlugin::from(Some(1)), u32::MAX - 2);
    for (row, n) in [(gemm, 21), (load(last - 1), last)] {
        let record = self::record(Vec::new(), vec![row.clone()]);
        let mut program = self::program(vec![record]);
        fuel.transform(&mut program, &[]).unwrap();
        let mut charged = self::head(n);
        charged.extend(self::charge(0, n, 1));
        charged.push(row);
        assert_eq!(program.records[0].body, charged);
    }
    let record = self::record(Vec::new(), vec![load(last)]);
    let mut program = self::program(vec![record]);
    let stop = fuel.transform(&mut program, &[]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

/// Answers the charge of a run of `steps` instructions to the fuel of
/// `global`, its registers and its trap numbered from `n`.
fn charge(global: u32, n: u32, steps: u64) -> [Instruction; 6] {
    let (fuel, price) = (self::wide(n), self::wide(n + 1));
    let flag = self::narrow(n + 2);
    [
        Instruction::Const {
            to: price,
            value: Value::I64(steps),
        },
        Instruction::GlobalGet { to: fuel, global },
        Instruction::Compare {
            op: Compare::LtU,
            to: flag,
            a: fuel,
            b: price,
        },
        Instruction::Branch {
            condition: flag,
            to: Label(n + 1),
        },
        Instruction::Binary {
            op: Binary::Sub,
            to: fuel,
            a: fuel,
            b: price,
        },
        Instruction::GlobalSet { global, from: fuel },
    ]
}

/// Answers the record that counts its parameter down to zero.
fn countdown() -> Record {
    let (count, one) = (self::narrow(0), self::narrow(1));
    let body = vec![
        Instruction::Const {
            to: one,
            value: Value::I32(1),
        },
        Instruction::Label(Label(0)),
        Instruction::Binary {
            op: Binary::Sub,
            to: count,
            a: count,
            b: one,
        },
        Instruction::Branch {
            condition: count,
            to: Label(0),
        },
        Instruction::Return(vec![count]),
    ];
    self::record(vec![count], body)
}

/// Answers the head of a charged record: a jump past the trap at
/// `Label(n + 1)` to `Label(n)`.
fn head(n: u32) -> Vec<Instruction> {
    let (start, trap) = (Label(n), Label(n + 1));
    let (jump, trap) = (Instruction::Jump(start), Instruction::Label(trap));
    vec![jump, trap, Instruction::Trap, Instruction::Label(start)]
}

/// Answers the 32-bit register `index`.
const fn narrow(index: u32) -> Register {
    let ty = Type::I32;
    Register { index, ty }
}

/// Answers the program of `records`.
fn program(records: Vec<Record>) -> Program {
    Program {
        records,
        ..Program::default()
    }
}

/// Answers the record over `parameters` and `body`.
fn record(parameters: Vec<Register>, body: Vec<Instruction>) -> Record {
    let (name, results) = ("record".into(), Vec::new());
    Record {
        name,
        parameters,
        results,
        body,
    }
}

/// Answers the 64-bit register `index`.
const fn wide(index: u32) -> Register {
    let ty = Type::I64;
    Register { index, ty }
}
