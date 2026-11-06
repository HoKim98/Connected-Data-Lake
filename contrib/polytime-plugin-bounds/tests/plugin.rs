use ::polytime_core::{
    consts::PAGE,
    ir::{
        Access, Atomic, Attributes, Binary, Bytes, Compare, Convert, Data,
        Gemm, Instruction, Label, Matrix, Program, Record, Register, Type,
        Unary, Value,
    },
    plugin::{Asked, Guard, Plugin},
};
use ::polytime_plugin_bounds::BoundsPlugin;
use ::wasm_direct_core::error::ErrorKind;

#[test]
fn test_bounds_guard() {
    let access = Access {
        address: self::narrow(0),
        offset: 0,
        bytes: Bytes::Eight,
        atomic: false,
    };
    let asked = [
        Asked::Record(0),
        Asked::Read(&access),
        Asked::Write(&access),
        Asked::Division,
    ];
    let guards: [&dyn Guard; 2] = [&BoundsPlugin, &(BoundsPlugin, ())];
    for guard in guards {
        let mut names = Vec::new();
        guard.names(&mut |name| names.push(name.to_owned()));
        assert_eq!(names, ["bounds"]);
        assert_eq!(guard.establish(0), Attributes::BOUNDED_MEMORY);
        assert!(asked.into_iter().all(|asked| guard.admit(asked)));
        assert!(guard.settle(0).is_ok());
    }
}

#[test]
fn test_bounds_load() {
    let (flag, trap) = (self::narrow(2), Label(1));
    let access = Access {
        address: self::narrow(0),
        offset: 4,
        bytes: Bytes::Four,
        atomic: false,
    };
    let load = Instruction::Load {
        to: self::narrow(1),
        access,
        signed: false,
    };
    let back = Instruction::Return(vec![self::narrow(1)]);
    let mut guarded = self::head(Label(0), trap);
    guarded.extend([
        self::constant(3, 8),
        self::constant(4, PAGE),
        self::extend(5, self::narrow(0)),
        self::past(flag, 5, 4),
        self::branch(flag, trap),
        self::binary(Binary::Sub, 6, 4, 5),
        self::past(flag, 3, 6),
        self::branch(flag, trap),
        load.clone(),
        back.clone(),
    ]);
    let record = self::record(vec![self::narrow(0)], vec![load, back]);
    let program = self::program(vec![record]);
    let (mut alone, mut chained) = (program.clone(), program);
    BoundsPlugin.transform(&mut alone, &[]).unwrap();
    (BoundsPlugin, ()).transform(&mut chained, &[]).unwrap();
    assert_eq!(alone.records[0].body, guarded);
    assert_eq!(chained, alone);
}

#[test]
fn test_bounds_grow() {
    // A program that grows its memory measures it at each guard, in every
    // record.
    let (flag, trap) = (self::narrow(2), Label(1));
    let access = Access {
        address: self::wide(0),
        offset: 0,
        bytes: Bytes::One,
        atomic: false,
    };
    let store = Instruction::Store {
        from: self::narrow(1),
        access,
    };
    let grow = vec![
        Instruction::MemoryGrow {
            to: self::narrow(1),
            pages: self::narrow(0),
        },
        Instruction::Return(vec![self::narrow(1)]),
    ];
    let mut guarded = self::head(Label(0), trap);
    guarded.extend([
        self::constant(3, 1),
        Instruction::MemorySize { to: self::wide(4) },
        self::constant(5, PAGE),
        self::binary(Binary::Mul, 6, 4, 5),
        self::past(flag, 0, 6),
        self::branch(flag, trap),
        self::binary(Binary::Sub, 7, 6, 0),
        self::past(flag, 3, 7),
        self::branch(flag, trap),
        store.clone(),
    ]);
    let mut program = self::program(vec![
        self::record(vec![self::wide(0), self::narrow(1)], vec![store]),
        self::record(vec![self::narrow(0)], grow.clone()),
    ]);
    BoundsPlugin.transform(&mut program, &[]).unwrap();
    assert_eq!(program.records[0].body, guarded);
    assert_eq!(program.records[1].body, grow);
}

#[test]
fn test_bounds_map() {
    // Each region counts elements of four bytes, and the fresh labels stand
    // above the label the record names.
    let (flag, trap) = (self::narrow(3), Label(5));
    let map = Instruction::Map {
        op: Unary::Neg,
        element: Type::F32,
        to: self::narrow(0),
        from: self::narrow(1),
        count: self::narrow(2),
    };
    let mut guarded = self::head(Label(4), trap);
    guarded.extend([
        Instruction::Label(Label(3)),
        self::constant(4, PAGE),
        self::extend(5, self::narrow(0)),
        self::past(flag, 5, 4),
        self::branch(flag, trap),
        self::binary(Binary::Sub, 6, 4, 5),
        self::constant(7, 2),
        self::binary(Binary::ShrU, 8, 6, 7),
        self::extend(9, self::narrow(2)),
        self::past(flag, 9, 8),
        self::branch(flag, trap),
        self::extend(10, self::narrow(1)),
        self::past(flag, 10, 4),
        self::branch(flag, trap),
        self::binary(Binary::Sub, 11, 4, 10),
        self::constant(12, 2),
        self::binary(Binary::ShrU, 13, 11, 12),
        self::extend(14, self::narrow(2)),
        self::past(flag, 14, 13),
        self::branch(flag, trap),
        map.clone(),
        Instruction::Jump(Label(3)),
    ]);
    let parameters = [0, 1, 2].map(self::narrow).to_vec();
    let body = vec![
        Instruction::Label(Label(3)),
        map,
        Instruction::Jump(Label(3)),
    ];
    assert_eq!(self::guarded(parameters, body), guarded);
}

#[test]
fn test_bounds_gemm() {
    // A 64-bit size past u32::MAX traps, so each matrix adds a guard per
    // size ahead of the guards of its region, and zero rows span zero
    // elements.
    let matrix = |k| Matrix {
        address: self::wide(k),
        stride: self::wide(k + 1),
    };
    let gemm = Instruction::Gemm(Gemm {
        element: Type::F64,
        rows: self::wide(0),
        columns: self::wide(1),
        depth: self::wide(2),
        a: matrix(3),
        b: matrix(5),
        c: matrix(7),
    });
    let body = self::guarded(Vec::new(), vec![gemm.clone()]);
    assert_eq!(self::branches(&body), 15);
    let selects = body
        .iter()
        .filter(|row| matches!(row, Instruction::Select { .. }));
    assert_eq!(selects.count(), 3);
    let most = Value::I64(u32::MAX.into());
    let limits = body.iter().filter(
        |row| matches!(row, Instruction::Const { value, .. } if *value == most),
    );
    assert_eq!(limits.count(), 9);
    assert_eq!(body[..4], self::head(Label(0), Label(1)));
    assert_eq!(body.last(), Some(&gemm));
}

#[test]
fn test_bounds_regions() {
    let [a, b, c, d] = [0, 1, 2, 3].map(self::narrow);
    let float = Register {
        index: 4,
        ty: Type::F32,
    };
    let access = Access {
        address: a,
        offset: 0,
        bytes: Bytes::Two,
        atomic: true,
    };
    let matrix = Matrix {
        address: a,
        stride: b,
    };
    let gemm = Gemm {
        element: Type::F32,
        rows: a,
        columns: b,
        depth: c,
        a: matrix,
        b: matrix,
        c: matrix,
    };
    // Each instruction and the count of regions of linear memory it reaches.
    let rows = [
        (
            Instruction::Load {
                to: b,
                access,
                signed: true,
            },
            1,
        ),
        (Instruction::Store { from: b, access }, 1),
        (
            Instruction::Atomic {
                op: Atomic::Or,
                to: b,
                access,
                value: c,
            },
            1,
        ),
        (
            Instruction::Exchange {
                to: b,
                access,
                expected: c,
                replacement: d,
            },
            1,
        ),
        (
            Instruction::MemoryCopy {
                to: a,
                from: b,
                length: c,
            },
            2,
        ),
        (
            Instruction::MemoryFill {
                to: a,
                value: b,
                length: c,
            },
            1,
        ),
        (
            Instruction::Map {
                op: Unary::Abs,
                element: Type::F32,
                to: a,
                from: b,
                count: c,
            },
            2,
        ),
        (
            Instruction::Zip {
                op: Binary::Add,
                element: Type::I32,
                to: a,
                a: b,
                b: c,
                count: d,
            },
            3,
        ),
        (
            Instruction::Reduce {
                op: Binary::Add,
                to: float,
                from: a,
                count: b,
            },
            1,
        ),
        (
            Instruction::Dot {
                to: float,
                a,
                b,
                count: c,
            },
            2,
        ),
        (
            Instruction::Axpy {
                alpha: float,
                x: a,
                y: b,
                count: c,
            },
            2,
        ),
        (
            Instruction::Softmax {
                element: Type::F64,
                to: a,
                from: b,
                count: c,
            },
            2,
        ),
        (Instruction::Gemm(gemm), 3),
    ];
    for (row, regions) in rows {
        let body = self::guarded(Vec::new(), vec![row.clone()]);
        assert_eq!(self::branches(&body), 2 * regions);
        assert_eq!(body[..4], self::head(Label(0), Label(1)));
        assert_eq!(body.last(), Some(&row));
    }
    // A record that reaches zero bytes of linear memory stands as it is.
    let kept = vec![
        Instruction::Const {
            to: a,
            value: Value::I32(0),
        },
        Instruction::Move { to: a, from: b },
        Instruction::Exp {
            to: float,
            from: float,
        },
        Instruction::MemorySize { to: a },
        Instruction::MemoryGrow { to: a, pages: b },
        Instruction::Call {
            record: 0,
            arguments: vec![a],
            results: vec![b],
        },
        Instruction::Host {
            import: 0,
            arguments: vec![a],
            results: Vec::new(),
        },
        Instruction::Fence,
        Instruction::Return(vec![a]),
    ];
    assert_eq!(self::guarded(Vec::new(), kept.clone()), kept);
}

#[test]
fn test_bounds_data() {
    let data = |at, length| Program {
        pages: 1,
        data: vec![Data {
            at,
            bytes: vec![0; length],
        }],
        ..Program::default()
    };
    BoundsPlugin.transform(&mut data(PAGE - 2, 2), &[]).unwrap();
    for (at, length) in [(PAGE - 1, 2), (PAGE, 1), (u64::MAX, 1)] {
        let mut program = data(at, length);
        let stop = BoundsPlugin.transform(&mut program, &[]).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    }
}

#[test]
fn test_bounds_names() {
    // A record naming the register u32::MAX leaves zero numbers for the
    // registers of its guards.
    let access = Access {
        address: self::narrow(0),
        offset: 0,
        bytes: Bytes::One,
        atomic: false,
    };
    let load = Instruction::Load {
        to: self::narrow(u32::MAX),
        access,
        signed: false,
    };
    let mut program = self::program(vec![self::record(Vec::new(), vec![load])]);
    let stop = BoundsPlugin.transform(&mut program, &[]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
}

/// Answers the row applying `op` to the 64-bit registers `a` and `b` into
/// the 64-bit register `to`.
fn binary(op: Binary, to: u32, a: u32, b: u32) -> Instruction {
    let (to, a, b) = (self::wide(to), self::wide(a), self::wide(b));
    Instruction::Binary { op, to, a, b }
}

/// Answers the count of rows of `body` that branch to the trap at `Label(1)`.
fn branches(body: &[Instruction]) -> usize {
    let to = |row: &&Instruction| {
        matches!(row, Instruction::Branch { to: Label(1), .. })
    };
    body.iter().filter(to).count()
}

/// Answers the row branching from `flag` to `trap`.
fn branch(flag: Register, trap: Label) -> Instruction {
    Instruction::Branch {
        condition: flag,
        to: trap,
    }
}

/// Answers the row writing `bits` into the 64-bit register `to`.
fn constant(to: u32, bits: u64) -> Instruction {
    let (to, value) = (self::wide(to), Value::I64(bits));
    Instruction::Const { to, value }
}

/// Answers the row widening `from` into the 64-bit register `to` with zero
/// bits.
fn extend(to: u32, from: Register) -> Instruction {
    let (op, to) = (Convert::ExtendU, self::wide(to));
    Instruction::Convert { op, to, from }
}

/// Answers the body the plugin rewrites the record over `parameters` and
/// `body` into.
fn guarded(
    parameters: Vec<Register>,
    body: Vec<Instruction>,
) -> Vec<Instruction> {
    let mut program = self::program(vec![self::record(parameters, body)]);
    BoundsPlugin.transform(&mut program, &[]).unwrap();
    program.records.remove(0).body
}

/// Answers the head of a guarded record: a jump past the trap to `start`.
fn head(start: Label, trap: Label) -> Vec<Instruction> {
    let (jump, trap) = (Instruction::Jump(start), Instruction::Label(trap));
    vec![jump, trap, Instruction::Trap, Instruction::Label(start)]
}

/// Answers the 32-bit register `index`.
const fn narrow(index: u32) -> Register {
    let ty = Type::I32;
    Register { index, ty }
}

/// Answers the row writing into `flag` whether the 64-bit register `a`
/// passes the 64-bit register `b`.
fn past(flag: Register, a: u32, b: u32) -> Instruction {
    let (op, a, b) = (Compare::GtU, self::wide(a), self::wide(b));
    Instruction::Compare { op, to: flag, a, b }
}

/// Answers the program of `records`, whose linear memory spans one page.
fn program(records: Vec<Record>) -> Program {
    let pages = 1;
    Program {
        records,
        pages,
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
