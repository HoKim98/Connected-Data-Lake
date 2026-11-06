use ::polytime_core::{
    ir::{
        Access, Atomic, Attributes, Binary, Bytes, Convert, Gemm, Instruction,
        Matrix, Program, Record, Register, Type, Unary, Value,
    },
    plugin::{Asked, Guard, Plugin},
};
use ::polytime_plugin_cost::CostPlugin;

#[test]
fn test_cost_guard() {
    let mut names = Vec::new();
    CostPlugin::default().names(&mut |name| names.push(name.to_owned()));
    assert_eq!(names, ["cost"]);
    assert_eq!(CostPlugin::from(None), CostPlugin::default());
    assert_eq!(CostPlugin::default().establish(0), Attributes::empty());
    let bounded = CostPlugin::from(Some(0));
    assert_eq!(bounded.establish(7), Attributes::BOUNDED_COST);
    assert!(bounded.settle(7).is_ok());
}

#[test]
fn test_cost_prices() {
    let [n, m] = [0, 1].map(|index| Register {
        index,
        ty: Type::I32,
    });
    let [f, g] = [2, 3].map(|index| Register {
        index,
        ty: Type::F32,
    });
    let atomic = Access {
        address: n,
        offset: 0,
        bytes: Bytes::Eight,
        atomic: true,
    };
    let plain = Access {
        address: n,
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let matrix = Matrix {
        address: n,
        stride: m,
    };
    // Each instruction and its price: the base price of one and the price
    // of each family it holds.
    let rows = [
        (
            Instruction::Const {
                to: n,
                value: Value::I32(1),
            },
            1,
        ),
        (
            Instruction::Const {
                to: f,
                value: Value::F32(0),
            },
            4,
        ),
        (
            Instruction::Binary {
                op: Binary::DivS,
                to: n,
                a: n,
                b: m,
            },
            21,
        ),
        (
            Instruction::Load {
                to: n,
                access: atomic,
                signed: false,
            },
            33,
        ),
        (
            Instruction::Store {
                from: f,
                access: plain,
            },
            4,
        ),
        (
            Instruction::Atomic {
                op: Atomic::Add,
                to: n,
                access: atomic,
                value: m,
            },
            33,
        ),
        (Instruction::Fence, 33),
        (
            Instruction::Host {
                import: 0,
                arguments: vec![n],
                results: Vec::new(),
            },
            17,
        ),
        (
            Instruction::CallIndirect {
                callee: n,
                arguments: Vec::new(),
                results: vec![m],
            },
            17,
        ),
        (Instruction::MemoryGrow { to: n, pages: m }, 17),
        (
            Instruction::MemoryCopy {
                to: n,
                from: m,
                length: m,
            },
            17,
        ),
        (Instruction::Exp { to: f, from: g }, 20),
        (
            Instruction::Map {
                op: Unary::Abs,
                element: Type::I32,
                to: n,
                from: m,
                count: m,
            },
            17,
        ),
        (
            Instruction::Gemm(Gemm {
                element: Type::F32,
                rows: n,
                columns: m,
                depth: m,
                a: matrix,
                b: matrix,
                c: matrix,
            }),
            20,
        ),
        (
            Instruction::Convert {
                op: Convert::TruncS,
                to: n,
                from: f,
            },
            4,
        ),
    ];
    // A record opens its ledger at the entry price of eight.
    let entry = Asked::Record(0);
    assert!(self::spends(8, &[entry]));
    for (row, price) in &rows {
        assert!(self::spends(8 + price, &[entry, Asked::Instruction(row)]));
    }
    // A read adds its bytes, a write adds two beside its bytes, a call adds
    // four per frame of its depth, and a division and a step add zero.
    let (load, store, division) = (&rows[3].0, &rows[4].0, &rows[2].0);
    let read = [entry, Asked::Instruction(load), Asked::Read(&atomic)];
    assert!(self::spends(8 + 33 + 8, &read));
    let write = [entry, Asked::Instruction(store), Asked::Write(&plain)];
    assert!(self::spends(8 + 4 + 2 + 4, &write));
    let divide = [entry, Asked::Instruction(division), Asked::Division];
    assert!(self::spends(8 + 21, &divide));
    assert!(self::spends(8 + 12, &[entry, Asked::Depth(3)]));
    assert!(self::spends(8, &[entry, Asked::Steps(1000)]));
}

#[test]
fn test_cost_budget() {
    let row = Instruction::Const {
        to: Register {
            index: 0,
            ty: Type::I32,
        },
        value: Value::I32(0),
    };
    let step = Asked::Instruction(&row);
    let plugin = CostPlugin::from(Some(10));
    let answers =
        [Asked::Record(0), step, step, step].map(|asked| plugin.admit(asked));
    assert_eq!(answers, [true, true, true, false]);
    // Each record opens its ledger afresh.
    let plugin = CostPlugin::from(Some(9));
    for record in 0..4 {
        assert!(plugin.admit(Asked::Record(record)));
        assert!(plugin.admit(step));
    }
    let plugin = CostPlugin::default();
    assert!((0..1000).all(|_| plugin.admit(Asked::Depth(u32::MAX))));
}

#[test]
fn test_cost_chain() {
    let row = Instruction::Const {
        to: Register {
            index: 0,
            ty: Type::I32,
        },
        value: Value::I32(0),
    };
    let chain = (CostPlugin::from(Some(9)), ());
    let mut names = Vec::new();
    chain.names(&mut |name| names.push(name.to_owned()));
    assert_eq!(names, ["cost"]);
    assert_eq!(chain.establish(0), Attributes::BOUNDED_COST);
    assert!(chain.admit(Asked::Record(0)));
    assert!(chain.admit(Asked::Instruction(&row)));
    assert!(!chain.admit(Asked::Instruction(&row)));
    // The rewrite half keeps every program as it stands.
    let record = Record {
        name: "record".into(),
        parameters: Vec::new(),
        results: Vec::new(),
        body: vec![row],
    };
    let program = Program {
        records: vec![record],
        pages: 1,
        ..Program::default()
    };
    let mut rewritten = program.clone();
    chain.transform(&mut rewritten, &[]).unwrap();
    CostPlugin::default()
        .transform(&mut rewritten, &[])
        .unwrap();
    assert_eq!(rewritten, program);
}

/// Answers `true` where `questions` spend `price` exactly: a budget of
/// `price` admits every question, and a budget one below declines one.
fn spends(price: u64, questions: &[Asked<'_>]) -> bool {
    let admits = |budget| {
        let plugin = CostPlugin::from(Some(budget));
        questions.iter().all(|&asked| plugin.admit(asked))
    };
    admits(price) && !admits(price - 1)
}
