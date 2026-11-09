use ::polytime_core::{
    ir::{
        Access, Attributes, Binary, Bytes, Compare, Instruction, Label,
        Program, Record, Register, Type, Value,
    },
    plugin::{Asked, Guard, Plugin},
};
use ::polytime_plugin_loops::LoopsPlugin;

#[test]
fn test_loops_guard() {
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
    let guards: [&dyn Guard; 2] =
        [&LoopsPlugin::default(), &(LoopsPlugin::default(), ())];
    for guard in guards {
        let mut names = Vec::new();
        guard.names(&mut |name| names.push(name.to_owned()));
        assert_eq!(names, ["loops"]);
        // A plugin that has read zero programs establishes zero attributes.
        assert_eq!(guard.establish(0), Attributes::empty());
        assert!(asked.into_iter().all(|asked| guard.admit(asked)));
        assert!(guard.settle(0).is_ok());
    }
}

#[test]
fn test_loops_orders() {
    // Each counter: its type, the order that returns, its step, its bound
    // (register 1 where `None`), and whether its loop ends.
    let rows = [
        // An odd step meets every value of its width, so it meets a value
        // outside the order against any bound.
        (Type::I32, Compare::LtU, 1, None, true),
        (Type::I32, Compare::LtS, 3, None, true),
        (Type::I32, Compare::GtU, 1, None, true),
        (Type::I32, Compare::GtS, 5, None, true),
        (Type::I32, Compare::Eq, 1, None, true),
        (Type::I32, Compare::Ne, 1, None, true),
        (Type::I64, Compare::Ne, u64::MAX, None, true),
        // An even step skips values, and an order that holds of equal values
        // holds of every value against one end of its width.
        (Type::I32, Compare::Ne, 2, None, false),
        (Type::I32, Compare::LeU, 1, None, false),
        (Type::I32, Compare::GeS, 1, None, false),
        // A constant bound short of the last value of the order leaves.
        (Type::I32, Compare::LeU, 1, Some(10), true),
        (Type::I32, Compare::LeU, 1, Some(0xffff_ffff), false),
        (Type::I64, Compare::LeU, 1, Some(0xffff_ffff), true),
        (Type::I64, Compare::LeU, 1, Some(u64::MAX), false),
        (Type::I32, Compare::GeU, 0xffff_ffff, Some(1), true),
        (Type::I32, Compare::GeU, 0xffff_ffff, Some(0), false),
        (Type::I32, Compare::LeS, 1, Some(0), true),
        (Type::I32, Compare::LeS, 1, Some(0x7fff_ffff), false),
        (Type::I32, Compare::GeS, 1, Some(0x8000_0001), true),
        (Type::I32, Compare::GeS, 1, Some(0x8000_0000), false),
    ];
    for (ty, op, step, bound, ends) in rows {
        let body = self::counter(ty, op, step, bound);
        assert_eq!(self::ends(body), ends, "{ty:?} {op:?} {step} {bound:?}");
    }
}

#[test]
fn test_loops_steps() {
    let [i, n, s, flag, x, y] = [0, 1, 2, 3, 4, 5].map(self::narrow);
    let (one, add) = (self::constant(s, 1), self::binary(Binary::Add, i, i, s));
    let below = self::compare(Compare::LtU, flag, i, n);
    // The counter counts through copies, on the right of the order, and as
    // the condition of the return itself.
    assert!(self::ends(self::looped(
        flag,
        vec![
            one.clone(),
            Instruction::Move { to: x, from: i },
            self::binary(Binary::Add, x, x, s),
            Instruction::Move { to: i, from: x },
            below.clone(),
        ],
    )));
    let above = self::compare(Compare::GtU, flag, n, i);
    assert!(self::ends(self::looped(
        flag,
        vec![one.clone(), add.clone(), above]
    )));
    let down = self::binary(Binary::Sub, i, i, s);
    assert!(self::ends(self::looped(i, vec![one.clone(), down.clone()])));
    // The walk takes every register at the landing as the value it holds
    // there, so a step written ahead of the loop leaves a sum of two
    // registers.
    let mut ahead = vec![one.clone()];
    ahead.extend(self::looped(i, vec![down]));
    assert!(!self::ends(ahead));
    // Loads, stores, globals and calls drop the facts of the registers they
    // write, and of those alone.
    let access = Access {
        address: y,
        offset: 0,
        bytes: Bytes::Four,
        atomic: false,
    };
    let call = |results| Instruction::Call {
        record: 0,
        arguments: vec![x],
        results,
    };
    assert!(self::ends(self::looped(
        flag,
        vec![
            Instruction::Load {
                to: x,
                access,
                signed: false,
            },
            Instruction::Store { from: x, access },
            Instruction::GlobalGet { to: x, global: 0 },
            call(vec![y]),
            one.clone(),
            add.clone(),
            below.clone(),
        ],
    )));
    // A call writing the counter and a loop moving its bound keep their
    // records outside `BOUNDED_LOOPS`.
    assert!(!self::ends(self::looped(
        flag,
        vec![one.clone(), add.clone(), call(vec![i]), below.clone()],
    )));
    let moved = self::binary(Binary::Add, n, n, s);
    assert!(!self::ends(self::looped(
        flag,
        vec![one.clone(), add.clone(), moved, below.clone()],
    )));
    // Floats hold zero counters.
    let [f, g, h] = [6, 7, 8].map(|index| Register {
        index,
        ty: Type::F32,
    });
    let float = vec![
        Instruction::Const {
            to: g,
            value: Value::F32(1.0_f32.to_bits()),
        },
        self::binary(Binary::Add, f, f, g),
        self::compare(Compare::Lt, flag, f, h),
    ];
    assert!(!self::ends(self::looped(flag, float)));
    // Paths that join hold the step they share, and drop the steps they hold
    // apart.
    let paths = |other| {
        self::looped(
            flag,
            vec![
                self::branch(x, 1),
                self::constant(s, 1),
                self::jump(2),
                self::label(1),
                self::constant(s, other),
                self::label(2),
                add.clone(),
                below.clone(),
            ],
        )
    };
    assert!(self::ends(paths(1)));
    assert!(!self::ends(paths(3)));
}

#[test]
fn test_loops_latches() {
    let [i, n, s, flag] = [0, 1, 2, 3].map(self::narrow);
    // A jump to the landing behind a branch out returns where the branch
    // stays: while the counter stays below the bound, at or above it, or at
    // zero.
    let behind = |op, condition| {
        self::ends(vec![
            self::label(0),
            self::constant(s, 1),
            self::binary(Binary::Add, i, i, s),
            self::compare(op, flag, i, n),
            self::branch(condition, 1),
            self::jump(0),
            self::label(1),
            Instruction::Return(Vec::new()),
        ])
    };
    assert!(behind(Compare::GeU, flag));
    assert!(!behind(Compare::LtU, flag));
    assert!(behind(Compare::LtU, i));
    // A constant condition returns zero times where it holds zero, and on
    // every turn elsewhere.
    let constant = |bits| {
        self::ends(vec![
            self::label(0),
            self::constant(flag, bits),
            self::branch(flag, 0),
            Instruction::Return(Vec::new()),
        ])
    };
    assert!(constant(0));
    assert!(!constant(1));
    // A return through a jump alone or through a switch holds zero orders.
    assert!(!self::ends(vec![self::label(0), self::jump(0)]));
    let switch = Instruction::Switch {
        index: i,
        targets: vec![Label(0)],
        default: Label(1),
    };
    assert!(!self::ends(vec![
        self::label(0),
        switch,
        self::label(1),
        Instruction::Return(Vec::new()),
    ]));
}

#[test]
fn test_loops_copies() {
    // A jump to the landing behind copies, the moves a phi lands through,
    // returns under the transfer that alone enters the label opening its run:
    // a branch taking the return, or a jump behind a branch falling through,
    // past the charges of fuel at the head of the run as well.
    let [i, n, s, next, flag, t, x, low] =
        [0, 1, 2, 3, 4, 5, 6, 7].map(self::narrow);
    let [fuel, price] = [8, 9].map(|index| Register {
        index,
        ty: Type::I64,
    });
    let copies = |op, taken, rows: &[Instruction]| {
        let (to, other) = if taken { (1, 2) } else { (2, 1) };
        let mut body = vec![
            self::jump(8),
            self::label(9),
            Instruction::Trap,
            self::label(8),
            self::label(0),
            self::constant(s, 1),
            self::binary(Binary::Add, next, i, s),
            self::compare(op, flag, next, n),
            self::branch(flag, to),
            self::jump(other),
            self::label(1),
        ];
        body.extend_from_slice(rows);
        body.extend([
            Instruction::Move { to: t, from: next },
            Instruction::Move { to: i, from: t },
            self::jump(0),
            self::label(2),
            Instruction::Return(Vec::new()),
        ]);
        self::ends(body)
    };
    let charge = [
        self::constant(price, 3),
        Instruction::GlobalGet {
            to: fuel,
            global: 0,
        },
        self::compare(Compare::LtU, low, fuel, price),
        self::branch(low, 9),
        self::binary(Binary::Sub, fuel, fuel, price),
        Instruction::GlobalSet {
            global: 0,
            from: fuel,
        },
    ];
    for rows in [&[][..], &charge] {
        assert!(copies(Compare::LtU, true, rows));
        assert!(copies(Compare::GeU, false, rows));
        assert!(!copies(Compare::GeU, true, rows));
    }
    // The comparison counts where the transfer reads it, so a copy writing
    // its register afterwards keeps the record outside `BOUNDED_LOOPS`.
    let rewrite = [
        self::compare(Compare::LtU, x, next, n),
        Instruction::Move { to: flag, from: x },
    ];
    assert!(!copies(Compare::GeU, true, &rewrite));
}

#[test]
fn test_loops_shapes() {
    let [i, n, s, flag, x, j, m] = [0, 1, 2, 3, 4, 5, 6].map(self::narrow);
    let back = Instruction::Return(Vec::new());
    // Two loops in a row end.
    let mut row = self::count(0);
    row.extend(self::count(1));
    row.push(back.clone());
    assert!(self::ends(row));
    // A loop that leaves to a trap at the head of its record ends: the
    // guards of the bounds and fuel plugins take that form.
    let mut guarded = vec![
        self::jump(5),
        self::label(6),
        Instruction::Trap,
        self::label(5),
        self::label(0),
        self::constant(s, 1),
        self::binary(Binary::Add, i, i, s),
        self::compare(Compare::GtU, x, i, n),
        self::branch(x, 6),
    ];
    guarded.extend_from_slice(&self::count(0)[3..]);
    guarded.push(back.clone());
    assert!(self::ends(guarded));
    // Records of zero loops end.
    assert!(self::ends(Vec::new()));
    assert!(self::ends(vec![
        self::branch(flag, 1),
        self::constant(i, 0),
        self::jump(2),
        self::label(1),
        self::constant(i, 1),
        self::label(2),
        back.clone(),
    ]));
    // A second entry into the loop, a loop holding a loop and a second
    // return to one landing keep their records outside `BOUNDED_LOOPS`.
    let mut entries = vec![self::branch(x, 1), self::label(0), self::label(1)];
    entries.extend_from_slice(&self::count(0)[1..]);
    entries.push(back.clone());
    assert!(!self::ends(entries));
    let mut nested = vec![self::label(0)];
    nested.extend(self::count(1));
    nested.extend([
        self::constant(s, 1),
        self::binary(Binary::Add, j, j, s),
        self::compare(Compare::LtU, flag, j, m),
        self::branch(flag, 0),
        back.clone(),
    ]);
    assert!(!self::ends(nested));
    let mut twice = self::count(0);
    twice.insert(4, self::branch(x, 0));
    twice.push(back);
    assert!(!self::ends(twice));
}

#[test]
fn test_loops_records() {
    let endless = vec![self::label(0), self::jump(0)];
    let mut counted = self::count(0);
    counted.push(Instruction::Return(Vec::new()));
    let program = self::program(vec![counted, endless.clone(), Vec::new()]);
    let (plugin, chain) =
        (LoopsPlugin::default(), (LoopsPlugin::default(), ()));
    let mut read = program.clone();
    plugin.transform(&mut read, &[]).unwrap();
    chain.transform(&mut read, &[]).unwrap();
    assert_eq!(read, program);
    // Each answer belongs to its record, a copy carries the answers along,
    // and records past the program hold zero attributes.
    let (bounded, empty) = (Attributes::BOUNDED_LOOPS, Attributes::empty());
    let attributes = |guard: &dyn Guard| {
        [0, 1, 2, 3, u32::MAX].map(|record| guard.establish(record))
    };
    let copy = plugin.clone();
    let guards: [&dyn Guard; 3] = [&plugin, &chain, &copy];
    for guard in guards {
        let answers = [bounded, empty, bounded, empty, empty];
        assert_eq!(attributes(guard), answers);
    }
    // A rewrite of another program takes the place of every answer.
    let mut other = self::program(vec![endless]);
    plugin.transform(&mut other, &[]).unwrap();
    assert_eq!(attributes(&plugin), [empty; 5]);
    assert_eq!(attributes(&copy)[0], bounded);
}

/// Answers the row applying `op` to `a` and `b` into `to`.
fn binary(op: Binary, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a, b }
}

/// Answers the row branching from `condition` to `Label(label)`.
fn branch(condition: Register, label: u32) -> Instruction {
    let to = Label(label);
    Instruction::Branch { condition, to }
}

/// Answers the row comparing `a` and `b` with `op` into `to`.
fn compare(op: Compare, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Compare { op, to, a, b }
}

/// Answers the row writing `bits` into the integer register `to`.
fn constant(to: Register, bits: u64) -> Instruction {
    let value = match to.ty {
        Type::I32 => Value::I32(u32::try_from(bits).unwrap()),
        _ => Value::I64(bits),
    };
    Instruction::Const { to, value }
}

/// Answers the loop at `Label(landing)` that adds one to the 32-bit counter
/// 0 and returns while it stays below the bound 1.
fn count(landing: u32) -> Vec<Instruction> {
    let [i, n, s, flag] = [0, 1, 2, 3].map(self::narrow);
    vec![
        self::label(landing),
        self::constant(s, 1),
        self::binary(Binary::Add, i, i, s),
        self::compare(Compare::LtU, flag, i, n),
        self::branch(flag, landing),
    ]
}

/// Answers the loop that adds `step` to the counter, register 0 of `ty`, and
/// returns while `op` holds of the counter and its bound: register 1, or the
/// constant `bound` the loop writes there where a caller names one.
fn counter(
    ty: Type,
    op: Compare,
    step: u64,
    bound: Option<u64>,
) -> Vec<Instruction> {
    let [i, n, s] = [0, 1, 2].map(|index| Register { index, ty });
    let flag = self::narrow(3);
    let mut body =
        vec![self::constant(s, step), self::binary(Binary::Add, i, i, s)];
    body.extend(bound.map(|bits| self::constant(n, bits)));
    body.push(self::compare(op, flag, i, n));
    self::looped(flag, body)
}

/// Answers whether the plugin establishes `BOUNDED_LOOPS` of the record over
/// `body`, keeping the program as it stands.
fn ends(body: Vec<Instruction>) -> bool {
    let program = self::program(vec![body]);
    let (plugin, mut read) = (LoopsPlugin::default(), program.clone());
    plugin.transform(&mut read, &[]).unwrap();
    assert_eq!(read, program);
    plugin.establish(0) == Attributes::BOUNDED_LOOPS
}

/// Answers the row jumping to `Label(label)`.
fn jump(label: u32) -> Instruction {
    Instruction::Jump(Label(label))
}

/// Answers the row marking `Label(label)`.
fn label(label: u32) -> Instruction {
    Instruction::Label(Label(label))
}

/// Answers the loop at `Label(0)` over `rows` that returns while `condition`
/// holds a value other than zero.
fn looped(condition: Register, rows: Vec<Instruction>) -> Vec<Instruction> {
    let mut body = vec![self::label(0)];
    body.extend(rows);
    body.push(self::branch(condition, 0));
    body.push(Instruction::Return(Vec::new()));
    body
}

/// Answers the 32-bit register `index`.
const fn narrow(index: u32) -> Register {
    let ty = Type::I32;
    Register { index, ty }
}

/// Answers the program of the records over `bodies`.
fn program(bodies: Vec<Vec<Instruction>>) -> Program {
    let records = bodies.into_iter().map(|body| Record {
        name: "record".into(),
        extension: None,
        parameters: Vec::new(),
        results: Vec::new(),
        body,
    });
    Program {
        records: records.collect(),
        ..Program::default()
    }
}
