use ::std::collections::BTreeMap;

use ::polytime_core::{
    ir::{
        Access, Attributes, Binary, Bytes, Compare, Convert, Instruction,
        Label, Program, Record, Register, Type, Unary, Value,
    },
    plugin::{Asked, Guard, Plugin},
};
use ::polytime_plugin_signal::SignalPlugin;
use ::wasm_direct_core::error::ErrorKind;

/// One equation: its terms, each the word, the shift right and the mask, and
/// the value the exclusive or of the terms holds.
type Equation = (Vec<(usize, usize, u64)>, u64);

/// One relation: the premises and the conclusion.
type Relation = (Vec<Equation>, Equation);

#[test]
fn test_signal_guard() {
    let row = Instruction::Trap;
    let access = self::access(0);
    let asked = [
        Asked::Record(0),
        Asked::Instruction(&row),
        Asked::Read(&access),
        Asked::Write(&access),
        Asked::Division,
        Asked::Depth(u32::MAX),
        Asked::Steps(u64::MAX),
    ];
    let plugin = self::plugin(vec![(0, (Vec::new(), self::same(1, 0)))]);
    let guards: [&dyn Guard; 2] = [&plugin, &(plugin.clone(), ())];
    for guard in guards {
        let mut names = Vec::new();
        guard.names(&mut |name| names.push(name.to_owned()));
        assert_eq!(names, ["signal"]);
        assert_eq!(guard.establish(0), Attributes::empty());
        assert!(asked.into_iter().all(|asked| guard.admit(asked)));
        assert!(guard.settle(0).is_ok());
    }
    // The default plugin declares zero relations and keeps every program.
    assert_eq!(SignalPlugin::from(BTreeMap::new()), SignalPlugin::default());
    assert_ne!(plugin, SignalPlugin::default());
    let program = self::program(vec![self::record(Vec::new(), Vec::new())]);
    let mut kept = program.clone();
    SignalPlugin::default().transform(&mut kept, &[]).unwrap();
    assert_eq!(kept, program);
}

#[test]
fn test_signal_hold() {
    // A stage answers its word while the ready bit stays clear, and the next
    // word once the ready bit sets.
    let [word, ready, one, flag, next] = [0, 1, 2, 3, 4].map(self::wide);
    let body = vec![
        self::constant(one, 1),
        self::binary(Binary::And, flag, ready, one),
        Instruction::Branch {
            condition: flag,
            to: Label(0),
        },
        Instruction::Return(vec![word]),
        Instruction::Label(Label(0)),
        self::binary(Binary::Add, next, word, one),
        Instruction::Return(vec![next]),
    ];
    let stage = || vec![self::record(vec![word, ready], body.clone())];
    // Hold: an offered word, bit 0 of word 0, under a clear ready bit, bit 0
    // of word 1, answers word 0 itself.
    let offered = self::bit(0, 0, 1);
    let hold = (vec![offered.clone(), self::bit(1, 0, 0)], self::same(2, 0));
    assert_eq!(self::stop(stage(), vec![(0, hold)]), None);
    // Dropping the ready premise lets the advancing return break it.
    let loose = (vec![offered.clone()], self::same(2, 0));
    let broken = Some(ErrorKind::InvalidData);
    assert_eq!(self::stop(stage(), vec![(0, loose)]), broken);
    // A premise on the answer binds the returns that answer it: an answer
    // with bit 0 clear comes from a set ready bit alone.
    let answered = (
        vec![offered.clone(), self::bit(2, 0, 0)],
        self::bit(1, 0, 1),
    );
    assert_eq!(self::stop(stage(), vec![(0, answered)]), None);
    // A premise naming a word past the answers binds zero returns.
    let past = (vec![offered, self::bit(5, 0, 0)], self::same(2, 0));
    assert_eq!(self::stop(stage(), vec![(0, past)]), broken);
}

#[test]
fn test_signal_paired() {
    // Paired: the exclusive or of the two halves of a word survives a swap of
    // the halves, and a shift breaks it.
    let half = u64::from(u32::MAX);
    let terms = vec![(1, 0, half), (1, 32, half), (0, 0, half), (0, 32, half)];
    let paired: Relation = (Vec::new(), (terms, 0));
    let [word, by, to] = [0, 1, 2].map(self::wide);
    let swap = |op| {
        let body = vec![
            self::constant(by, 32),
            self::binary(op, to, word, by),
            Instruction::Return(vec![to]),
        ];
        vec![self::record(vec![word], body)]
    };
    for (op, stop) in [
        (Binary::Rotl, None),
        (Binary::Rotr, None),
        (Binary::ShrU, Some(ErrorKind::InvalidData)),
    ] {
        assert_eq!(self::stop(swap(op), vec![(0, paired.clone())]), stop);
    }
}

#[test]
fn test_signal_words() {
    // Each record takes the words 0 and 1 and answers word 2.
    let [x, y, to, s, t, u] = [0, 1, 2, 3, 4, 5].map(self::wide);
    let [f, g, h, n] = [6, 7, 8, 9].map(self::narrow);
    let float = Register {
        index: 10,
        ty: Type::F64,
    };
    let flags = |a, b| {
        vec![
            self::binary(Binary::Xor, h, a, b),
            self::convert(Convert::ExtendU, to, h),
        ]
    };
    let order = |op: [Compare; 2], c: [Register; 2]| {
        let mut rows = vec![
            self::compare(op[0], f, c[0], c[1]),
            self::compare(op[1], g, c[1], c[0]),
        ];
        rows.extend(flags(f, g));
        rows
    };
    let low = (vec![(2, 0, u64::MAX), (0, 0, u64::from(u32::MAX))], 0);
    let upper = (vec![(2, 8, u64::MAX >> 8)], u64::MAX >> 8);
    let union = vec![(2, 0, u64::MAX), (0, 0, u64::MAX), (1, 0, u64::MAX)];
    let rows: Vec<(Vec<Instruction>, Relation, Option<ErrorKind>)> = vec![
        // A product by two equals a shift by one, and a product by three
        // differs.
        (
            vec![
                self::constant(s, 2),
                self::binary(Binary::Mul, t, x, s),
                self::constant(s, 1),
                self::binary(Binary::Shl, u, x, s),
                self::binary(Binary::Xor, to, t, u),
            ],
            (Vec::new(), self::equals(2, 0)),
            None,
        ),
        (
            vec![
                self::constant(s, 3),
                self::binary(Binary::Mul, t, x, s),
                self::constant(s, 1),
                self::binary(Binary::Shl, u, x, s),
                self::binary(Binary::Xor, to, t, u),
            ],
            (Vec::new(), self::equals(2, 0)),
            Some(ErrorKind::InvalidData),
        ),
        // The set bits of a word and of its complement count 64.
        (
            vec![
                self::unary(Unary::Popcnt, s, x),
                self::constant(t, u64::MAX),
                self::binary(Binary::Xor, t, x, t),
                self::unary(Unary::Popcnt, t, t),
                self::binary(Binary::Add, to, s, t),
            ],
            (Vec::new(), self::equals(2, 64)),
            None,
        ),
        // A word of 1 leads 63 clear bits, and a word of 8 trails 3.
        (
            vec![self::unary(Unary::Clz, to, x)],
            (vec![self::equals(0, 1)], self::equals(2, 63)),
            None,
        ),
        (
            vec![self::unary(Unary::Ctz, to, x)],
            (vec![self::equals(0, 8)], self::equals(2, 3)),
            None,
        ),
        // A difference added back answers the word.
        (
            vec![
                self::binary(Binary::Sub, s, x, y),
                self::binary(Binary::Add, to, s, y),
            ],
            (Vec::new(), self::same(2, 0)),
            None,
        ),
        // Each order equals its mirror, and `Ne` holds the opposite of `Eq`.
        (
            order([Compare::LtU, Compare::GtU], [x, y]),
            (Vec::new(), self::equals(2, 0)),
            None,
        ),
        (
            order([Compare::LeS, Compare::GeS], [x, y]),
            (Vec::new(), self::equals(2, 0)),
            None,
        ),
        (
            order([Compare::Eq, Compare::Ne], [x, y]),
            (Vec::new(), self::equals(2, 1)),
            None,
        ),
        // A word with its top bit set stands below zero signed and above it
        // unsigned.
        (
            vec![
                self::constant(s, 0),
                self::compare(Compare::LtS, f, x, s),
                self::compare(Compare::GtU, g, x, s),
                self::binary(Binary::And, h, f, g),
                self::convert(Convert::ExtendU, to, h),
            ],
            (vec![self::bit(0, 63, 1)], self::equals(2, 1)),
            None,
        ),
        // The larger of two words is the one with the top bit set.
        (
            vec![
                self::compare(Compare::LtU, f, x, y),
                Instruction::Select {
                    to,
                    condition: f,
                    then: y,
                    otherwise: x,
                },
            ],
            (
                vec![self::bit(0, 63, 1), self::bit(1, 63, 0)],
                self::same(2, 0),
            ),
            None,
        ),
        // An arithmetic shift spreads bit 0 over the word.
        (
            vec![
                self::constant(s, 63),
                self::binary(Binary::Shl, t, x, s),
                self::binary(Binary::ShrS, to, t, s),
            ],
            (vec![self::bit(0, 0, 1)], self::equals(2, u64::MAX)),
            None,
        ),
        // Rotations by a variable amount undo each other.
        (
            vec![
                self::binary(Binary::Rotr, s, x, y),
                self::binary(Binary::Rotl, to, s, y),
            ],
            (Vec::new(), self::same(2, 0)),
            None,
        ),
        // A word with a clear bit 31 wraps and extends back to its low half,
        // and `Extend8S` spreads bit 7 over the bits above.
        (
            vec![
                self::convert(Convert::Wrap, n, x),
                self::convert(Convert::ExtendS, to, n),
            ],
            (vec![self::bit(0, 31, 0)], low),
            None,
        ),
        (
            vec![self::unary(Unary::Extend8S, to, x)],
            (vec![self::bit(0, 7, 1)], upper),
            None,
        ),
        // A word reinterpreted as a float and back keeps its bits.
        (
            vec![
                self::convert(Convert::Reinterpret, float, x),
                self::convert(Convert::Reinterpret, to, float),
            ],
            (Vec::new(), self::same(2, 0)),
            None,
        ),
        // A word with bit 5 set answers zero to `Eqz`.
        (
            vec![
                self::unary(Unary::Eqz, f, x),
                self::convert(Convert::ExtendU, to, f),
            ],
            (vec![self::bit(0, 5, 1)], self::equals(2, 0)),
            None,
        ),
        // The union and the meet of two words differ in their exclusive or.
        (
            vec![
                self::binary(Binary::Or, s, x, y),
                self::binary(Binary::And, t, x, y),
                self::binary(Binary::Xor, to, s, t),
            ],
            (Vec::new(), (union, 0)),
            None,
        ),
        // A quotient takes fresh bits, so a division by one breaks the word.
        (
            vec![self::constant(s, 1), self::binary(Binary::DivU, to, x, s)],
            (Vec::new(), self::same(2, 0)),
            Some(ErrorKind::InvalidData),
        ),
    ];
    for (at, (mut body, relation, stop)) in rows.into_iter().enumerate() {
        body.push(Instruction::Return(vec![to]));
        let record = vec![self::record(vec![x, y], body)];
        assert_eq!(self::stop(record, vec![(0, relation)]), stop, "{at}");
    }
}

#[test]
fn test_signal_control() {
    // Each record takes the words 0 and 1 and answers word 2.
    let [x, to, one, s, acc] = [0, 2, 3, 4, 5].map(self::wide);
    let [k, f] = [1, 6].map(self::narrow);
    let answer = |body| vec![self::record(vec![x, k], body)];
    let land = |label| Instruction::Label(Label(label));
    // A switch lands each index on its target and the rest on the default.
    let switch = vec![
        Instruction::Switch {
            index: k,
            targets: vec![Label(0), Label(1)],
            default: Label(2),
        },
        land(0),
        self::constant(to, 10),
        Instruction::Jump(Label(3)),
        land(1),
        self::constant(to, 20),
        Instruction::Jump(Label(3)),
        land(2),
        self::constant(to, 30),
        land(3),
        Instruction::Return(vec![to]),
    ];
    for (index, value) in [(0, 10), (1, 20), (2, 30), (u64::from(u32::MAX), 30)]
    {
        let relation = (vec![self::equals(1, index)], self::equals(2, value));
        let stop = self::stop(answer(switch.clone()), vec![(0, relation)]);
        assert_eq!(stop, None, "{index}");
    }
    let open = (Vec::new(), self::equals(2, 10));
    let stop = self::stop(answer(switch), vec![(0, open)]);
    assert_eq!(stop, Some(ErrorKind::InvalidData));
    // Four turns of a loop add the word four times: the answer holds the word
    // two bits up.
    let looped = vec![
        self::constant(s, 0),
        self::constant(acc, 0),
        self::constant(one, 1),
        land(0),
        self::binary(Binary::Add, acc, acc, x),
        self::binary(Binary::Add, s, s, one),
        self::constant(to, 4),
        self::compare(Compare::LtU, f, s, to),
        Instruction::Branch {
            condition: f,
            to: Label(0),
        },
        Instruction::Return(vec![acc]),
    ];
    let shifted = (vec![(2, 2, u64::MAX >> 2), (0, 0, u64::MAX >> 2)], 0);
    let clear = (vec![(2, 0, 3)], 0);
    let relations = vec![(0, (Vec::new(), shifted)), (0, (Vec::new(), clear))];
    assert_eq!(self::stop(answer(looped), relations), None);
    // Two runs meet at one landing: the answer holds 5 or 6, both 1 two bits
    // up, and bit 0 of the word picks one.
    let joined = vec![
        self::constant(one, 1),
        self::binary(Binary::And, s, x, one),
        Instruction::Branch {
            condition: s,
            to: Label(0),
        },
        self::constant(to, 5),
        Instruction::Jump(Label(1)),
        land(0),
        self::constant(to, 6),
        land(1),
        Instruction::Return(vec![to]),
    ];
    for relation in [
        (Vec::new(), (vec![(2, 2, u64::MAX >> 2)], 1)),
        (vec![self::bit(0, 0, 1)], self::equals(2, 6)),
        (vec![self::bit(0, 0, 0)], self::equals(2, 5)),
    ] {
        let stop = self::stop(answer(joined.clone()), vec![(0, relation)]);
        assert_eq!(stop, None);
    }
    // A run that traps or passes the end of the body answers zero words.
    let trapped = vec![
        self::constant(one, 1),
        self::binary(Binary::And, s, x, one),
        Instruction::Branch {
            condition: s,
            to: Label(0),
        },
        Instruction::Trap,
        land(0),
        Instruction::Return(vec![x]),
    ];
    let set = (Vec::new(), self::bit(2, 0, 1));
    assert_eq!(self::stop(answer(trapped), vec![(0, set.clone())]), None);
    let ended = vec![self::constant(to, 0)];
    assert_eq!(self::stop(answer(ended), vec![(0, set)]), None);
}

#[test]
fn test_signal_fresh() {
    // Loads, globals and calls write fresh bits into the registers they write
    // alone, and the words of the parameters on entry stay as they came.
    let [x, to, s, t] = [0, 1, 2, 3].map(self::wide);
    let answer = |body| vec![self::record(vec![x], body)];
    let access = self::access(s.index);
    let call = |results| Instruction::Call {
        record: 0,
        arguments: vec![x],
        results,
    };
    let kept = vec![
        Instruction::Load {
            to: s,
            access,
            signed: false,
        },
        Instruction::Store { from: s, access },
        Instruction::Fence,
        Instruction::GlobalGet { to: t, global: 0 },
        call(vec![t]),
        Instruction::Return(vec![x]),
    ];
    let same = (Vec::new(), self::same(1, 0));
    assert_eq!(self::stop(answer(kept), vec![(0, same.clone())]), None);
    let broken = Some(ErrorKind::InvalidData);
    let written = vec![call(vec![x]), Instruction::Return(vec![x])];
    assert_eq!(self::stop(answer(written), vec![(0, same)]), broken);
    let zero = (Vec::new(), self::equals(1, 0));
    let loaded = vec![
        Instruction::Load {
            to,
            access,
            signed: false,
        },
        Instruction::Return(vec![to]),
    ];
    assert_eq!(self::stop(answer(loaded), vec![(0, zero.clone())]), broken);
    // A register read ahead of every write holds fresh bits, alike at each
    // read.
    let unset = vec![Instruction::Return(vec![t])];
    assert_eq!(self::stop(answer(unset), vec![(0, zero.clone())]), broken);
    let twice = vec![
        self::binary(Binary::Xor, to, t, t),
        Instruction::Return(vec![to]),
    ];
    assert_eq!(self::stop(answer(twice), vec![(0, zero)]), None);
}

#[test]
fn test_signal_open() {
    let [x, y, to, s] = [0, 1, 2, 3].map(self::wide);
    let answer = |body| vec![self::record(vec![x, y], body)];
    let open = Some(ErrorKind::InvalidInput);
    let returned = answer(vec![Instruction::Return(vec![x])]);
    let same = (Vec::new(), self::same(2, 0));
    // A relation of a record past the program, and a conclusion naming a word
    // past the answers, stay open.
    let past = vec![(1, same.clone())];
    assert_eq!(self::stop(returned.clone(), past), open);
    let word = vec![(0, (Vec::new(), self::equals(3, 0)))];
    assert_eq!(self::stop(returned, word), open);
    // A transfer to a label outside the body stays open.
    let jump = answer(vec![Instruction::Jump(Label(9))]);
    assert_eq!(self::stop(jump, vec![(0, same.clone())]), open);
    // A loop on fresh bits passes the budget of variables, and a product of
    // two words passes the budget of nodes.
    let looped = vec![
        Instruction::Label(Label(0)),
        Instruction::GlobalGet { to: s, global: 0 },
        Instruction::Branch {
            condition: s,
            to: Label(0),
        },
        Instruction::Return(vec![x]),
    ];
    assert_eq!(self::stop(answer(looped), vec![(0, same.clone())]), open);
    let product = vec![
        self::binary(Binary::Mul, to, x, y),
        Instruction::Return(vec![to]),
    ];
    assert_eq!(self::stop(answer(product), vec![(0, same)]), open);
}

#[test]
fn test_signal_chain() {
    // A chain walks the relations of both plugins in order, over every
    // record, and stops at the first relation a record breaks.
    let x = self::wide(0);
    let returned = self::record(vec![x], vec![Instruction::Return(vec![x])]);
    let program = self::program(vec![returned.clone(), returned]);
    let same = (Vec::new(), self::same(1, 0));
    let zero = (Vec::new(), self::equals(1, 0));
    let holds = self::plugin(vec![(0, same.clone()), (1, same)]);
    let breaks = self::plugin(vec![(1, zero)]);
    let chain = (holds.clone(), ((), breaks));
    let mut names = Vec::new();
    chain.names(&mut |name| names.push(name.to_owned()));
    assert_eq!(names, ["signal", "signal"]);
    let mut walked = program.clone();
    let stop = chain.transform(&mut walked, &[]).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidData);
    (holds, ()).transform(&mut walked, &[]).unwrap();
    assert_eq!(walked, program);
}

/// Answers the read of eight bytes at the address register `index`.
fn access(index: u32) -> Access {
    Access {
        address: self::wide(index),
        offset: 0,
        bytes: Bytes::Eight,
        atomic: false,
    }
}

/// Answers the operation `op` of `a` and `b` into `to`.
fn binary(op: Binary, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Binary { op, to, a, b }
}

/// Answers the equation that bit `at` of word `word` holds `value`.
fn bit(word: usize, at: usize, value: u64) -> Equation {
    (vec![(word, at, 1)], value)
}

/// Answers the comparison `op` of `a` and `b` into `to`.
fn compare(op: Compare, to: Register, a: Register, b: Register) -> Instruction {
    Instruction::Compare { op, to, a, b }
}

/// Answers the constant `value` at the width of `to`.
fn constant(to: Register, value: u64) -> Instruction {
    let value = match to.ty {
        Type::I32 => Value::I32(u32::try_from(value).unwrap()),
        _ => Value::I64(value),
    };
    Instruction::Const { to, value }
}

/// Answers the conversion `op` of `from` into `to`.
fn convert(op: Convert, to: Register, from: Register) -> Instruction {
    Instruction::Convert { op, to, from }
}

/// Answers the equation that word `word` holds `value`.
fn equals(word: usize, value: u64) -> Equation {
    (vec![(word, 0, u64::MAX)], value)
}

/// Answers the 32-bit register `index`.
const fn narrow(index: u32) -> Register {
    let ty = Type::I32;
    Register { index, ty }
}

/// Answers the plugin over `relations`, each with the ordinal of its record.
fn plugin(relations: Vec<(u32, Relation)>) -> SignalPlugin {
    let mut declared = BTreeMap::<u32, Vec<Relation>>::new();
    for (record, relation) in relations {
        declared.entry(record).or_default().push(relation);
    }
    SignalPlugin::from(declared)
}

/// Answers the program of `records`, entering record 0.
fn program(records: Vec<Record>) -> Program {
    Program {
        entry: Some(0),
        records,
        pages: 1,
        ..Program::default()
    }
}

/// Answers the record over `parameters` and `body`.
fn record(parameters: Vec<Register>, body: Vec<Instruction>) -> Record {
    let (name, results) = ("record".into(), vec![Type::I64]);
    Record {
        name,
        extension: None,
        parameters,
        results,
        body,
    }
}

/// Answers the equation that words `a` and `b` hold equal bits.
fn same(a: usize, b: usize) -> Equation {
    (vec![(a, 0, u64::MAX), (b, 0, u64::MAX)], 0)
}

/// Answers the stop the plugin over `relations` raises on the program of
/// `records`, `None` where every relation holds; the program stays as it
/// stands either way.
fn stop(
    records: Vec<Record>,
    relations: Vec<(u32, Relation)>,
) -> Option<ErrorKind> {
    let program = self::program(records);
    let mut walked = program.clone();
    let walk = self::plugin(relations).transform(&mut walked, &[]);
    assert_eq!(walked, program);
    walk.err().map(|stop| *stop.kind())
}

/// Answers the operation `op` of `from` into `to`.
fn unary(op: Unary, to: Register, from: Register) -> Instruction {
    Instruction::Unary { op, to, from }
}

/// Answers the 64-bit register `index`.
const fn wide(index: u32) -> Register {
    let ty = Type::I64;
    Register { index, ty }
}
