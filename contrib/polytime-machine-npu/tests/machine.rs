#![allow(clippy::as_conversions)]

use ::core::ops::Range;

use ::polyasm_plugin_math::Elementary;
use ::polyasm_plugin_matrix::Shape;
use ::polyasm_plugin_tensor::Gemm;
use ::polytime_backend_aot::AotBackend;
use ::polytime_core::{
    backend::{Backend, Compile},
    ir::{
        Access, Architecture, Attributes, Binary, Bytes, Compare, Convert,
        Data, Extension, Families, Instruction, Label, Program, Record,
        Register, Type, Unary, Value,
    },
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_npu::RngdMachine;
use ::wasm_direct_core::error::ErrorKind;

/// Answers a register of an index and a type.
fn reg(index: u32, ty: Type) -> Register {
    Register { index, ty }
}

/// Answers a program of one record over `parameters`, answering `results`,
/// with one page of linear memory and the bytes of `data` at zero.
fn program(
    parameters: Vec<Register>,
    results: Vec<Type>,
    body: Vec<Instruction>,
    data: Vec<u8>,
) -> Program {
    Program {
        entry: Some(0),
        records: vec![Record {
            name: "record".into(),
            extension: None,
            parameters,
            results,
            body,
        }],
        pages: 1,
        data: vec![Data { at: 0, bytes: data }],
        ..Program::default()
    }
}

/// Answers the machine that lays and closes every record of `program`.
fn compile(program: &Program) -> RngdMachine {
    let mut machine = RngdMachine::try_from(program).unwrap();
    for record in 0..program.records.len() as u32 {
        machine.open(program, record).unwrap();
        for row in &program.records[record as usize].body {
            machine.emit(row).unwrap();
        }
        machine.close().unwrap();
    }
    machine
}

/// Answers the results of the entry of `program` over `arguments`.
fn enter(program: &Program, arguments: &[Value]) -> Vec<Value> {
    let mut machine = compile(program);
    let count = program.records[0].results.len();
    let mut results = vec![Value::I32(0); count];
    machine.enter(0, arguments, &mut results).unwrap();
    results
}

#[test]
fn test_machine_capabilities() {
    let spells =
        Families::FLOAT | Families::DIVIDE | Families::GROW | Families::MEMORY;
    let demands = Attributes::BOUNDED_MEMORY | Attributes::BOUNDED_LOOPS;
    let capabilities = Capabilities {
        spells,
        accelerates: Families::MEMORY,
        demands,
        architecture: Architecture::Npu,
        extensions: &[
            "lane", "math", "matrix", "memory", "tensor", "transfer", "vector",
        ],
    };
    assert_eq!(RngdMachine::default().capabilities(), capabilities);
}

#[test]
fn test_machine_integer() {
    let [a, b] = [reg(0, Type::I64), reg(1, Type::I64)];
    let out: Vec<Register> = (2..9).map(|k| reg(k, Type::I64)).collect();
    let flag = reg(9, Type::I32);
    let body = vec![
        Instruction::Binary {
            op: Binary::Add,
            to: out[0],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::Sub,
            to: out[1],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::Mul,
            to: out[2],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::DivS,
            to: out[3],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::RemS,
            to: out[4],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::Shl,
            to: out[5],
            a,
            b,
        },
        Instruction::Binary {
            op: Binary::ShrU,
            to: out[6],
            a,
            b,
        },
        Instruction::Compare {
            op: Compare::GtS,
            to: flag,
            a,
            b,
        },
        Instruction::Return(out.iter().copied().chain([flag]).collect()),
    ];
    let results = Type::I64;
    let types = vec![results; 7].into_iter().chain([Type::I32]).collect();
    let program = self::program(vec![a, b], types, body, Vec::new());
    let answers = self::enter(&program, &[Value::I64(20), Value::I64(6)]);
    assert_eq!(
        answers,
        vec![
            Value::I64(26),
            Value::I64(14),
            Value::I64(120),
            Value::I64(3),
            Value::I64(2),
            Value::I64(20 << 6),
            Value::I64(20 >> 6),
            Value::I32(1),
        ]
    );
}

#[test]
fn test_machine_float() {
    let [x, y] = [reg(0, Type::F32), reg(1, Type::F32)];
    let out: Vec<Register> = (2..9).map(|k| reg(k, Type::F32)).collect();
    let body = vec![
        Instruction::Binary {
            op: Binary::Add,
            to: out[0],
            a: x,
            b: y,
        },
        Instruction::Binary {
            op: Binary::Mul,
            to: out[1],
            a: x,
            b: y,
        },
        Instruction::Binary {
            op: Binary::Div,
            to: out[2],
            a: x,
            b: y,
        },
        Instruction::Unary {
            op: Unary::Sqrt,
            to: out[3],
            from: x,
        },
        Instruction::Binary {
            op: Binary::Min,
            to: out[4],
            a: x,
            b: y,
        },
        Instruction::Binary {
            op: Binary::Max,
            to: out[5],
            a: x,
            b: y,
        },
        Instruction::Unary {
            op: Unary::Neg,
            to: out[6],
            from: x,
        },
        Instruction::Return(out.clone()),
    ];
    let program =
        self::program(vec![x, y], vec![Type::F32; 7], body, Vec::new());
    let arguments =
        [Value::F32(9.0_f32.to_bits()), Value::F32(3.0_f32.to_bits())];
    let answers = self::enter(&program, &arguments);
    let expected = [12.0_f32, 27.0, 3.0, 3.0, 3.0, 9.0, -9.0];
    for (answer, want) in answers.iter().zip(expected) {
        let Value::F32(bits) = answer else {
            panic!("a float answer")
        };
        assert_eq!(f32::from_bits(*bits), want);
    }
}

#[test]
fn test_machine_memory() {
    let [src, dst, len] =
        [reg(0, Type::I32), reg(1, Type::I32), reg(2, Type::I32)];
    let [spot, byte, width] =
        [reg(3, Type::I32), reg(4, Type::I32), reg(5, Type::I32)];
    let body = vec![
        Instruction::Const {
            to: src,
            value: Value::I32(0),
        },
        Instruction::Const {
            to: dst,
            value: Value::I32(256),
        },
        Instruction::Const {
            to: len,
            value: Value::I32(8),
        },
        Instruction::MemoryCopy {
            to: dst,
            from: src,
            length: len,
        },
        Instruction::Const {
            to: spot,
            value: Value::I32(512),
        },
        Instruction::Const {
            to: byte,
            value: Value::I32(0xab),
        },
        Instruction::Const {
            to: width,
            value: Value::I32(4),
        },
        Instruction::MemoryFill {
            to: spot,
            value: byte,
            length: width,
        },
        Instruction::Return(Vec::new()),
    ];
    let data = vec![1, 2, 3, 4, 5, 6, 7, 8];
    let program = self::program(Vec::new(), Vec::new(), body, data);
    let mut machine = self::compile(&program);
    machine.enter(0, &[], &mut []).unwrap();
    assert_eq!(&machine.memory()[256..264], &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(&machine.memory()[512..516], &[0xab; 4]);
}

#[test]
fn test_machine_memory_size() {
    let [size, pages, grown] =
        [reg(0, Type::I32), reg(1, Type::I32), reg(2, Type::I32)];
    let body = vec![
        Instruction::MemorySize { to: size },
        Instruction::Const {
            to: pages,
            value: Value::I32(1),
        },
        Instruction::MemoryGrow { to: grown, pages },
        Instruction::Return(vec![size, grown]),
    ];
    let program =
        self::program(Vec::new(), vec![Type::I32; 2], body, Vec::new());
    let results = self::enter(&program, &[]);
    assert_eq!(results, [Value::I32(1), Value::I32(u32::MAX)]);
}

#[test]
fn test_machine_load_store() {
    let spot = reg(0, Type::I32);
    let value = reg(1, Type::I64);
    let back = reg(2, Type::I64);
    let access = Access {
        address: spot,
        offset: 0,
        bytes: Bytes::Eight,
        atomic: false,
    };
    let body = vec![
        Instruction::Const {
            to: spot,
            value: Value::I32(128),
        },
        Instruction::Const {
            to: value,
            value: Value::I64(0x1122_3344_5566_7788),
        },
        Instruction::Store {
            from: value,
            access,
        },
        Instruction::Load {
            to: back,
            access,
            signed: false,
        },
        Instruction::Return(vec![back]),
    ];
    let program = self::program(Vec::new(), vec![Type::I64], body, Vec::new());
    let answers = self::enter(&program, &[]);
    assert_eq!(answers, vec![Value::I64(0x1122_3344_5566_7788)]);
}

#[test]
fn test_machine_calls() {
    let outer = reg(0, Type::I64);
    let inner = reg(0, Type::I64);
    let squared = reg(1, Type::I64);
    let result = reg(1, Type::I64);
    let mut program = self::program(
        vec![outer],
        vec![Type::I64],
        vec![
            Instruction::Call {
                record: 1,
                arguments: vec![outer],
                results: vec![result],
            },
            Instruction::Return(vec![result]),
        ],
        Vec::new(),
    );
    program.records.push(Record {
        name: "square".into(),
        extension: None,
        parameters: vec![inner],
        results: vec![Type::I64],
        body: vec![
            Instruction::Binary {
                op: Binary::Mul,
                to: squared,
                a: inner,
                b: inner,
            },
            Instruction::Return(vec![squared]),
        ],
    });
    let answers = self::enter(&program, &[Value::I64(7)]);
    assert_eq!(answers, vec![Value::I64(49)]);
}

#[test]
fn test_machine_loop() {
    let [n, acc, i, one, done] = [
        reg(0, Type::I64),
        reg(1, Type::I64),
        reg(2, Type::I64),
        reg(3, Type::I64),
        reg(4, Type::I32),
    ];
    let [top, end] = [Label(0), Label(1)];
    let body = vec![
        Instruction::Const {
            to: acc,
            value: Value::I64(0),
        },
        Instruction::Const {
            to: i,
            value: Value::I64(0),
        },
        Instruction::Const {
            to: one,
            value: Value::I64(1),
        },
        Instruction::Label(top),
        Instruction::Compare {
            op: Compare::GeS,
            to: done,
            a: i,
            b: n,
        },
        Instruction::Branch {
            condition: done,
            to: end,
        },
        Instruction::Binary {
            op: Binary::Add,
            to: acc,
            a: acc,
            b: i,
        },
        Instruction::Binary {
            op: Binary::Add,
            to: i,
            a: i,
            b: one,
        },
        Instruction::Jump(top),
        Instruction::Label(end),
        Instruction::Return(vec![acc]),
    ];
    let program = self::program(vec![n], vec![Type::I64], body, Vec::new());
    let answers = self::enter(&program, &[Value::I64(5)]);
    assert_eq!(answers, vec![Value::I64(10)]);
}

#[test]
fn test_machine_switch() {
    let [index, out] = [reg(0, Type::I32), reg(1, Type::I32)];
    let [one, two, other] = [Label(0), Label(1), Label(2)];
    let body = vec![
        Instruction::Switch {
            index,
            targets: vec![one, two],
            default: other,
        },
        Instruction::Label(one),
        Instruction::Const {
            to: out,
            value: Value::I32(10),
        },
        Instruction::Return(vec![out]),
        Instruction::Label(two),
        Instruction::Const {
            to: out,
            value: Value::I32(20),
        },
        Instruction::Return(vec![out]),
        Instruction::Label(other),
        Instruction::Const {
            to: out,
            value: Value::I32(99),
        },
        Instruction::Return(vec![out]),
    ];
    let program = self::program(vec![index], vec![Type::I32], body, Vec::new());
    assert_eq!(
        self::enter(&program, &[Value::I32(1)]),
        vec![Value::I32(20)]
    );
    assert_eq!(
        self::enter(&program, &[Value::I32(5)]),
        vec![Value::I32(99)]
    );
}

#[test]
fn test_machine_convert() {
    let [raw, wide, back] =
        [reg(0, Type::F32), reg(1, Type::I32), reg(2, Type::F64)];
    let body = vec![
        Instruction::Const {
            to: raw,
            value: Value::F32((-3.5_f32).to_bits()),
        },
        Instruction::Convert {
            op: Convert::TruncS,
            to: wide,
            from: raw,
        },
        Instruction::Convert {
            op: Convert::Promote,
            to: back,
            from: raw,
        },
        Instruction::Return(vec![wide, back]),
    ];
    let program =
        self::program(Vec::new(), vec![Type::I32, Type::F64], body, Vec::new());
    let answers = self::enter(&program, &[]);
    assert_eq!(answers[0], Value::I32((-3_i32).cast_unsigned()));
    let Value::F64(bits) = answers[1] else {
        panic!("a float answer")
    };
    assert_eq!(f64::from_bits(bits), -3.5);
}

/// One relocation group of a stage text: its header and each field with
/// its addend.
type Group = (u64, Vec<(usize, u64)>);

/// One batch of a stage text: its header, its operand cells and its command
/// words.
type Batch = (u64, Vec<u64>, Vec<u32>);

/// Answers the word of 8 bytes at `at` in `text`.
fn word(text: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(text[at..at + 8].try_into().unwrap())
}

/// Answers the offset of the relocation groups of `text`: the entry ends in
/// the offset of the batch table and the bytes of the text.
fn entry(text: &[u8]) -> usize {
    let closes = |at: &usize| word(text, at - 8) == text.len() as u64;
    (16..text.len()).step_by(8).find(closes).unwrap()
}

/// Answers the offset of the first data block of `text`, past the zero word
/// that ends its relocation groups.
fn data(text: &[u8]) -> usize {
    self::groups(text).1.next_multiple_of(256)
}

/// Answers the relocation groups of `text` and the offset after the zero
/// word that ends them.
fn groups(text: &[u8]) -> (Vec<Group>, usize) {
    let (mut groups, mut at) = (Vec::new(), self::entry(text));
    while word(text, at) != 0 {
        let count = word(text, at + 8) as usize;
        // the resolved base holds `1` in its highest and its lowest bit
        assert_eq!(word(text, at + 16), (1 << 63) | 1);
        let fields = (0..count)
            .map(|k| at + 24 + 16 * k)
            .map(|field| (word(text, field) as usize, word(text, field + 8)))
            .collect();
        groups.push((word(text, at), fields));
        at += 24 + 16 * count;
    }
    (groups, at + 8)
}

/// Answers the batches of the batch table at `table` in `text`, up to the
/// zero header that closes the table.
fn batches(text: &[u8], mut at: usize) -> Vec<Batch> {
    let mut batches = Vec::new();
    while word(text, at) != 0 {
        let header = word(text, at);
        let (commands, cells) =
            ((header & 0xff) as usize, (header >> 8) & 0xff);
        let cells: Vec<u64> = (0..cells as usize)
            .map(|k| word(text, at + 8 + 8 * k))
            .collect();
        let first = at + 8 + 8 * cells.len();
        let words = (0..commands)
            .map(|k| first + 4 * k)
            .map(|w| u32::from_le_bytes(text[w..w + 4].try_into().unwrap()))
            .collect();
        batches.push((header, cells, words));
        at = first + (4 * commands).next_multiple_of(8);
    }
    assert_eq!(text.len(), at + 8);
    batches
}

/// Resolves the block group of `text` at `base`, the local memory address
/// of the text, and answers the text.
fn resolve(mut text: Vec<u8>, base: u64) -> Vec<u8> {
    let (groups, _) = self::groups(&text);
    for (_, fields) in groups.iter().filter(|(header, _)| *header == 4) {
        for &(field, addend) in fields {
            let value = base.wrapping_add(addend);
            text[field..field + 8].copy_from_slice(&value.to_le_bytes());
        }
    }
    text
}

#[test]
fn test_machine_image() {
    // A fill over parameter words becomes its 4 KiB pattern block, one direct
    // descriptor block an engine of the four fused PEs and one batch: the
    // `Direct Memory Access` of the four pointers and the `Wait` of its tag;
    // the word group writes the destination of each descriptor from
    // parameter word 0, the block group raises the pointer cell of the lead
    // and the source of its descriptor, which names the pattern, by the
    // address of the text, and the window group raises those of the three
    // fused PEs past the lead by that address in the window of the lead.
    let [base, count] = [reg(0, Type::I32), reg(1, Type::I32)];
    let body = vec![Instruction::MemoryFill {
        to: base,
        value: count,
        length: count,
    }];
    let program =
        self::program(vec![base, count], Vec::new(), body, Vec::new());
    let machine = self::compile(&program);
    let text = Vec::<u8>::from(&machine);
    let (groups, entry) = (self::groups(&text).0, self::entry(&text));
    let data = self::data(&text);
    let descriptors: Vec<usize> =
        (0..4).map(|k| data + 4096 + 256 * k).collect();
    let table = data + 4096 + 4 * 256;
    let fields = |engines: Range<usize>| -> Vec<_> {
        engines
            .flat_map(|k| {
                let cell = (table + 8 + 8 * k, descriptors[k] as u64);
                [cell, (descriptors[k] + 16, data as u64)]
            })
            .collect()
    };
    let destinations: Vec<_> =
        descriptors.iter().map(|&at| (at + 24, 0)).collect();
    assert_eq!(
        groups,
        [(2, destinations), (4, fields(0..1)), (5, fields(1..4))]
    );
    // the entry opens with `ADR X9, 0` and closes with the offset of the
    // table and the bytes of the text
    assert_eq!(&text[..4], &0x1000_0009_u32.to_le_bytes());
    assert_eq!(word(&text, entry - 16), table as u64);
    // every descriptor holds the direct mode
    assert!(descriptors.iter().all(|&at| text[at] == 0));
    let cells = descriptors.iter().map(|&at| at as u64).collect();
    // DMA_W cells 0, 1, 2 and 3; WAIT selector 1 on tag 0
    let words = vec![(22 << 25) | (1 << 13) | (2 << 7) | (3 << 1), 0x2201_0000];
    assert_eq!(self::batches(&text, table), [(0x402, cells, words)]);
}

#[test]
fn test_machine_text() {
    // Three copies of parameter addresses, free to overlap, take two phases
    // each through the stage region: tags 0 to 5, the word group of the
    // source in each first phase, the word group of the destination in each
    // second phase and the block group of the pointers; at the place the
    // official task keeps its descriptor the pointer of tag 2 equals the
    // official operand `0x200000ecc00`.
    let [to, from, length] = [0, 1, 2].map(|index| reg(index, Type::I32));
    let copy = Instruction::MemoryCopy { to, from, length };
    let body = vec![copy.clone(), copy.clone(), copy];
    let parameters = vec![to, from, length];
    let program = self::program(parameters, Vec::new(), body, Vec::new());
    let text = Vec::<u8>::from(&self::compile(&program));
    let (groups, _) = self::groups(&text);
    let headers: Vec<u64> = groups.iter().map(|group| group.0).collect();
    // the word group of parameter 0, the block group, the window group and
    // the word group of parameter 1, in the order of their headers
    assert_eq!(headers, [2, 4, 5, 2 | (1 << 8)]);
    let data = self::data(&text);
    let phase = |copy: usize, phase: usize, field: usize| {
        (0..4).map(move |k| {
            (data + 2048 * copy + 1024 * phase + 256 * k + field, 0)
        })
    };
    let destinations: Vec<_> = (0..3).flat_map(|c| phase(c, 1, 24)).collect();
    assert_eq!(groups[0].1, destinations);
    let sources: Vec<_> = (0..3).flat_map(|c| phase(c, 0, 16)).collect();
    assert_eq!(groups[3].1, sources);
    let table = data + 3 * 2048;
    let resolved = self::resolve(text, 0xecc00 - (data as u64 + 2048));
    let batches = self::batches(&resolved, table);
    let pointers: Vec<u64> = batches
        .iter()
        .flat_map(|batch| batch.1.chunks(4))
        .map(|c| c[0])
        .collect();
    assert_eq!(pointers[2], 0x0000_0200_000e_cc00);
    let tags: Vec<u32> =
        batches.iter().flat_map(|batch| batch.2.clone()).collect();
    assert_eq!(tags.iter().filter(|w| **w >> 25 == 17).count(), 6);
    assert_eq!(tags[5], 0x2201_0002);
}

#[test]
fn test_machine_memory_set() {
    // The card moves the copies and the fill of the memory set on the
    // transfer engines of the four fused PEs: a copy of regions apart one
    // phase, a copy of regions free to overlap two phases through the stage
    // region, a fill one phase from its pattern block; the searches and the
    // comparison stay off the card.
    let identity = |name: &str| Extension {
        namespace: "memory".into(),
        name: name.into(),
    };
    let machine = RngdMachine::default();
    for name in ["copy", "copy_within", "fill"] {
        assert!(machine.accelerates(&identity(name)));
    }
    for name in ["compare", "find", "find_substring"] {
        assert!(!machine.accelerates(&identity(name)));
    }
    let parameters: Vec<_> =
        (0..3).map(|index| reg(index, Type::I32)).collect();
    let record = |name: &str| Record {
        name: "record".into(),
        extension: Some(identity(name)),
        parameters: parameters.clone(),
        results: Vec::new(),
        body: Vec::new(),
    };
    let program = Program {
        entry: Some(0),
        records: vec![record("copy"), record("copy_within"), record("fill")],
        pages: 1,
        ..Program::default()
    };
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    let laid = AotBackend.compile(compile).unwrap();
    let sizes: Vec<_> = laid.iter().map(|each| each.unwrap().1).collect();
    let texts = Vec::<u8>::from(&machine);
    let (copy, rest) = texts.split_at(sizes[0]);
    let (within, fill) = rest.split_at(sizes[1]);
    // the destination and the source of each descriptor take the words of
    // parameters 0 and 1, the pointer cell of the lead the address of the
    // text and the three cells past it that address in the window of the
    // lead
    let (groups, _) = self::groups(copy);
    let counts: Vec<_> = groups.iter().map(|(h, f)| (*h, f.len())).collect();
    assert_eq!(counts, [(2, 4), (4, 1), (5, 3), (2 | (1 << 8), 4)]);
    let table = self::data(copy) + 4 * 256;
    let [(0x402, _, commands)] = &self::batches(copy, table)[..] else {
        panic!("one batch")
    };
    assert_eq!(commands[1], 0x2201_0000);
    // two phases: the source into the stage region, then the stage region
    // into the destination, tags 0 and 1
    let table = self::data(within) + 8 * 256;
    let [(0x804, _, commands)] = &self::batches(within, table)[..] else {
        panic!("one batch")
    };
    assert_eq!([commands[1], commands[3]], [0x2201_0000, 0x2201_0001]);
    // the fill reads its pattern block: the source of each descriptor
    // joins the group of its pointer cell
    let (groups, _) = self::groups(fill);
    let counts: Vec<_> = groups.iter().map(|(h, f)| (*h, f.len())).collect();
    assert_eq!(counts, [(2, 4), (4, 2), (5, 6)]);
}

#[test]
fn test_machine_unspelled() {
    let mut machine = RngdMachine::default();
    let program = self::program(
        Vec::new(),
        Vec::new(),
        vec![Instruction::Return(Vec::new())],
        Vec::new(),
    );
    machine.open(&program, 0).unwrap();
    for outside in [
        Instruction::Fence,
        Instruction::Host {
            import: 0,
            arguments: Vec::new(),
            results: Vec::new(),
        },
        Instruction::TableSize {
            to: reg(0, Type::I32),
            table: 0,
        },
    ] {
        let stop = machine.emit(&outside).unwrap_err();
        assert_eq!(*stop.kind(), ErrorKind::Unsupported);
    }
}

#[test]
fn test_machine_open_close() {
    let mut machine = RngdMachine::default();
    let program = self::program(
        Vec::new(),
        Vec::new(),
        vec![Instruction::Return(Vec::new())],
        Vec::new(),
    );
    let stop = machine.close().unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    let stop = machine.open(&program, 1).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::InvalidInput);
    machine.open(&program, 0).unwrap();
    assert_eq!(machine.close().unwrap(), 0);
}

#[test]
fn test_machine_traps() {
    let trap = self::program(
        Vec::new(),
        Vec::new(),
        vec![Instruction::Trap],
        Vec::new(),
    );
    let mut machine = self::compile(&trap);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);

    let [a, b, out] = [reg(0, Type::I64), reg(1, Type::I64), reg(2, Type::I64)];
    let divide = self::program(
        vec![a, b],
        vec![Type::I64],
        vec![
            Instruction::Binary {
                op: Binary::DivS,
                to: out,
                a,
                b,
            },
            Instruction::Return(vec![out]),
        ],
        Vec::new(),
    );
    let mut machine = self::compile(&divide);
    let mut answer = [Value::I64(0)];
    let stop = machine
        .enter(0, &[Value::I64(1), Value::I64(0)], &mut answer)
        .unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);

    let spot = reg(0, Type::I32);
    let value = reg(1, Type::I64);
    let access = Access {
        address: spot,
        offset: 0,
        bytes: Bytes::Eight,
        atomic: false,
    };
    let outside = self::program(
        Vec::new(),
        Vec::new(),
        vec![
            Instruction::Const {
                to: spot,
                value: Value::I32(1_000_000),
            },
            Instruction::Load {
                to: value,
                access,
                signed: false,
            },
            Instruction::Return(Vec::new()),
        ],
        Vec::new(),
    );
    let mut machine = self::compile(&outside);
    let stop = machine.enter(0, &[], &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
}

#[test]
fn test_machine_backend() {
    let [a, b, out] = [reg(0, Type::I64), reg(1, Type::I64), reg(2, Type::I64)];
    let program = self::program(
        vec![a, b],
        vec![Type::I64],
        vec![
            Instruction::Binary {
                op: Binary::Add,
                to: out,
                a,
                b,
            },
            Instruction::Return(vec![out]),
        ],
        Vec::new(),
    );
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let laid = {
        let mut machines: [&mut dyn Machine; 1] = [&mut machine];
        AotBackend
            .compile(Compile {
                program: &program,
                guard: &(),
                placement: &(),
                machines: &mut machines,
            })
            .unwrap()
    };
    assert_eq!(laid.len(), 1);
    let Some((index, bytes)) = laid[0] else {
        panic!("the record lands on the machine")
    };
    assert_eq!(index, 0);
    assert_eq!(bytes, 0);
    let mut answer = [Value::I64(0)];
    machine
        .enter(0, &[Value::I64(4), Value::I64(38)], &mut answer)
        .unwrap();
    assert_eq!(answer, [Value::I64(42)]);
}

#[test]
fn test_machine_extensions() {
    // The card accelerates the functions whose engine composition it holds:
    // the FP32 product of two matrices on the DPE, the FP32 and 32-bit
    // sum, dot product and `axpy`, the FP32 math set and the map, zip and
    // reduce of binary32 slices on the vector unit, each writing what the
    // function of its set writes, and every other extension function (the
    // binary64 slices and the 128-bit lane instructions among them) runs its
    // fallback body.
    let identity = |namespace: &str, name: &str| Extension {
        namespace: namespace.into(),
        name: name.into(),
    };
    let machine = RngdMachine::default();
    assert!(machine.accelerates(&identity("tensor", "gemm_f32_within_milli")));
    assert!(!machine.accelerates(&identity("tensor", "gemm_f32_exact")));
    assert!(machine.accelerates(&identity("memory", "copy")));
    assert!(machine.accelerates(&identity("matrix", "dot_i32")));
    assert!(machine.accelerates(&identity("math", "softmax_f32_within_micro")));
    assert!(!machine.accelerates(&identity("math", "softmax_f64_exact")));
    assert!(!machine.accelerates(&identity("matrix", "dot_i64")));
    assert!(!machine.accelerates(&identity("tensor", "gemm_i32")));
    assert!(!machine.accelerates(&identity("cipher", "aes_key_assist")));
    assert!(machine.accelerates(&identity("vector", "map_f32_abs")));
    assert!(machine.accelerates(&identity("vector", "zip_f32_add")));
    assert!(
        machine.accelerates(&identity("vector", "reduce_f32_add_within_milli"))
    );
    assert!(!machine.accelerates(&identity("vector", "reduce_f32_add_exact")));
    assert!(!machine.accelerates(&identity("vector", "map_f64_abs")));
    assert!(!machine.accelerates(&identity("vector", "i8x16_shuffle")));
    assert!(machine.accelerates(&identity("operator", "fma_f32")));
    assert!(machine.accelerates(&identity("operator", "addcmul_f32")));
    assert!(machine.accelerates(&identity("operator", "addcdiv_f32")));
    assert!(machine.accelerates(&identity("operator", "clamp_f32")));
    assert!(!machine.accelerates(&identity("operator", "lerp_f32")));
    assert!(!machine.accelerates(&identity("operator", "fma_f64")));
    assert!(
        machine.accelerates(&identity("lane", "rows_softmax_f32_within_micro"))
    );
    assert!(!machine.accelerates(&identity("lane", "rows_softmax_f32_exact")));
    let words = |values: &[f32]| -> Vec<u8> {
        values.iter().flat_map(|each| each.to_le_bytes()).collect()
    };
    let (a, b) = ([1.5, 2.0, -3.0, 4.0, 0.25, 6.0], [0.5, -1.0, 2.0, 8.0]);
    let mut data = [2_u32, 2, 2, 3, 2, 3]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    data.resize(64, 0);
    data.extend(words(&a));
    data.extend(words(&b));
    let seven = reg(0, Type::I32);
    let fallback = vec![
        Instruction::Const {
            to: seven,
            value: Value::I32(7),
        },
        Instruction::Return(vec![seven]),
    ];
    let address = |index| reg(index, Type::I32);
    let functions = [
        (
            "math.exp_f32_within_micro",
            vec![reg(0, Type::F32)],
            vec![Type::F32],
        ),
        (
            "tensor.gemm_f32_within_milli",
            (0..7).map(address).collect(),
            Vec::new(),
        ),
        ("vector.i8x16_add", Vec::new(), vec![Type::I32]),
        (
            "matrix.sum_f32_within_milli",
            (0..2).map(address).collect(),
            vec![Type::F32],
        ),
    ];
    let records = functions.map(|(function, parameters, results)| {
        let (namespace, name) = function.split_once('.').unwrap();
        Record {
            name: "record".into(),
            extension: Some(identity(namespace, name)),
            parameters,
            results,
            body: fallback.clone(),
        }
    });
    let program = Program {
        entry: Some(0),
        records: records.into(),
        pages: 1,
        data: vec![Data { at: 0, bytes: data }],
        ..Program::default()
    };
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    let laid = AotBackend.compile(compile).unwrap();
    // the product of two matrices and the functions of the vector unit write
    // their commands at each call for the extents of the call; each fallback
    // body writes zero rows
    let sizes: Vec<_> = laid.iter().map(|each| each.unwrap().1).collect();
    assert_eq!(sizes, [0, 0, 0, 0]);
    let mut answer = [Value::F32(0)];
    let x = Value::F32(1.25_f32.to_bits());
    machine.enter(0, &[x], &mut answer).unwrap();
    assert_eq!(
        answer,
        [
            Value::F32(
                <f32 as Elementary<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::exp(1.25)
                .to_bits()
            )
        ]
    );
    let arguments = [0, 64, 6, 88, 4, 128, 5].map(Value::I32);
    machine.enter(1, &arguments, &mut []).unwrap();
    let mut c = [0.0; 5];
    let shape = Shape {
        rows: 2,
        columns: 2,
        depth: 2,
        strides: [3, 2, 3],
    };
    <f32 as Gemm<{ ::polyasm_plugin_math::Tolerance::Exact }>>::gemm(
        shape, &a, &b, &mut c,
    );
    assert_eq!(machine.memory()[128..148], words(&c));
    let arguments = [0, 64, 6, 88, 3, 128, 5].map(Value::I32);
    let stop = machine.enter(1, &arguments, &mut []).unwrap_err();
    assert_eq!(*stop.kind(), ErrorKind::Interrupted);
    let mut answer = [Value::I32(0)];
    machine.enter(2, &[], &mut answer).unwrap();
    assert_eq!(answer, [Value::I32(7)]);
    let mut answer = [Value::F32(0)];
    machine
        .enter(3, &[64, 6].map(Value::I32), &mut answer)
        .unwrap();
    assert_eq!(answer, [Value::F32(10.75_f32.to_bits())]);
}

#[test]
fn test_machine_power() {
    // The power of the math set runs on the vector unit: the record answers
    // the power of its set in place of its body.
    let power = Extension {
        namespace: "math".into(),
        name: "pow_f32_within_micro".into(),
    };
    let record = Record {
        name: "record".into(),
        extension: Some(power.clone()),
        parameters: vec![reg(0, Type::F32), reg(1, Type::F32)],
        results: vec![Type::F32],
        body: vec![Instruction::Trap],
    };
    let program = Program {
        entry: Some(0),
        records: vec![record],
        pages: 1,
        ..Program::default()
    };
    let mut machine = RngdMachine::try_from(&program).unwrap();
    assert!(machine.accelerates(&power));
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    AotBackend.compile(compile).unwrap();
    let mut answer = [Value::F32(0)];
    let [x, y] = [1.5_f32, -2.25].map(|it| Value::F32(it.to_bits()));
    machine.enter(0, &[x, y], &mut answer).unwrap();
    assert_eq!(
        answer,
        [
            Value::F32(
                <f32 as Elementary<
                    { ::polyasm_plugin_math::Tolerance::Exact },
                >>::pow(1.5, -2.25)
                .to_bits()
            )
        ]
    );
}

#[test]
fn test_machine_lane() {
    // The card accelerates the instructions of the lane, the tensor and the
    // transfer sets its rows spell; a call the card leaves runs the
    // fallback body of its instruction over linear memory.
    let lane = |name: &str| Extension {
        namespace: "lane".into(),
        name: name.into(),
    };
    let machine = RngdMachine::default();
    let spelled = [
        "select_f32",
        "rotate_f32",
        "gated_silu_f32_within_milli",
        "gated_gelu_f32_within_milli",
        "gated_sigmoid_f32_within_milli",
        "gated_relu_f32_within_milli",
        "gated_clamped_silu_f32_within_milli",
        "rms_norm_f32_within_milli",
        "layer_norm_f32_within_milli",
        "residual_rms_norm_f32_within_milli",
        "quantize_i8_f32",
        "scan_sum_f32_within_milli",
        "scan_product_reverse_f32_within_milli",
        "top_largest_f32",
        "top_smallest_f32",
        "pool_largest_f32",
        "pool_mean_padded_f32",
        "dequantize_mxfp4_bf16",
    ];
    for name in spelled {
        assert!(machine.accelerates(&lane(name)), "{name}");
    }
    assert!(!machine.accelerates(&lane("fill_f32x4")));
    assert!(!machine.accelerates(&lane("gated_silu_f32_exact")));
    let c = [0.0_f32, 1.0, -0.0, f32::NAN];
    let a = [1.5_f32, -2.0, 0.25, 8.0];
    let b = [4.0_f32, 5.0, 6.0, 7.0];
    let mut data = Vec::new();
    for values in [c, a, b] {
        data.extend(values.iter().flat_map(|v| v.to_le_bytes()));
    }
    data.resize(64, 0);
    let pair = |at: u64| [Value::I64(at), Value::I64(4)];
    let parameters = (0..8).map(|k| reg(k, Type::I64)).collect();
    let mut program =
        program(parameters, Vec::new(), vec![Instruction::Trap], data);
    program.records[0].extension = Some(lane("select_f32"));
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    AotBackend.compile(compile).unwrap();
    let mut arguments = Vec::new();
    for at in [0, 16, 32, 48] {
        arguments.extend(pair(at));
    }
    machine.enter(0, &arguments, &mut []).unwrap();
    let y: Vec<u8> = [4.0_f32, -2.0, 6.0, 8.0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    assert_eq!(machine.memory()[48..64], y);
}

/// Answers the bytes of a dense operand of the 64-bit layout: the address,
/// the encoding byte, the rank, the extents and the strides of a run of
/// `count` elements of the encoding at `place` among the dense encodings.
fn dense(address: u64, place: u8, count: u64) -> Vec<u8> {
    let mut bytes = address.to_le_bytes().to_vec();
    bytes.extend([place, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend(1_u64.to_le_bytes());
    for extent in [count, 1, 1, 1, 1, 1] {
        bytes.extend(extent.to_le_bytes());
    }
    for stride in [1_i64, 0, 0, 0, 0, 0] {
        bytes.extend(stride.to_le_bytes());
    }
    bytes
}

#[test]
fn test_machine_dense_set() {
    // The card spells the rows of the dense set whose card answer equals the
    // fallback answer bit for bit and leaves the others; a call off the card
    // session runs the dense body through its specialized trait over the
    // operands read from linear memory.
    let identity = |name: &str| Extension {
        namespace: "dense".into(),
        name: name.into(),
    };
    let machine = RngdMachine::default();
    for name in [
        "zip_add_single",
        "zip_sub_single",
        "map_abs_single",
        "fold_max_single",
        "copy_kept",
        "fill",
        "select",
        "take",
        "put",
        "gemm_single",
    ] {
        assert!(machine.accelerates(&identity(name)));
    }
    for name in [
        "zip_add_double",
        "zip_div_single",
        "zip_pow_single",
        "map_exp_single",
        "fold_sum_single",
        "softmax_single",
        "copy_toward_zero",
        "gemm_double",
    ] {
        assert!(!machine.accelerates(&identity(name)));
    }
    let mut data = Vec::new();
    for values in [[1.0_f32, 2.0, -3.0, 4.5], [0.5; 4], [0.0; 4], [0.0; 4]] {
        data.extend(values.iter().flat_map(|v| v.to_le_bytes()));
    }
    for (address, place) in [(32, 0), (0, 0), (16, 0), (0, 18)] {
        data.extend(self::dense(address, place, 4));
    }
    let parameters = vec![
        reg(0, Type::I64),
        reg(1, Type::I64),
        reg(2, Type::I64),
        reg(3, Type::F64),
        reg(4, Type::F64),
    ];
    let mut program =
        program(parameters, vec![Type::I32], vec![Instruction::Trap], data);
    program.records[0].extension = Some(identity("zip_add_single"));
    let mut machine = RngdMachine::try_from(&program).unwrap();
    let mut machines: [&mut dyn Machine; 1] = [&mut machine];
    let compile = Compile {
        program: &program,
        guard: &(),
        placement: &(),
        machines: &mut machines,
    };
    AotBackend.compile(compile).unwrap();
    let arguments = [
        Value::I64(64),
        Value::I64(184),
        Value::I64(304),
        Value::F64(0.0_f64.to_bits()),
        Value::F64(1.0_f64.to_bits()),
    ];
    let mut results = [Value::I32(9)];
    machine.enter(0, &arguments, &mut results).unwrap();
    assert_eq!(results, [Value::I32(0)]);
    let y: Vec<u8> = [1.5_f32, 2.5, -2.5, 5.0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    assert_eq!(machine.memory()[32..48], y);
    // an absent second operand (the niche of its encoding byte) reads the
    // constant
    let arguments = [
        Value::I64(64),
        Value::I64(184),
        Value::I64(424),
        Value::F64(2.0_f64.to_bits()),
        Value::F64(1.0_f64.to_bits()),
    ];
    machine.enter(0, &arguments, &mut results).unwrap();
    assert_eq!(results, [Value::I32(0)]);
    let y: Vec<u8> = [3.0_f32, 4.0, -1.0, 6.5]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    assert_eq!(machine.memory()[32..48], y);
}
