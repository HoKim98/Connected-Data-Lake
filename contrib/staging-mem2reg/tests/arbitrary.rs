//! The same question as `interpret.rs`, asked of functions nobody wrote.
//!
//! A pass judged only on fixtures is judged only on the shapes its author
//! thought of. This file generates CLIF instead: a loop around a diamond,
//! over two slots, whose bodies are drawn from a stream of pseudo-random
//! choices, so that stores, loads, arithmetic and accesses at a width that
//! overlaps another appear in orders nobody chose. Every generated function is
//! read by `cranelift-reader`, run by `cranelift-interpreter` before and after
//! the pass on the same arguments, and verified by `cranelift-codegen`'s own
//! verifier in between.
//!
//! The generator makes exactly two promises to keep the comparison meaningful:
//! every access lands inside its slot, and the loop always takes the same
//! number of turns. Everything else it is free to do.

use std::fmt::Write;

use cranelift_codegen::{
    data_value::DataValue,
    ir::{Function, Opcode},
    settings::{Flags, builder},
    verifier::verify_function,
};
use cranelift_interpreter::{
    environment::FunctionStore,
    interpreter::{Interpreter, InterpreterState},
    step::ControlFlow,
};
use cranelift_reader::parse_functions;
use staging_mem2reg::Options;

/// A reproducible stream of choices.
///
/// Small on purpose: a test that depends on a random number generator crate
/// depends on that crate's version for its meaning, and the point of this file
/// is that it depends on Cranelift and on nothing else.
struct Choices {
    state: u64,
}

impl Choices {
    fn new(seed: u64) -> Self {
        Self {
            state: seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(u64::from(u8::MAX)),
        }
    }

    /// The next choice below `bound`, or zero when there is nothing to choose.
    fn below(&mut self, bound: usize) -> usize {
        self.state = self
            .state
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(0x1405_7b7e_f767_814f);
        let Some(bound) = u64::try_from(bound)
            .ok()
            .filter(|bound| *bound != u64::default())
        else {
            return usize::default();
        };
        usize::try_from(
            self.state.rotate_right(u32::from(u8::MAX) % u64::BITS) % bound,
        )
        .unwrap_or_default()
    }
}

/// The offsets a generated access may name inside a slot.
fn offsets() -> [usize; 4] {
    [0, 4, 8, 12]
}

/// The body of one block: statements drawn from the stream, and the names they
/// left behind.
struct Body {
    text: String,
    pool: Vec<String>,
    next: usize,
}

impl Body {
    fn new(pool: Vec<String>, next: usize) -> Self {
        Self {
            text: String::new(),
            pool,
            next,
        }
    }

    fn name(&mut self) -> String {
        self.next = self.next.saturating_add(1);
        format!("v{}", self.next)
    }

    fn pick(&self, choices: &mut Choices) -> String {
        let index = choices.below(self.pool.len());
        self.pool
            .get(index)
            .cloned()
            .unwrap_or_else(|| String::from("v0"))
    }

    fn slot(choices: &mut Choices) -> &'static str {
        if choices.below(2) == usize::default() {
            "v100"
        } else {
            "v101"
        }
    }

    fn offset(choices: &mut Choices) -> usize {
        offsets()
            .get(choices.below(offsets().len()))
            .copied()
            .unwrap_or_default()
    }

    /// Draws `count` statements into the body.
    fn fill(&mut self, choices: &mut Choices, count: usize) {
        for _ in 0..count {
            let addr = Self::slot(choices);
            let offset = Self::offset(choices);
            match choices.below(7) {
                0 => {
                    let value = self.pick(choices);
                    let _written = writeln!(
                        self.text,
                        "    store {value}, {addr}+{offset}"
                    );
                }
                1 => {
                    let name = self.name();
                    let _written = writeln!(
                        self.text,
                        "    {name} = load.i32 {addr}+{offset}"
                    );
                    self.pool.push(name);
                }
                2 | 3 => {
                    let left = self.pick(choices);
                    let right = self.pick(choices);
                    let name = self.name();
                    let op = if choices.below(2) == usize::default() {
                        "iadd"
                    } else {
                        "imul"
                    };
                    let _written = writeln!(
                        self.text,
                        "    {name} = {op} {left}, {right}"
                    );
                    self.pool.push(name);
                }
                4 => {
                    let left = self.pick(choices);
                    let right = self.pick(choices);
                    let name = self.name();
                    let _written = writeln!(
                        self.text,
                        "    {name} = bxor {left}, {right}"
                    );
                    self.pool.push(name);
                }
                5 => {
                    let narrow = self.name();
                    let wide = self.name();
                    let _written = writeln!(
                        self.text,
                        "    {narrow} = load.i16 {addr}+{offset}"
                    );
                    let _extended = writeln!(
                        self.text,
                        "    {wide} = uextend.i32 {narrow}"
                    );
                    self.pool.push(wide);
                }
                _ => {
                    let value = self.pick(choices);
                    let three = self.name();
                    let name = self.name();
                    let _constant =
                        writeln!(self.text, "    {three} = iconst.i32 3");
                    let _written = writeln!(
                        self.text,
                        "    {name} = iadd {value}, {three}"
                    );
                    let _stored = writeln!(
                        self.text,
                        "    store {name}, {addr}+{offset}"
                    );
                    self.pool.push(name);
                }
            }
        }
    }
}

/// One generated function: a counted loop around a diamond, over two slots.
fn generate(seed: u64) -> String {
    let mut choices = Choices::new(seed);
    let mut text = String::from("function %generated(i32, i32) -> i32 {\n");
    let _slots = writeln!(
        text,
        "    ss0 = explicit_slot 16\n    ss1 = explicit_slot 16\n"
    );
    let _entry = writeln!(text, "block0(v0: i32, v1: i32):");
    let _addr0 = writeln!(text, "    v100 = stack_addr.i64 ss0");
    let _addr1 = writeln!(text, "    v101 = stack_addr.i64 ss1");
    for offset in offsets() {
        let _init0 = writeln!(text, "    store v0, v100+{offset}");
        let _init1 = writeln!(text, "    store v1, v101+{offset}");
    }
    let _start = writeln!(text, "    v102 = iconst.i32 0");
    let _enter = writeln!(text, "    jump block1(v102)\n");

    let _header = writeln!(text, "block1(v200: i32):");
    let _limit = writeln!(text, "    v202 = iconst.i32 8");
    let _test = writeln!(text, "    v201 = icmp ult v200, v202");
    let _branch = writeln!(text, "    brif v201, block2(v200), block6\n");

    let mut next = 300;
    let mut blocks = String::new();
    for (label, exit) in [
        (
            "block2",
            "    brif v{cond}, block3(v{counter}), block4(v{counter})",
        ),
        ("block3", "    jump block5(v{counter})"),
        ("block4", "    jump block5(v{counter})"),
    ] {
        let counter = next;
        let mut body = Body::new(
            vec![
                String::from("v0"),
                String::from("v1"),
                format!("v{counter}"),
            ],
            counter,
        );
        let count = 3usize.saturating_add(choices.below(5));
        body.fill(&mut choices, count);
        let _open = writeln!(blocks, "{label}(v{counter}: i32):");
        blocks.push_str(&body.text);
        if label == "block2" {
            let cond = body.next.saturating_add(1);
            let limit = cond.saturating_add(1);
            let _constant = writeln!(blocks, "    v{limit} = iconst.i32 3");
            let _compare = writeln!(
                blocks,
                "    v{cond} = icmp ugt v{counter}, v{limit}"
            );
            let _leave = writeln!(
                blocks,
                "{}",
                exit.replace("{cond}", &cond.to_string())
                    .replace("{counter}", &counter.to_string())
            );
            next = cond.saturating_add(100);
        } else {
            let _leave = writeln!(
                blocks,
                "{}",
                exit.replace("{counter}", &counter.to_string())
            );
            next = body.next.saturating_add(100);
        }
        blocks.push('\n');
    }
    text.push_str(&blocks);

    let counter = next;
    let mut tail = Body::new(
        vec![
            String::from("v0"),
            String::from("v1"),
            format!("v{counter}"),
        ],
        counter,
    );
    let count = 3usize.saturating_add(choices.below(5));
    tail.fill(&mut choices, count);
    let _open = writeln!(text, "block5(v{counter}: i32):");
    text.push_str(&tail.text);
    let stepped = tail.next.saturating_add(1);
    let one = stepped.saturating_add(1);
    let _constant = writeln!(text, "    v{one} = iconst.i32 1");
    let _step = writeln!(text, "    v{stepped} = iadd v{counter}, v{one}");
    let _back = writeln!(text, "    jump block1(v{stepped})\n");

    let mut total = stepped.saturating_add(100);
    let _exit = writeln!(text, "block6:");
    let first = total;
    let _seed = writeln!(text, "    v{first} = iconst.i32 0");
    for addr in ["v100", "v101"] {
        for offset in offsets() {
            let loaded = total.saturating_add(1);
            let summed = total.saturating_add(2);
            let _read =
                writeln!(text, "    v{loaded} = load.i32 {addr}+{offset}");
            let _add =
                writeln!(text, "    v{summed} = iadd v{total}, v{loaded}");
            total = summed;
        }
    }
    let _answer = writeln!(text, "    return v{total}");
    text.push_str("}\n");
    text
}

/// What the interpreter answers for one call, or the trap it took.
fn answer(
    func: &Function,
    arguments: &[DataValue],
) -> Result<Vec<DataValue>, String> {
    let mut store = FunctionStore::default();
    store.add(func.name.to_string(), func);
    let state = InterpreterState::default().with_function_store(store);
    match Interpreter::new(state)
        .call_by_name(&func.name.to_string(), arguments)
    {
        Ok(ControlFlow::Return(results)) => Ok(results.to_vec()),
        Ok(other) => Err(format!("{other:?}")),
        Err(trap) => Err(format!("{trap:?}")),
    }
}

/// How many plain loads and stores the function still carries.
fn traffic(func: &Function) -> usize {
    let mut count = 0;
    for block in func.layout.blocks() {
        for inst in func.layout.block_insts(block) {
            match func.dfg.insts[inst].opcode() {
                Opcode::Load | Opcode::Store => count += 1,
                _ => {}
            }
        }
    }
    count
}

fn read(text: &str) -> Function {
    let mut functions = parse_functions(text).unwrap_or_else(|error| {
        panic!("generated CLIF must parse: {error}\n{text}")
    });
    functions.remove(0)
}

#[test]
fn generated_functions_answer_the_same_after_promotion() {
    let arguments: Vec<Vec<DataValue>> = [(0, 0), (1, 2), (7, 65535), (-3, 19)]
        .into_iter()
        .map(|(a, b)| vec![DataValue::I32(a), DataValue::I32(b)])
        .collect();

    let mut promoted = 0;
    let mut shrunk = 0;
    for seed in 0..96u64 {
        let text = generate(seed);
        let before = read(&text);
        let expected: Vec<Result<Vec<DataValue>, String>> =
            arguments.iter().map(|args| answer(&before, args)).collect();

        let mut after = read(&text);
        let report = staging_mem2reg::run(&mut after, &Options::default());
        verify_function(&after, &Flags::new(builder())).unwrap_or_else(
            |error| panic!("seed {seed} failed the verifier: {error}\n{text}"),
        );

        for (args, want) in arguments.iter().zip(expected.iter()) {
            let got = answer(&after, args);
            assert_eq!(&got, want, "seed {seed} answered differently\n{text}");
        }

        if report.changed() {
            promoted += 1;
        }
        if traffic(&after) < traffic(&before) {
            shrunk += 1;
        }
    }

    assert!(
        promoted > 80,
        "the generator has to reach the pass, reached it {promoted} times"
    );
    assert_eq!(
        promoted, shrunk,
        "every run that reported a change removed traffic"
    );
}

/// A slot address consumed by arithmetic, which is the escape no load or store
/// spells.
const ARITHMETIC_ESCAPE: &str = r#"
function %arith(i32) -> i64 {
    ss0 = explicit_slot 8

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    store v0, v1
    v5 = iconst.i64 4
    v2 = iadd v1, v5
    v3 = load.i32 v2
    v4 = uextend.i64 v3
    return v4
}
"#;

#[test]
fn an_address_reaching_arithmetic_keeps_its_slot_in_memory() {
    let before = read(ARITHMETIC_ESCAPE);
    let mut after = read(ARITHMETIC_ESCAPE);
    let report = staging_mem2reg::run(&mut after, &Options::default());

    assert!(!report.changed());
    assert_eq!(after.display().to_string(), before.display().to_string());
}

/// A jump table, whose block calls carry the promoted cells too.
const TABLE: &str = r#"
function %table(i32) -> i32 {
    ss0 = explicit_slot 4

block0(v0: i32):
    v1 = stack_addr.i64 ss0
    store v0, v1
    br_table v0, block4, [block1, block2, block3]

block1:
    v2 = iconst.i32 11
    store v2, v1
    jump block4

block2:
    v3 = iconst.i32 22
    store v3, v1
    jump block4

block3:
    jump block4

block4:
    v4 = load.i32 v1
    return v4
}
"#;

#[test]
fn a_jump_table_carries_the_cell_on_every_edge() {
    let before = read(TABLE);
    let expected: Vec<Result<Vec<DataValue>, String>> = [0, 1, 2, 3, 9]
        .into_iter()
        .map(|n| answer(&before, &[DataValue::I32(n)]))
        .collect();

    let mut after = read(TABLE);
    let report = staging_mem2reg::run(&mut after, &Options::default());
    verify_function(&after, &Flags::new(builder()))
        .expect("the promoted function verifies");

    for (n, want) in [0, 1, 2, 3, 9].into_iter().zip(expected.iter()) {
        assert_eq!(&answer(&after, &[DataValue::I32(n)]), want, "argument {n}");
    }
    assert_eq!(traffic(&after), 0);
    assert_eq!(report.promoted_cells, 1);
}
