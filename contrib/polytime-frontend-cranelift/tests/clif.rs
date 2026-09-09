//! What this frontend lowers, judged by Cranelift's own tools.
//!
//! Every other fixture in this crate writes a `polysrc` unit, hands it to
//! [`::polytime_frontend_cranelift::source`] and reads what came out. Both
//! ends of that are this crate, so a reader and a lowering that agreed on a
//! wrong meaning would agree with each other and with nothing else. The
//! fixtures here take the reader out of the loop twice over.
//!
//! The input is CLIF text, parsed by `cranelift-reader`, which is
//! Cranelift's own parser and knows nothing about this tree. What a fixture
//! writes therefore means whatever Cranelift says it means, and this crate
//! gets no say in it.
//!
//! The judgement is `cranelift-interpreter`, which is Cranelift's own
//! evaluator of the same IR. Each parsed function is run there on a list of
//! inputs, the same function is lowered into PolyASM and run on the same
//! inputs by `polytime-backend-interpret`, and the number of inputs on which
//! the two agree is what a fixture counts. A lowering that read `isub` as
//! `iadd` writes bytes this tree's decoder is perfectly happy with, and it
//! answers a different number than Cranelift does, which is the only thing
//! that catches it.
//!
//! Two further claims stand on the same parsed input and never on a run. The
//! opcode census names, by hand and from the CLIF alone, how many of each
//! PolyASM instruction the lowering owes, and reads the answer back out of
//! the encoded container through the loader's decoder. The registry claim
//! asks `polyasm-format` what each of those opcodes names, and holds the
//! answer against a table written here from the meaning of the instruction,
//! because a registry row that is wrong about a bank is wrong everywhere at
//! once and no comparison of bytes against bytes can see it.

use ::cranelift_codegen::data_value::DataValue;
use ::cranelift_codegen::ir::{ExternalName, Function as ClifFunction};
use ::cranelift_interpreter::{
    environment::FunctionStore,
    interpreter::{Interpreter, InterpreterState},
    step::ControlFlow,
};
use ::cranelift_reader::parse_functions;
use ::polyasm_format::{
    Container, Header,
    bank::{Bank, banks},
    decode_container, decode_sections, encode_container,
    executable::{
        AbiParam, CallingConvention, DefinedFunction, Function, Image,
        InstructionStream, Linkage, Opcode, ScalarType, encode,
    },
    immediate::{Immediate, immediate},
};
use ::polytime_backend_interpret::{InterpretBackend, Reach};
use ::polytime_backend_jit::analysis::Bodies;
use ::polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    environment::{Calling, Environment},
    portable::{
        decode::{Instruction, Program as Decoded, decode},
        link::{Linkable, link},
    },
};
use ::polytime_frontend_cranelift::{
    DEFAULT_REGISTERS, Options, Shape, lower::lower, shape,
};
use ::wasm_direct_core::primitive::BigPrimitive;

/// The register file every fixture here is lowered against and run on.
///
/// The crate's own default, because the two scratch registers the lowering
/// keeps back are counted down from the top of the file, so a run on a
/// narrower file than the lowering takes would write its scratch beyond the
/// end of the state it holds.
const REGISTERS: usize = DEFAULT_REGISTERS;

/// How many bytes of linear memory a fixture run is lent.
///
/// One PolyASM page is more than any body here addresses, because none of
/// these fixtures touches guest memory: what they exercise is arithmetic,
/// branching and the register file. It is named rather than left at the
/// crate's default so that the figure the container declares and the figure
/// the environment lends are the same one.
const LINEAR: usize = 4096;

/// Where the guest stack sits inside the lent memory.
const STACK_BASE: u64 = 2048;

/// How many bytes of stack sit above that base.
const STACK_BYTES: u64 = 1024;

/// The widest single guest access the lent capabilities admit.
const MAX_ACCESS_BYTES: u32 = 8;

/// The record ordinal every fixture's only function is placed at.
const ONLY_RECORD: u32 = 0;

/// The name the emitted record carries.
///
/// One spelling for every fixture, because the image holds exactly one
/// record and nothing here reaches a record by name.
const RECORD_NAME: &str = "clif/anchor";

/// The name the record a call reaches carries.
///
/// A second spelling is needed only because an image names its records
/// distinctly; a call is resolved by ordinal and never by this.
const CALLEE_NAME: &str = "clif/anchor-callee";

/// One CLIF fixture: what it is called, what it says, and what it is run on.
struct Clif {
    /// The name `cranelift-reader` will read out of the text.
    name: &'static str,
    /// The CLIF source, which Cranelift's parser is the only reader of.
    text: &'static str,
    /// The arguments both evaluators are asked for an answer at.
    inputs: &'static [i64],
}

/// Inputs every fixture whose answer is defined for a negative argument runs
/// at.
///
/// Zero, one and a small positive to cover the ordinary case; minus one and a
/// large negative because a lowering that read a signed shift as an unsigned
/// one, or a signed compare as an unsigned one, answers the same thing on
/// every non-negative argument and differs only here; and a value above
/// thirty-two bits because a lowering that spelled a sixty-four-bit operation
/// as its thirty-two-bit sibling is invisible below it.
const SIGNED_INPUTS: &[i64] =
    &[0, 1, 37, -1, -9_000_000_000, 1 << 40, i64::MIN];

/// Inputs a fixture crossing into the floating file runs at.
///
/// Small magnitudes, because what is under test is the file crossing and the
/// arithmetic and not the rounding of a value no `f64` holds exactly. Zero and
/// one for the ordinary case, a negative because a conversion that read a
/// signed operand as unsigned agrees on every other input, and a value above
/// twenty-four bits because a `f32` round trip of it is lossy and a lowering
/// that took the wide spelling for the narrow one is invisible below it.
const FLOATING_INPUTS: &[i64] = &[0, 1, 37, -1, -37, 1 << 30];

/// The fixtures, each written as CLIF and never as this crate's own syntax.
const PROGRAMS: &[Clif] = &[
    Clif {
        name: "%narrow_shift",
        text: "function %narrow_shift(i64) -> i64 fast {
block0(v0: i64):
    v1 = ireduce.i32 v0
    v2 = iconst.i32 3
    v3 = ushr v1, v2
    v4 = uextend.i64 v3
    v5 = sshr v1, v2
    v6 = sextend.i64 v5
    v7 = iadd v4, v6
    return v7
}",
        inputs: SIGNED_INPUTS,
    },
    Clif {
        name: "%narrow_arith",
        text: "function %narrow_arith(i64) -> i64 fast {
block0(v0: i64):
    v1 = ireduce.i32 v0
    v2 = iconst.i32 7
    v3 = iadd v1, v2
    v4 = imul v3, v3
    v5 = isub v4, v1
    v6 = band v5, v2
    v7 = bor v6, v3
    v8 = bxor v7, v1
    v9 = uextend.i64 v8
    return v9
}",
        inputs: SIGNED_INPUTS,
    },
    Clif {
        name: "%arith",
        text: "function %arith(i64) -> i64 fast {
block0(v0: i64):
    v1 = iconst.i64 7
    v2 = iadd v0, v1
    v3 = imul v2, v2
    v4 = isub v3, v0
    return v4
}",
        inputs: SIGNED_INPUTS,
    },
    Clif {
        name: "%bits",
        text: "function %bits(i64) -> i64 fast {
block0(v0: i64):
    v1 = iconst.i64 3
    v2 = ishl v0, v1
    v3 = ushr v2, v1
    v4 = band v3, v0
    v5 = bor v4, v1
    v6 = bxor v5, v0
    v7 = sshr v6, v1
    return v7
}",
        inputs: SIGNED_INPUTS,
    },
    Clif {
        name: "%branch",
        text: "function %branch(i64) -> i64 fast {
block0(v0: i64):
    v1 = iconst.i64 0
    v2 = icmp slt v0, v1
    brif v2, block1(v0), block2(v0)

block1(v3: i64):
    v4 = iconst.i64 0
    v5 = isub v4, v3
    return v5

block2(v6: i64):
    return v6
}",
        inputs: SIGNED_INPUTS,
    },
    Clif {
        name: "%loop",
        text: "function %loop(i64) -> i64 fast {
block0(v0: i64):
    v1 = iconst.i64 5
    v2 = iconst.i64 0
    jump block1(v1, v2)

block1(v3: i64, v4: i64):
    v5 = iconst.i64 0
    v6 = icmp eq v3, v5
    brif v6, block3(v4), block2(v3, v4)

block2(v7: i64, v8: i64):
    v9 = iconst.i64 1
    v10 = isub v7, v9
    v11 = iadd v8, v0
    jump block1(v10, v11)

block3(v12: i64):
    return v12
}",
        inputs: SIGNED_INPUTS,
    },
    Clif {
        name: "%narrow",
        text: "function %narrow(i64) -> i64 fast {
block0(v0: i64):
    v1 = ireduce.i32 v0
    v2 = sextend.i64 v1
    v3 = ireduce.i32 v0
    v4 = uextend.i64 v3
    v5 = iadd v2, v4
    return v5
}",
        inputs: SIGNED_INPUTS,
    },
];

/// The fixtures whose answer no evaluator in this tree can yet judge.
///
/// `polytime-backend-interpret` steps no floating instruction, so a run of one
/// of these answers nothing to hold against `cranelift-interpreter`. What
/// still judges them is everything that reads rather than runs: the census
/// below counts the instructions each owes, and the registry claim holds every
/// emitted opcode against the file `polyasm-format` says it names, which is
/// what catches a floating step placed into the integer file. They move into
/// [`PROGRAMS`] the day the interpreter spells a floating step.
const EMITTED: &[Clif] = &[
    Clif {
        name: "%floats",
        text: "function %floats(i64) -> i64 fast {
block0(v0: i64):
    v1 = fcvt_from_sint.f64 v0
    v2 = f64const 0x1.8000000000000p1
    v3 = fadd v1, v2
    v4 = fmul v3, v3
    v5 = fsub v4, v1
    v6 = fdiv v5, v2
    v7 = fcvt_to_sint_sat.i64 v6
    return v7
}",
        inputs: FLOATING_INPUTS,
    },
    Clif {
        name: "%floats32",
        text: "function %floats32(i64) -> i64 fast {
block0(v0: i64):
    v1 = ireduce.i32 v0
    v2 = fcvt_from_sint.f32 v1
    v3 = f32const 0x1.400000p1
    v4 = fadd v2, v3
    v5 = fmul v4, v4
    v6 = fpromote.f64 v5
    v7 = fcvt_to_sint_sat.i64 v6
    return v7
}",
        inputs: FLOATING_INPUTS,
    },
    Clif {
        name: "%float_unary",
        text: "function %float_unary(i64) -> i64 fast {
block0(v0: i64):
    v1 = fcvt_from_sint.f64 v0
    v2 = f64const 0x1.4000000000000p1
    v3 = fdiv v1, v2
    v4 = fneg v3
    v5 = fabs v4
    v6 = ceil v5
    v7 = floor v5
    v8 = trunc v5
    v9 = nearest v5
    v10 = fadd v6, v7
    v11 = fadd v8, v9
    v12 = fadd v10, v11
    v13 = fcvt_to_sint_sat.i64 v12
    return v13
}",
        inputs: FLOATING_INPUTS,
    },
    Clif {
        name: "%float_compare",
        text: "function %float_compare(i64) -> i64 fast {
block0(v0: i64):
    v1 = fcvt_from_sint.f64 v0
    v2 = f64const 0x1.2000000000000p5
    v3 = fcmp eq v1, v2
    v4 = uextend.i64 v3
    v5 = fcmp ne v1, v2
    v6 = uextend.i64 v5
    v7 = fcmp lt v1, v2
    v8 = uextend.i64 v7
    v9 = fcmp le v1, v2
    v10 = uextend.i64 v9
    v11 = fcmp gt v1, v2
    v12 = uextend.i64 v11
    v13 = fcmp ge v1, v2
    v14 = uextend.i64 v13
    v15 = iconst.i64 2
    v16 = imul v6, v15
    v17 = iconst.i64 4
    v18 = imul v8, v17
    v19 = iconst.i64 8
    v20 = imul v10, v19
    v21 = iconst.i64 16
    v22 = imul v12, v21
    v23 = iconst.i64 32
    v24 = imul v14, v23
    v25 = iadd v4, v16
    v26 = iadd v25, v18
    v27 = iadd v26, v20
    v28 = iadd v27, v22
    v29 = iadd v28, v24
    return v29
}",
        inputs: FLOATING_INPUTS,
    },
];

/// The state one fixture run is lent, and the whole of what it is lent.
#[derive(Clone, Debug)]
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTERS],
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::from_usize(LINEAR),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: MAX_ACCESS_BYTES,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        Ok(0)
    }
}

/// The choices every fixture here is lowered under.
///
/// The crate's defaults with one figure moved: the memory a container
/// declares is set to what [`Lent`] lends, so the declaration and the loan
/// are one number and a run is never refused for a page nothing addresses.
fn options() -> Options {
    Options {
        memory_bytes: u64::from_usize(LINEAR),
        ..Options::default()
    }
}

/// Reads the production shape analysis over records lowered by one fixture.
fn emitted_shape(
    records: &[::polyasm_format::executable::InstructionRecord],
) -> Shape {
    let stream = InstructionStream::try_encoded(records)
        .expect("the dedicated instruction records do not encode");
    let function = Function::defined(DefinedFunction {
        alignment: 1,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: "clif/dedicated".to_owned(),
        params: Vec::new(),
        relocations: Vec::new(),
        returns: Vec::new(),
        stream,
    });
    shape::of(&function).expect("the dedicated instruction shape is unreadable")
}

/// Parses one fixture with Cranelift's own reader.
///
/// This is the whole point of the file: what the text means is decided by
/// `cranelift-reader`, so nothing in this tree can make a fixture say what it
/// does not say.
fn parsed(fixture: &Clif) -> ClifFunction {
    let mut functions = parse_functions(fixture.text)
        .unwrap_or_else(|error| {
            panic!("cranelift's own parser refused {}: {error}", fixture.name)
        })
        .into_iter();
    let function = functions
        .next()
        .unwrap_or_else(|| panic!("{} parsed into no function", fixture.name));
    assert!(
        functions.next().is_none(),
        "{} parsed into more than one function",
        fixture.name
    );
    assert_eq!(
        function.name.to_string(),
        fixture.name,
        "the parsed function is named something the fixture did not"
    );
    function
}

/// Answers what Cranelift's own interpreter says the function is.
fn cranelift_answer(function: &ClifFunction, input: i64) -> i64 {
    let name = function.name.to_string();
    let mut store = FunctionStore::default();
    store.add(name.clone(), function);
    let state = InterpreterState::default().with_function_store(store);
    let flow = Interpreter::new(state)
        .call_by_name(&name, &[DataValue::I64(input)])
        .unwrap_or_else(|error| {
            panic!("cranelift's own interpreter refused {name}: {error}")
        });
    match flow {
        ControlFlow::Return(values) => match values.first() {
            Some(DataValue::I64(answer)) => *answer,
            other => panic!(
                "cranelift answered {other:?} where the signature declares an \
                 i64"
            ),
        },
        other => {
            panic!("cranelift's own interpreter did not return: {other:?}")
        }
    }
}

/// Lowers one parsed function and answers the container a loader reads.
///
/// The image is assembled here rather than through
/// [`::polytime_frontend_cranelift::CraneliftFrontend::compile`] for one
/// reason: `compile` begins by reading this crate's own surface syntax, and a
/// fixture that went through it would have the reader back in the loop. What
/// is under test is the lowering, so the lowering is what is called.
fn container(function: &ClifFunction, options: &Options) -> Vec<u8> {
    let lowered = lower::<REGISTERS>(function, options)
        .expect("the lowering refused a function cranelift's parser accepted");
    assert!(
        lowered.relocations.is_empty(),
        "a fixture that names no call answered relocations"
    );
    let stream = InstructionStream::try_encoded(&lowered.records)
        .expect("the lowered records do not encode");
    let mut image = Image::empty(Some(ONLY_RECORD));
    image.push_function(Function::defined(DefinedFunction {
        alignment: options.record_alignment,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: RECORD_NAME.to_owned(),
        params: vec![AbiParam::normal(ScalarType::I64)],
        relocations: Vec::new(),
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream,
    }));
    let header = Header {
        entry: image.entry(),
        function_count: 1,
        memory_bytes: options.memory_bytes,
        source_count: 0,
    };
    let section = encode(&image).expect("the image does not encode");
    encode_container(Container {
        domain: &[],
        header,
        sections: &[section],
    })
    .expect("the container does not encode")
}

/// Answers what this tree's own interpreter says the lowered record is.
///
/// The argument is placed in the register the lowering passes one in and the
/// answer is read out of the same register, which is the convention
/// [`Options::result_register`] names and the only thing the two evaluators
/// have to agree about beyond the arithmetic.
fn polytime_answer(bytes: &[u8], options: &Options, input: i64) -> i64 {
    let bodies = Bodies::open(bytes).expect("the container does not open");
    let entry = bodies.entry().expect("the container names no entry record");
    let mut lent = Lent::default();
    let at = usize::from(options.result_register.number());
    match lent.registers.get_mut(at) {
        Some(register) => *register = i64::cast_unsigned(input),
        None => panic!("the result register is outside the lent file"),
    }
    InterpretBackend::default()
        .perform::<Lent>(&bodies, Reach::Entered(entry), &mut lent)
        .expect("the lowered record does not run");
    match lent.registers.get(at) {
        Some(register) => u64::cast_signed(*register),
        None => panic!("the result register is outside the lent file"),
    }
}

/// Loads one container the way the runtime loads one, and answers the
/// instructions it holds.
fn loaded(bytes: &[u8]) -> Decoded {
    let view = decode_container(bytes).expect("the bytes are a container");
    let header = view.header();
    let sections =
        decode_sections(view.payload()).expect("the payload has sections");
    let linked = link(Linkable {
        sections: &sections,
        header,
        heap_end: None,
    })
    .expect("the image links");
    decode(&linked.functions).expect("the image decodes")
}

/// Answers every instruction the only record decoded to.
fn steps(program: &Decoded) -> &[Instruction] {
    let (_, body) = program
        .body_of(ONLY_RECORD)
        .expect("the image defines the only record");
    body
}

/// Counts how many of one opcode a decoded record holds.
fn census(program: &Decoded, opcode: Opcode) -> usize {
    steps(program)
        .iter()
        .filter(|step| step.opcode == opcode)
        .count()
}

/// Every fixture answers, on every input, what Cranelift answers.
///
/// This is the anchor. Nothing in this tree decides what the CLIF means:
/// `cranelift-reader` reads it and `cranelift-interpreter` evaluates it, and
/// the number counted here is how many arguments the lowered PolyASM agreed
/// with that evaluation on. A lowering that read `isub` as `iadd`, that
/// swapped the operands of a shift, that spelled a signed compare unsigned or
/// that dropped a back edge still encodes, still links and still decodes; it
/// answers a different number, and this is where that shows.
#[test]
fn every_clif_fixture_answers_what_craneliftes_own_interpreter_answers() {
    let options = options();
    let mut agreed = 0;
    let mut owed = 0;
    for fixture in PROGRAMS {
        let function = parsed(fixture);
        let bytes = container(&function, &options);
        for input in fixture.inputs {
            owed += 1;
            let theirs = cranelift_answer(&function, *input);
            let ours = polytime_answer(&bytes, &options, *input);
            assert_eq!(
                ours, theirs,
                "{} at {input} answers {ours} where cranelift's own \
                 interpreter answers {theirs}",
                fixture.name
            );
            agreed += 1;
        }
    }

    assert_eq!(agreed, owed);
    assert_eq!(owed, PROGRAMS.len() * SIGNED_INPUTS.len());
}

/// What `%bits` owes, counted by hand off the CLIF and never off the output.
///
/// Six binary steps are written in the text and each has exactly one PolyASM
/// spelling, so the census below is fixed by the fixture rather than by
/// whatever the lowering happened to emit. A lowering that spelled a shift as
/// its sibling in the other direction, or an `and` as an `or`, still answers
/// the same count of instructions and fails here by name.
const BITS_CENSUS: &[(Opcode, usize)] = &[
    (Opcode::Xshl64, 1),
    (Opcode::Xshr64U, 1),
    (Opcode::Xshr64S, 1),
    (Opcode::XBand64, 1),
    (Opcode::XBor64, 1),
    (Opcode::XBxor64, 1),
    (Opcode::Xadd64, 0),
    (Opcode::Ret, 1),
];

/// The record the lowering wrote holds the instruction each CLIF step named.
///
/// Read back through the loader's own decoder, so what is counted is what a
/// runtime would run and never a list this crate kept on the side.
#[test]
fn the_lowered_record_holds_the_instruction_each_clif_step_named() {
    let options = options();
    let fixture = PROGRAMS
        .iter()
        .find(|fixture| fixture.name == "%bits")
        .expect("the fixture list names %bits");
    let program = loaded(&container(&parsed(fixture), &options));

    for (opcode, owed) in BITS_CENSUS {
        assert_eq!(
            census(&program, *opcode),
            *owed,
            "%bits holds a different number of {opcode:?} than the CLIF names"
        );
    }
}

/// What `%floats` owes, counted by hand off the CLIF and never off the output.
///
/// Every step of that fixture is a double-precision one and each has exactly
/// one PolyASM spelling, so a lowering that reached for the single-precision
/// sibling holds the same instruction count, names the same register file and
/// is caught by nothing the registry answers. The width is the claim, and this
/// is where it is made.
const FLOATS_CENSUS: &[(Opcode, usize)] = &[
    (Opcode::F64FromX64S, 1),
    (Opcode::FConst64, 1),
    (Opcode::Fadd64, 1),
    (Opcode::Fmul64, 1),
    (Opcode::Fsub64, 1),
    (Opcode::Fdiv64, 1),
    (Opcode::X64FromF64SSat, 1),
    (Opcode::Fadd32, 0),
    (Opcode::Fmul32, 0),
    (Opcode::Fsub32, 0),
    (Opcode::Fdiv32, 0),
    (Opcode::FConst32, 0),
    (Opcode::Ret, 1),
];

/// What `%floats32` owes, which is the same shape one width down.
///
/// The pair with [`FLOATS_CENSUS`]: the same arithmetic written in
/// single precision owes the single-precision spellings and none of the
/// double-precision ones, and the widening between them is one instruction and
/// not a reinterpretation.
const FLOATS32_CENSUS: &[(Opcode, usize)] = &[
    (Opcode::F32FromX32S, 1),
    (Opcode::FConst32, 1),
    (Opcode::Fadd32, 1),
    (Opcode::Fmul32, 1),
    (Opcode::F64FromF32, 1),
    (Opcode::X64FromF64SSat, 1),
    (Opcode::Fadd64, 0),
    (Opcode::Fmul64, 0),
    (Opcode::FConst64, 0),
    (Opcode::F32FromF64, 0),
    (Opcode::Ret, 1),
];

/// What `%float_compare` owes, which is one comparison per condition.
///
/// The four PolyASM comparisons and no more: a greater-than is a less-than
/// with its operands handed over the other way, so the census owes two of each
/// of those two and none of any other spelling.
const FLOAT_COMPARE_CENSUS: &[(Opcode, usize)] = &[
    (Opcode::Feq64, 1),
    (Opcode::Fneq64, 1),
    (Opcode::Flt64, 2),
    (Opcode::Flteq64, 2),
    (Opcode::Feq32, 0),
    (Opcode::Flt32, 0),
    (Opcode::Ret, 1),
];

/// The record a floating fixture wrote holds the instruction the CLIF named.
///
/// The judgement a run would make is unavailable while
/// `polytime-backend-interpret` steps no floating instruction, so what stands
/// in its place is a count fixed by the fixture. It is weaker than a run and
/// stronger than the registry claim beside it: a `f64` step spelled as its
/// `f32` sibling names the same file, carries the same immediate rule and
/// encodes to the same shape, and only the census tells the two apart.
#[test]
fn a_floating_record_holds_the_width_the_clif_named() {
    let options = options();
    for (name, owed) in [
        ("%floats", FLOATS_CENSUS),
        ("%floats32", FLOATS32_CENSUS),
        ("%float_compare", FLOAT_COMPARE_CENSUS),
    ] {
        let fixture = EMITTED
            .iter()
            .find(|fixture| fixture.name == name)
            .expect("the fixture list names the floating fixture");
        let program = loaded(&container(&parsed(fixture), &options));
        for (opcode, count) in owed {
            assert_eq!(
                census(&program, *opcode),
                *count,
                "{name} holds a different number of {opcode:?} than the CLIF \
                 names"
            );
        }
    }
}

/// A loop written as a back edge in CLIF is emitted as one.
///
/// `%loop` jumps to a block that precedes it, so the lowered record owes at
/// least one branch whose landing lies behind it. A lowering that straightened
/// the loop would answer the same number on every input and would be caught by
/// nothing above.
#[test]
fn a_clif_back_edge_is_emitted_as_a_branch_that_lands_behind_itself() {
    let options = options();
    let fixture = PROGRAMS
        .iter()
        .find(|fixture| fixture.name == "%loop")
        .expect("the fixture list names %loop");
    let program = loaded(&container(&parsed(fixture), &options));
    let held = steps(&program);
    let (first, _) = program
        .body_of(ONLY_RECORD)
        .expect("the image defines the only record");

    let backward = held
        .iter()
        .enumerate()
        .filter(|(at, step)| match step.target_index {
            Some(target) => {
                let here = u32::try_from(*at)
                    .expect("a record holds more steps than an ordinal counts");
                target <= first + here
            }
            None => false,
        })
        .count();
    assert!(
        backward > 0,
        "%loop holds no branch that lands behind itself"
    );
}

/// What each opcode the fixtures emit names, written here by hand.
///
/// The opcode, the register file its operands name, how many registers it
/// names, how its immediate reaches its width, and whether it names a landing
/// rather than falling through. Nothing in this table is read from
/// `polyasm-format`, which is the whole of why the assertion below is worth
/// making: a table filled in from the registry agrees with the registry no
/// matter what either says, and a registry row that is wrong about a bank is
/// wrong for every machine in this tree at once while every byte comparison
/// anywhere still passes.
///
/// A branch carries no immediate. PolyASM separates the two: a displacement
/// that names a landing is a target, which a decoder resolves into a step
/// index, and the immediate column is about a constant an instruction folds
/// into its own operand. So `BrIf` and `Jump` are written here with no
/// immediate and with a landing, and the two columns are asserted against
/// two different answers, one from the registry and one from what the loader
/// resolved.
/// What each emitted opcode names, written here from the meaning of the
/// instruction and never read off the registry it is held against.
///
/// The file of every slot, in order, because a mixed pair is where a wrong row
/// hides: a conversion names one file for its answer and the other for its
/// operand, and a claim that both slots are the same file would pass on every
/// uniform opcode and say nothing about the ones that cross.
const INTENDED: &[(Opcode, &[Bank], Option<Immediate>, bool)] = &[
    (Opcode::Xzero, &[Bank::Integer], None, false),
    (Opcode::Xone, &[Bank::Integer], None, false),
    (
        Opcode::Xconst64,
        &[Bank::Integer],
        Some(Immediate::Signed),
        false,
    ),
    (Opcode::Xmov, &[Bank::Integer, Bank::Integer], None, false),
    (
        Opcode::Xadd32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xsub32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XMul32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XBand32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XBor32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XBxor32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xshl32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xshr32U,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xshr32S,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xeq32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xslt32,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xadd64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xsub64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XMul64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XBand64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XBor64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::XBxor64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xshl64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xshr64U,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xshr64S,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xeq64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::Xslt64,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        false,
    ),
    (Opcode::Sext8, &[Bank::Integer, Bank::Integer], None, false),
    (Opcode::Sext16, &[Bank::Integer, Bank::Integer], None, false),
    (Opcode::Sext32, &[Bank::Integer, Bank::Integer], None, false),
    (Opcode::Zext8, &[Bank::Integer, Bank::Integer], None, false),
    (Opcode::Zext16, &[Bank::Integer, Bank::Integer], None, false),
    (Opcode::Zext32, &[Bank::Integer, Bank::Integer], None, false),
    (Opcode::BrIf, &[Bank::Integer], None, true),
    (Opcode::Jump, &[], None, true),
    (Opcode::Call1, &[Bank::Integer], None, true),
    (Opcode::Call2, &[Bank::Integer, Bank::Integer], None, true),
    (
        Opcode::Call3,
        &[Bank::Integer, Bank::Integer, Bank::Integer],
        None,
        true,
    ),
    (Opcode::Ret, &[], None, false),
    (
        Opcode::FConst32,
        &[Bank::Float],
        Some(Immediate::Unsigned),
        false,
    ),
    (
        Opcode::FConst64,
        &[Bank::Float],
        Some(Immediate::Unsigned),
        false,
    ),
    (Opcode::Fmov, &[Bank::Float, Bank::Float], None, false),
    (
        Opcode::Fadd32,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fsub32,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fmul32,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fdiv32,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (Opcode::Fneg32, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fabs32, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fsqrt32, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fceil32, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Ffloor32, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Ftrunc32, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fnearest32, &[Bank::Float, Bank::Float], None, false),
    (
        Opcode::Feq32,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fneq32,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Flt32,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Flteq32,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fadd64,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fsub64,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fmul64,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fdiv64,
        &[Bank::Float, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (Opcode::Fneg64, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fabs64, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fsqrt64, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fceil64, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Ffloor64, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Ftrunc64, &[Bank::Float, Bank::Float], None, false),
    (Opcode::Fnearest64, &[Bank::Float, Bank::Float], None, false),
    (
        Opcode::Feq64,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Fneq64,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Flt64,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::Flteq64,
        &[Bank::Integer, Bank::Float, Bank::Float],
        None,
        false,
    ),
    (Opcode::F64FromF32, &[Bank::Float, Bank::Float], None, false),
    (Opcode::F32FromF64, &[Bank::Float, Bank::Float], None, false),
    (
        Opcode::F32FromX32S,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X32FromF32S,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X32FromF32SSat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::F32FromX32U,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X32FromF32U,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X32FromF32USat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::F32FromX64S,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X32FromF64S,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X32FromF64SSat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::F32FromX64U,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X32FromF64U,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X32FromF64USat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::F64FromX32S,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X64FromF32S,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X64FromF32SSat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::F64FromX32U,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X64FromF32U,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X64FromF32USat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::F64FromX64S,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X64FromF64S,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X64FromF64SSat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::F64FromX64U,
        &[Bank::Float, Bank::Integer],
        None,
        false,
    ),
    (
        Opcode::X64FromF64U,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
    (
        Opcode::X64FromF64USat,
        &[Bank::Integer, Bank::Float],
        None,
        false,
    ),
];

/// Every instruction the fixtures emit names the register file the fixture
/// placed it into.
///
/// The claim a byte comparison cannot make, and the one `machine-polyasm`
/// showed nothing else makes. Two opcodes can carry the same operand layout,
/// the same immediate width and the same encoded bytes and still name
/// different register files, so a registry row that answered `integers(1)`
/// where `floats(1)` is meant leaves every assertion above satisfied and puts
/// the guest's value in the wrong file. What tells them apart is what the
/// registry answers, held against what this fixture set out to write.
#[test]
fn every_emitted_instruction_names_the_file_the_fixture_placed_into() {
    let options = options();
    let mut checked = 0;
    for fixture in PROGRAMS.iter().chain(EMITTED) {
        let program = loaded(&container(&parsed(fixture), &options));
        checked += rows_of(fixture.name, &program, ONLY_RECORD);
    }

    assert!(checked > 0, "no fixture emitted an instruction to check");
}

/// Holds every instruction one record decoded to against [`INTENDED`], and
/// answers how many it checks.
fn rows_of(name: &str, program: &Decoded, record: u32) -> usize {
    let mut checked = 0;
    {
        let (_, held) = program
            .body_of(record)
            .expect("the image defines the record");
        for step in held {
            let Some((opcode, files, carried, lands)) = INTENDED
                .iter()
                .find(|(opcode, _, _, _)| *opcode == step.opcode)
            else {
                panic!(
                    "{} emitted {:?}, which this fixture never wrote down an \
                     intent for",
                    name, step.opcode
                )
            };

            let slots = banks(*opcode);
            let declared: Vec<Bank> =
                slots.slots().iter().flatten().copied().collect();
            assert_eq!(
                declared.as_slice(),
                *files,
                "{opcode:?} names the {declared:?} files where the fixture \
                 placed into {files:?}, so a value the guest computes \
                 reaches a register file the CLIF never named"
            );
            assert_eq!(
                immediate(*opcode),
                *carried,
                "{opcode:?} carries a different immediate rule than the \
                 fixture wrote it under, so a value read back is filled above \
                 its field the other way"
            );
            assert_eq!(
                step.target_index.is_some(),
                *lands,
                "{opcode:?} resolves to a landing where the fixture writes \
                 it down as one that {}",
                if *lands { "names one" } else { "names none" }
            );
            checked += 1;
        }
    }

    checked
}

/// A slot the registry names no register in carries no register.
///
/// The other half of what the registry answers. An emitter that wrote a live
/// register number into a slot the opcode declares empty hands a decoder a
/// number to read as a register, and every count above still holds.
#[test]
fn a_slot_the_registry_names_no_register_in_carries_none() {
    let options = options();
    for fixture in PROGRAMS.iter().chain(EMITTED) {
        let program = loaded(&container(&parsed(fixture), &options));
        for step in steps(&program) {
            let slots = banks(step.opcode);
            for (at, (held, declared)) in
                step.regs.iter().zip(slots.slots()).enumerate()
            {
                if declared.is_none() {
                    assert_eq!(
                        *held, None,
                        "{} emitted {:?} with slot {at} naming no register \
                         and carrying {held:?} there",
                        fixture.name, step.opcode
                    );
                }
            }
        }
    }
}

/// A CLIF unit of two functions, where the first reaches the second.
///
/// The reference is written `u0:1`, which is the namespace this frontend
/// puts records in and the ordinal of the record the call reaches. Cranelift's
/// own parser reads it, Cranelift's own interpreter resolves it by that same
/// spelling, and this crate's lowering resolves it into a relocation, so the
/// three agree about which body is entered or they disagree in the answer.
const UNIT: &str = "function %caller(i64) -> i64 fast {
    sig0 = (i64) -> i64 fast
    fn0 = u0:1 sig0

block0(v0: i64):
    v1 = iadd_imm v0, 3
    v2 = call fn0(v1)
    v3 = imul v2, v2
    return v3
}

function %callee(i64) -> i64 fast {
block0(v0: i64):
    v1 = imul_imm v0, 5
    return v1
}";

/// The same unit with a callee taking two arguments.
///
/// The arity a PolyASM `Call2` names. A caller that moved only its first
/// argument into place leaves the callee reading whatever sat in the second
/// register, which encodes, links and answers a number, and the number is
/// wrong.
const UNIT_PAIR: &str = "function %caller(i64) -> i64 fast {
    sig0 = (i64, i64) -> i64 fast
    fn0 = u0:1 sig0

block0(v0: i64):
    v1 = iadd_imm v0, 3
    v2 = iadd_imm v0, 7
    v3 = call fn0(v1, v2)
    v4 = imul v3, v3
    return v4
}

function %callee(i64, i64) -> i64 fast {
block0(v0: i64, v1: i64):
    v2 = imul v0, v1
    v3 = isub v2, v0
    return v3
}";

/// The same unit with a callee taking three arguments.
///
/// The widest arity PolyASM spells. The callee reads all three, so a homing
/// that stopped at the first or the second answers a different number.
const UNIT_TRIPLE: &str = "function %caller(i64) -> i64 fast {
    sig0 = (i64, i64, i64) -> i64 fast
    fn0 = u0:1 sig0

block0(v0: i64):
    v1 = iadd_imm v0, 3
    v2 = iadd_imm v0, 7
    v3 = iadd_imm v0, 11
    v4 = call fn0(v1, v2, v3)
    v5 = imul v4, v4
    return v5
}

function %callee(i64, i64, i64) -> i64 fast {
block0(v0: i64, v1: i64, v2: i64):
    v3 = imul v0, v1
    v4 = isub v3, v2
    v5 = bxor v4, v1
    return v5
}";

/// The spelling Cranelift's interpreter resolves the call by.
///
/// A `UserExternalName` prints as its namespace and its index, and the
/// interpreter looks the callee up in its store under exactly that string, so
/// the callee is registered under this rather than under `%callee`.
const CALLEE_REFERENCE: &str = "u0:1";

/// The record ordinal the callee is placed at.
///
/// One, because the reference the CLIF writes is `u0:1` and this frontend
/// reads a record ordinal straight out of a reference's index. Placing the
/// callee anywhere else would make the relocation name a body the unit never
/// declared.
const CALLEE_RECORD: u32 = 1;

/// How many records the unit is emitted as.
const UNIT_RECORDS: u32 = 2;

/// A call written in CLIF reaches the record it names, and answers what
/// Cranelift answers.
///
/// The path nothing above reaches: a relocation. Everything else in this file
/// is one record with no reference to resolve, and a lowering that emitted a
/// call naming the wrong record, or that dropped the answer a callee left,
/// still encodes and still links because the record it names exists. It gives
/// a different number, and the number Cranelift's own interpreter gives is
/// what it is held against.
///
/// This is what the fixture finds on its first run: a caller that names its
/// argument register in the call's operand and never moves the value into the
/// register the callee reads answers on whatever the callee finds in register
/// zero. Nothing else in the tree sees that, because every other fixture
/// about calls counts calls and relocations and never runs one.
///
/// # What this fixture does not say
///
/// A PolyASM register file is flat: a frame saves a record, a resume point
/// and a stack pointer, and no register. So a callee overwrites whatever the
/// caller left in the registers it allocates, and both ends allocate upward
/// from the same end of the same file. Nothing is live across the call here,
/// which is why the answers agree; a caller that needed a value afterwards
/// would lose it, and no anchor in this tree yet says so.
fn a_call_unit_agrees(unit: &str, spelling: Opcode, arity: usize) {
    let options = options();
    let functions = parse_functions(unit)
        .expect("cranelift's own parser refused the two-record unit");
    let [caller, callee] = functions.as_slice() else {
        panic!("the unit parsed into something other than two functions")
    };
    assert_eq!(caller.name.to_string(), "%caller");
    assert_eq!(callee.name.to_string(), "%callee");

    let lowered_caller = lower::<REGISTERS>(caller, &options)
        .expect("the lowering refused the caller");
    let lowered_callee = lower::<REGISTERS>(callee, &options)
        .expect("the lowering refused the callee");
    assert_eq!(
        lowered_caller.relocations.len(),
        1,
        "a caller naming one record answered a different number of \
         relocations"
    );
    let reference = lowered_caller
        .relocations
        .first()
        .expect("the caller answered a relocation");
    assert_eq!(
        reference.target_index, CALLEE_RECORD,
        "the call resolves to a record the CLIF never names"
    );

    let mut image = Image::empty(Some(ONLY_RECORD));
    image.push_function(Function::defined(DefinedFunction {
        alignment: options.record_alignment,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: RECORD_NAME.to_owned(),
        params: vec![AbiParam::normal(ScalarType::I64)],
        relocations: lowered_caller.relocations.clone(),
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream: InstructionStream::try_encoded(&lowered_caller.records)
            .expect("the caller does not encode"),
    }));
    image.push_function(Function::defined(DefinedFunction {
        alignment: options.record_alignment,
        call_conv: CallingConvention::Fast,
        linkage: Linkage::Export,
        name: CALLEE_NAME.to_owned(),
        params: vec![AbiParam::normal(ScalarType::I64); arity],
        relocations: Vec::new(),
        returns: vec![AbiParam::normal(ScalarType::I64)],
        stream: InstructionStream::try_encoded(&lowered_callee.records)
            .expect("the callee does not encode"),
    }));
    let header = Header {
        entry: image.entry(),
        function_count: UNIT_RECORDS,
        memory_bytes: options.memory_bytes,
        source_count: 0,
    };
    let section = encode(&image).expect("the image does not encode");
    let bytes = encode_container(Container {
        domain: &[],
        header,
        sections: &[section],
    })
    .expect("the container does not encode");

    let program = loaded(&bytes);
    assert_eq!(
        census(&program, spelling),
        1,
        "the caller holds a different number of calls than the CLIF names"
    );
    let entered = program
        .body_of(CALLEE_RECORD)
        .expect("the image defines the callee record");
    let call = steps(&program)
        .iter()
        .find(|step| step.opcode == spelling)
        .expect("the caller holds the call the CLIF names");
    assert_eq!(
        call.target_index,
        Some(entered.0),
        "the call lands somewhere other than the first step of the record it \
         names"
    );
    assert!(rows_of("%caller", &program, ONLY_RECORD) > 0);
    assert!(rows_of("%callee", &program, CALLEE_RECORD) > 0);

    let mut agreed = 0;
    for input in SIGNED_INPUTS {
        let mut store = FunctionStore::default();
        store.add(caller.name.to_string(), caller);
        store.add(CALLEE_REFERENCE.into(), callee);
        let state = InterpreterState::default().with_function_store(store);
        let flow = Interpreter::new(state)
            .call_by_name("%caller", &[DataValue::I64(*input)])
            .expect("cranelift's own interpreter refused the unit");
        let theirs = match flow {
            ControlFlow::Return(values) => match values.first() {
                Some(DataValue::I64(answer)) => *answer,
                other => panic!("cranelift answered {other:?}"),
            },
            other => {
                panic!("cranelift's own interpreter did not return: {other:?}")
            }
        };
        let ours = polytime_answer(&bytes, &options, *input);
        assert_eq!(
            ours, theirs,
            "%caller at {input} answers {ours} where cranelift's own \
             interpreter answers {theirs}"
        );
        agreed += 1;
    }

    assert_eq!(agreed, SIGNED_INPUTS.len());
}

/// A call written in CLIF reaches the record it names, and answers what
/// Cranelift answers.
#[test]
fn a_clif_call_reaches_the_record_it_names_and_answers_what_cranelift_does() {
    a_call_unit_agrees(UNIT, Opcode::Call1, 1)
}

/// The same claim for a call carrying two arguments.
///
/// The arity is what this adds. PolyASM spells a call of one, two or three
/// arguments, and a lowering reaching only for the first of those refuses a
/// two-argument call the format spells. Both ends are
/// judged by a run: the caller owes a move into each argument register and the
/// callee owes a homing out of each.
#[test]
fn a_clif_call_of_two_arguments_answers_what_cranelift_answers() {
    a_call_unit_agrees(UNIT_PAIR, Opcode::Call2, 2)
}

/// The same claim for a call carrying three arguments.
#[test]
fn a_clif_call_of_three_arguments_answers_what_cranelift_answers() {
    a_call_unit_agrees(UNIT_TRIPLE, Opcode::Call3, 3)
}

#[test]
fn epipe_run_host_fixed_symbol_is_one_dedicated_instruction() {
    let mut function = parse_functions(
        "function %epipe(i64, i64, i64) -> i64 fast {
    sig0 = (i64, i64, i64) -> i64 fast
    fn0 = %host sig0
block0(v0: i64, v1: i64, v2: i64):
    v3 = call fn0(v0, v1, v2)
    return v3
}",
    )
    .expect("Cranelift refused the ePipe fixed-symbol fixture")
    .pop()
    .expect("the ePipe fixed-symbol fixture defined no function");
    let (_, external) = function
        .dfg
        .ext_funcs
        .iter_mut()
        .next()
        .expect("the ePipe fixture declared no fixed symbol");
    external.name =
        ExternalName::testcase(b"wasm-direct::interface::e-pipe::run-host-raw");

    let lowered = lower::<REGISTERS>(&function, &options())
        .expect("the frontend refused the ePipe fixed symbol");
    let instructions = lowered
        .records
        .iter()
        .filter(|record| record.opcode == Opcode::EpipeRunHost)
        .collect::<Vec<_>>();
    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].operands.len(), 4);
    assert!(lowered.relocations.is_empty());
    assert!(lowered.records.iter().all(|record| !matches!(
        record.opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
    )));
    let shape = emitted_shape(&lowered.records);
    assert_eq!(shape.epipe_run_host, 1);
    assert_eq!(shape.runtime_work_reads, 0);
    assert_eq!(shape.runtime_work_aborts, 0);
    assert_eq!(shape.runtime_work_wakes, 0);
    assert_eq!(shape.runtime_work_wakes_current, 0);
}

#[test]
fn runtime_work_read_fixed_symbol_is_one_dedicated_instruction() {
    let mut function = parse_functions(
        "function %work_read() -> i64 fast {
    sig0 = () -> i64 fast
    fn0 = %host sig0
block0:
    v0 = call fn0()
    return v0
}",
    )
    .expect("Cranelift refused the runtime work-read fixture")
    .pop()
    .expect("the runtime work-read fixture defined no function");
    let (_, external) = function
        .dfg
        .ext_funcs
        .iter_mut()
        .next()
        .expect("the runtime work-read fixture declared no fixed symbol");
    external.name =
        ExternalName::testcase(b"wasm-direct::runtime::current::id");

    let lowered = lower::<REGISTERS>(&function, &options())
        .expect("the frontend refused the runtime work-read fixed symbol");
    let instructions = lowered
        .records
        .iter()
        .filter(|record| record.opcode == Opcode::RuntimeWorkRead)
        .collect::<Vec<_>>();
    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].operands.len(), 1);
    assert!(lowered.relocations.is_empty());
    assert!(lowered.records.iter().all(|record| !matches!(
        record.opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
    )));
    let shape = emitted_shape(&lowered.records);
    assert_eq!(shape.epipe_run_host, 0);
    assert_eq!(shape.runtime_work_reads, 1);
    assert_eq!(shape.runtime_work_aborts, 0);
    assert_eq!(shape.runtime_work_wakes, 0);
    assert_eq!(shape.runtime_work_wakes_current, 0);
}

#[test]
fn runtime_work_abort_fixed_symbol_is_one_dedicated_instruction() {
    let mut function = parse_functions(
        "function %work_abort(i64) -> i64 fast {
    sig0 = (i64) fast
    fn0 = %host sig0
block0(v0: i64):
    call fn0(v0)
    return v0
}",
    )
    .expect("Cranelift refused the runtime work-abort fixture")
    .pop()
    .expect("the runtime work-abort fixture defined no function");
    let (_, external) = function
        .dfg
        .ext_funcs
        .iter_mut()
        .next()
        .expect("the runtime work-abort fixture declared no fixed symbol");
    external.name = ExternalName::testcase(b"wasm-direct::runtime::abort");

    let lowered = lower::<REGISTERS>(&function, &options())
        .expect("the frontend refused the runtime work-abort fixed symbol");
    let instructions = lowered
        .records
        .iter()
        .filter(|record| record.opcode == Opcode::RuntimeWorkAbort)
        .collect::<Vec<_>>();
    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].operands.len(), 1);
    assert!(lowered.relocations.is_empty());
    assert!(lowered.records.iter().all(|record| !matches!(
        record.opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
    )));
    let shape = emitted_shape(&lowered.records);
    assert_eq!(shape.epipe_run_host, 0);
    assert_eq!(shape.runtime_work_reads, 0);
    assert_eq!(shape.runtime_work_aborts, 1);
    assert_eq!(shape.runtime_work_wakes, 0);
    assert_eq!(shape.runtime_work_wakes_current, 0);
}

#[test]
fn runtime_work_wake_fixed_symbol_is_one_dedicated_instruction() {
    let mut function = parse_functions(
        "function %work_wake(i64) -> i64 fast {
    sig0 = (i64) fast
    fn0 = %host sig0
block0(v0: i64):
    call fn0(v0)
    return v0
}",
    )
    .expect("Cranelift refused the runtime work-wake fixture")
    .pop()
    .expect("the runtime work-wake fixture defined no function");
    let (_, external) = function
        .dfg
        .ext_funcs
        .iter_mut()
        .next()
        .expect("the runtime work-wake fixture declared no fixed symbol");
    external.name = ExternalName::testcase(b"wasm-direct::runtime::wake");

    let lowered = lower::<REGISTERS>(&function, &options())
        .expect("the frontend refused the runtime work-wake fixed symbol");
    let instructions = lowered
        .records
        .iter()
        .filter(|record| record.opcode == Opcode::RuntimeWorkWake)
        .collect::<Vec<_>>();
    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].operands.len(), 1);
    assert!(lowered.relocations.is_empty());
    assert!(lowered.records.iter().all(|record| !matches!(
        record.opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
    )));
    let shape = emitted_shape(&lowered.records);
    assert_eq!(shape.epipe_run_host, 0);
    assert_eq!(shape.runtime_work_reads, 0);
    assert_eq!(shape.runtime_work_aborts, 0);
    assert_eq!(shape.runtime_work_wakes, 1);
    assert_eq!(shape.runtime_work_wakes_current, 0);
}

#[test]
fn runtime_work_wake_current_fixed_symbol_is_one_dedicated_instruction() {
    let mut function = parse_functions(
        "function %work_wake_current() fast {
    sig0 = () fast
    fn0 = %host sig0
block0:
    call fn0()
    return
}",
    )
    .expect("Cranelift refused the current runtime work-wake fixture")
    .pop()
    .expect("the current runtime work-wake fixture defined no function");
    let (_, external) = function.dfg.ext_funcs.iter_mut().next().expect(
        "the current runtime work-wake fixture declared no fixed symbol",
    );
    external.name =
        ExternalName::testcase(b"wasm-direct::runtime::current::wake");

    let lowered = lower::<REGISTERS>(&function, &options()).expect(
        "the frontend refused the current runtime work-wake fixed symbol",
    );
    let instructions = lowered
        .records
        .iter()
        .filter(|record| record.opcode == Opcode::RuntimeWorkWakeCurrent)
        .collect::<Vec<_>>();
    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].operands.len(), 0);
    assert!(lowered.relocations.is_empty());
    assert!(lowered.records.iter().all(|record| !matches!(
        record.opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::CallIndirect
            | Opcode::CallIndirectHost
    )));
    let shape = emitted_shape(&lowered.records);
    assert_eq!(shape.epipe_run_host, 0);
    assert_eq!(shape.runtime_work_reads, 0);
    assert_eq!(shape.runtime_work_aborts, 0);
    assert_eq!(shape.runtime_work_wakes, 0);
    assert_eq!(shape.runtime_work_wakes_current, 1);
}

#[test]
fn removed_epipe_spawn_symbol_has_no_generic_call_lowering() {
    let mut function = parse_functions(
        "function %epipe_spawn(i64) -> i64 fast {
    sig0 = (i64) -> i64 fast
    fn0 = %host sig0
block0(v0: i64):
    v1 = call fn0(v0)
    return v1
}",
    )
    .expect("Cranelift refused the removed ePipe spawn fixture")
    .pop()
    .expect("the removed ePipe spawn fixture defined no function");
    let (_, external) = function
        .dfg
        .ext_funcs
        .iter_mut()
        .next()
        .expect("the removed ePipe spawn fixture declared no fixed symbol");
    external.name =
        ExternalName::testcase(b"wasm-direct::interface::e-pipe::spawn-raw");

    assert!(
        lower::<REGISTERS>(&function, &options()).is_err(),
        "the removed ePipe spawn symbol retained a generic call spelling"
    );
}

#[test]
fn memory_libcalls_are_independent_polyasm_instructions() {
    let fixtures = [
        (
            "function %copy(i64, i64, i64) -> i64 fast {
    sig0 = (i64, i64, i64) -> i64 fast
    fn0 = %Memcpy sig0
block0(v0: i64, v1: i64, v2: i64):
    v3 = call fn0(v0, v1, v2)
    return v3
}",
            Opcode::MemoryCopy,
        ),
        (
            "function %move(i64, i64, i64) -> i64 fast {
    sig0 = (i64, i64, i64) -> i64 fast
    fn0 = %Memmove sig0
block0(v0: i64, v1: i64, v2: i64):
    v3 = call fn0(v0, v1, v2)
    return v3
}",
            Opcode::MemoryMove,
        ),
        (
            "function %set(i64, i32, i64) -> i64 fast {
    sig0 = (i64, i32, i64) -> i64 fast
    fn0 = %Memset sig0
block0(v0: i64, v1: i32, v2: i64):
    v3 = call fn0(v0, v1, v2)
    return v3
}",
            Opcode::MemorySet,
        ),
        (
            "function %compare(i64, i64, i64) -> i32 fast {
    sig0 = (i64, i64, i64) -> i32 fast
    fn0 = %Memcmp sig0
block0(v0: i64, v1: i64, v2: i64):
    v3 = call fn0(v0, v1, v2)
    return v3
}",
            Opcode::MemoryCompare,
        ),
    ];
    for (text, opcode) in fixtures {
        let function = parse_functions(text)
            .expect("Cranelift refused a memory libcall fixture")
            .pop()
            .expect("a memory libcall fixture defined no function");
        let lowered = lower::<REGISTERS>(&function, &options())
            .expect("the frontend refused a memory libcall");
        assert_eq!(
            lowered
                .records
                .iter()
                .filter(|record| record.opcode == opcode)
                .count(),
            1,
        );
        assert!(lowered.records.iter().all(|record| !matches!(
            record.opcode,
            Opcode::Call | Opcode::Call1 | Opcode::Call2 | Opcode::Call3
        )));
        assert!(lowered.relocations.is_empty());
    }
}

#[test]
fn fixed_memory_copies_are_independent_polyasm_instructions() {
    let fixtures = [
        (
            "function %copy8(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i64) -> i64 fast
    fn0 = %Memcpy sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i64 8
    v3 = call fn0(v0, v1, v2)
    return v3
}",
            Opcode::MemoryCopy8,
        ),
        (
            "function %copy64(i64, i64) -> i64 fast {
    sig0 = (i64, i64, i64) -> i64 fast
    fn0 = %Memcpy sig0
block0(v0: i64, v1: i64):
    v2 = iconst.i64 64
    v3 = call fn0(v0, v1, v2)
    return v3
}",
            Opcode::MemoryCopy64,
        ),
    ];
    for (text, opcode) in fixtures {
        let function = parse_functions(text)
            .expect("Cranelift refused a fixed memory copy fixture")
            .pop()
            .expect("a fixed memory copy fixture defined no function");
        let lowered = lower::<REGISTERS>(&function, &options())
            .expect("the frontend refused a fixed memory copy");
        let copies = lowered
            .records
            .iter()
            .filter(|record| record.opcode == opcode)
            .collect::<Vec<_>>();
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].operands.len(), 2);
        assert!(
            lowered
                .records
                .iter()
                .all(|record| record.opcode != Opcode::MemoryCopy)
        );
        assert!(lowered.relocations.is_empty());
    }
}

#[test]
fn clif_byte_reversal_keeps_its_declared_width() {
    let options = options();
    for (width, opcode) in [
        (16, Opcode::Bswap16),
        (32, Opcode::Bswap32),
        (64, Opcode::Bswap64),
    ] {
        let expression = if width == 64 {
            "v1 = bswap v0\nreturn v1".to_owned()
        } else {
            format!(
                "v1 = ireduce.i{width} v0\nv2 = bswap v1\nv3 = uextend.i64 v2\nreturn v3"
            )
        };
        let source = format!(
            "function %reverse(i64) -> i64 {{\nblock0(v0: i64):\n{expression}\n}}"
        );
        let function = parse_functions(&source).unwrap().remove(0);
        let bytes = container(&function, &options);
        assert_eq!(census(&loaded(&bytes), opcode), 1);
        for input in [
            0,
            1,
            -1,
            i64::MIN,
            i64::MAX,
            0x1234_5678_abcd_ef01,
            0x8000,
            0x8000_0000,
            0x10000,
        ] {
            assert_eq!(
                polytime_answer(&bytes, &options, input),
                cranelift_answer(&function, input),
                "width={width} input={input:#018x}"
            );
        }
    }
}
