//! The target direction: PolyASM IR written as one LLVM module, in the
//! spelling the source direction reads, or in the native spelling the code
//! generation of LLVM carries to the processor running the process.

use ::alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use ::core::{mem::offset_of, slice::from_ref, str::FromStr};

use ::polyasm_plugin_math::{self as math, consts::NAMESPACE as MATH};
use ::polyasm_plugin_memory::{self as memory, consts::NAMESPACE as MEMORY};
use ::polyasm_plugin_vector::{self as vector, consts::NAMESPACE as VECTOR};
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Extension, Hint, Import,
        Instruction, Label, Program, Record, Register, Type, Unary, Value,
    },
    machine::Native,
};
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{
        ARCHITECTURES, ATTRIBUTES, EXP_BOUNDS, EXPONENTIAL, GLOBALS, HINT,
        LANES, METADATA, NAME, NAMESPACE, NATIVE, REACH, SELF, SERIES,
    },
    width,
};

/// Writes `program` as one LLVM module: the record of ordinal `k` as the
/// function `@r<k>`, each import as a declaration of its name, each global of
/// ordinal `k` as `@g<k>` of `GLOBALS`, and each register as one slot of the
/// frame that the pipeline of LLVM lifts into its values, and each hint as
/// the call of its declaration ahead of the call it names.
///
/// The native spelling of `native` passes the address of linear memory ahead
/// of the parameters of each function, as the self parameter of the Swift
/// calling convention, and reaches the entries of the machine through the
/// [`Native`] words right below it and the globals right below them, the
/// record of an accelerated function entering the engine of the machine. The
/// module defines the records `native` names, each with the function `@e<k>`
/// that enters the record of ordinal `k` over the passed words, and declares
/// every other record but the records of the memory and the vector sets the
/// machine accelerates, which it writes as internal copies of vector code,
/// and of the math set, which it writes as internal copies of their bodies,
/// the binary32 exponential as code over binary64 values.
pub(crate) fn write(
    program: &Program,
    native: Option<Spelling<'_>>,
) -> Result<String> {
    let mut out = String::new();
    if native.is_none() {
        let body = program.records.iter().flat_map(|record| &record.body);
        let address = body.filter_map(self::address).next();
        let bits = width(address.unwrap_or(Type::I64));
        let layout = format!("e-p:{bits}:{bits}-i64:64-n32:64");
        out = format!("target datalayout = \"{layout}\"\n");
        for (k, &value) in program.globals.iter().enumerate() {
            let (ty, value) = (self::name(value.ty()), self::constant(value));
            out +=
                &format!("@g{k} = addrspace({GLOBALS}) global {ty} {value}\n");
        }
        for import in &program.imports {
            let parameters = import.parameters.iter().copied().map(self::name);
            let parameters = parameters.collect::<Vec<_>>().join(", ");
            let results = self::returns(import.results.iter().copied());
            let name = &import.name;
            out += &format!("declare {results} @\"{name}\"({parameters})\n");
        }
    }
    let (imports, hints) = (&program.imports, &program.hints);
    let mut writer = Writer {
        imports,
        hints,
        native,
        records: program.records.len(),
        globals: program.globals.len(),
        ..Writer::default()
    };
    writer.guarded = native.is_some_and(|it| it.guards >= REACH);
    let Some(native) = native else {
        for (k, record) in program.records.iter().enumerate() {
            out += &writer.record(k, record)?;
        }
        writer.rows.iter().for_each(|row| out += row);
        return Ok(out + ATTRIBUTES);
    };
    let sets = (0..).zip(&program.records).map(|(k, each)| {
        writer.spelled::<memory::Name>(k, each, MEMORY).is_some()
            || writer.spelled::<vector::Name>(k, each, VECTOR).is_some()
    });
    writer.sets = sets.collect();
    for (k, record) in program.records.iter().enumerate() {
        let parameters = record.parameters.iter().map(|each| each.ty);
        let parameters = parameters.map(self::passed).collect::<Vec<_>>();
        let results = self::answers(&record.results);
        let copied = writer.sets[k] || writer.math(k, record);
        out += &match native.defines.get(k) {
            Some(&true) => writer.record(k, record)? + &writer.entry(k, record),
            _ if copied => {
                writer.internal = true;
                let copy = writer.record(k, record);
                writer.internal = false;
                copy?
            }
            _ => format!(
                "declare hidden swiftcc {results} @r{k}(ptr swiftself{})\n",
                parameters
                    .iter()
                    .map(|it| format!(", {it}"))
                    .collect::<String>()
            ),
        };
    }
    let count = program.records.len();
    let defined = (0..).zip(&program.records);
    let calls = defined
        .filter(|&(k, _)| native.defines.get(k) == Some(&true))
        .flat_map(|(_, each)| &each.body);
    let mut indirect =
        calls.filter(|each| matches!(each, Instruction::CallIndirect { .. }));
    if indirect.next().is_some() {
        let table: Vec<_> = (0..count).map(|k| format!("ptr @r{k}")).collect();
        let table = table.join(", ");
        out +=
            &format!("@table = internal constant [{count} x ptr] [{table}]\n");
    }
    Ok(out + NATIVE + METADATA)
}

/// The native spelling of one module.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Spelling<'p> {
    /// Whether the machine accelerates the extension function of each record.
    pub(crate) extensions: &'p [bool],
    /// Whether the module defines each record, which other modules declare.
    pub(crate) defines: &'p [bool],
    /// Whether each register a record writes once stands as one value of
    /// LLVM, which the write dominates in every program a compiler writes
    /// from values of single assignment.
    pub(crate) once: bool,
    /// The bytes from the address of linear memory on in which every access
    /// past the end of linear memory traps by the hardware of the machine.
    pub(crate) guards: u64,
}

/// The writer of one program.
#[derive(Default)]
struct Writer<'p> {
    /// The imports of the program.
    imports: &'p [Import],
    /// The offload hints of the program.
    hints: &'p [Hint],
    /// The native spelling of the module.
    native: Option<Spelling<'p>>,
    /// The count of records of the program.
    records: usize,
    /// The count of globals of the program.
    globals: usize,
    /// Whether each record holds a function of the memory or the vector set
    /// the machine accelerates, which every caller holds an internal copy of.
    sets: Vec<bool>,
    /// Whether the hardware of the machine traps every access of the program
    /// past the end of linear memory inside `REACH` bytes.
    guarded: bool,
    /// Whether the open record leaves each access past the end of linear
    /// memory to the hardware of the machine, guarding the reach alone.
    hardware: bool,
    /// Whether the open record stands as an internal copy of a record another
    /// module defines.
    internal: bool,
    /// The words the calls of entries of the open function pass at most.
    words: usize,
    /// The body of the open function.
    text: String,
    /// The registers of the open record, each one slot of its frame.
    slots: BTreeSet<u32>,
    /// The registers of the open record held as values of LLVM.
    direct: BTreeSet<u32>,
    /// The count of the values and blocks of the open function.
    count: u32,
    /// Whether the open block takes more instructions.
    open: bool,
    /// Whether the open function branches to its trap.
    trap: bool,
    /// The declaration of each row the program calls.
    rows: BTreeSet<String>,
}

impl Writer<'_> {
    /// Answers the function of the record of ordinal `k`.
    fn record(&mut self, k: usize, record: &Record) -> Result<String> {
        (self.text, self.count, self.words) = (String::new(), 0, 0);
        (self.open, self.trap) = (true, self.native.is_some());
        let mut writes = BTreeMap::<u32, u32>::new();
        let body = record.body.iter().flat_map(self::writes);
        for each in record.parameters.iter().chain(body) {
            *writes.entry(each.index).or_default() += 1;
        }
        let once = writes.into_iter().filter(|&(_, count)| count == 1);
        let once: BTreeSet<_> = once.map(|(index, _)| index).collect();
        self.direct.clone_from(&once);
        if !self.native.is_some_and(|it| it.once) {
            self.direct.clear();
        }
        let parameters = record.parameters.iter().map(|each| each.index);
        self.slots =
            parameters.filter(|it| !self.direct.contains(it)).collect();
        let engine = self.native.and_then(|it| it.extensions.get(k).copied());
        let (engine, math) = (engine == Some(true), self.math(k, record));
        let spelled = self.spelled(k, record, MEMORY);
        let leaf = spelled.is_some_and(|name| self.memory(name, record));
        let lanes = self.spelled(k, record, VECTOR);
        let leaf = leaf || lanes.is_some_and(|name| self.vector(name, record));
        let exp = self.spelled(k, record, MATH) == Some(math::Name::ExpF32);
        let leaf = leaf || (exp && self.exponential(record));
        let engine = engine && (leaf || (spelled.is_none() && !math));
        if engine && !leaf {
            self.extend(k, record);
        }
        let near = record
            .body
            .iter()
            .filter_map(self::access)
            .all(|it| it.offset < REACH / 2);
        self.hardware = self.guarded && near;
        let body = match self.hardware {
            true => Cow::Owned(self::unguarded(&record.body, &once)),
            false => Cow::Borrowed(&record.body[..]),
        };
        let mut calls = 0_u32;
        for instruction in body.iter().filter(|_| !engine) {
            if let Instruction::Call { .. } = instruction
                && self.native.is_none()
            {
                let at = |each: &&Hint| {
                    usize::try_from(each.record) == Ok(k) && each.call == calls
                };
                for hint in self.hints.iter().filter(at) {
                    let ordinal =
                        crate::ordinal(&ARCHITECTURES, hint.architecture);
                    let bits = hint.attributes.bits();
                    self.line(&format!(
                        "call void @{HINT}(i8 {bits}, i8 {ordinal})"
                    ));
                    self.rows.insert(format!("declare void @{HINT}(i8, i8)\n"));
                }
                calls += 1;
            }
            self.instruction(instruction)?;
        }
        if self.open {
            self.instruction(&Instruction::Trap)?;
        }
        if self.trap && self.native.is_none() {
            self.text += "trap:\n  call void @llvm.trap()\n  unreachable\n";
        }
        let mut head = String::new();
        let mut parameters = Vec::new();
        if self.native.is_some() {
            self.text += "trap:\n";
            self.open = true;
            let entry = self.field(offset_of!(Native, trap), "ptr");
            self.line(&format!("call void {entry}(ptr %env)"));
            self.end("unreachable");
            head += &self::environment();
            head += &format!("  %w = alloca [{} x i64]\n", self.words);
            parameters.push(SELF.to_string());
        }
        for slot in &self.slots {
            head += &format!("  %s{slot} = alloca i64\n");
            head += &format!("  store i64 0, ptr %s{slot}\n");
        }
        for (i, each) in record.parameters.iter().enumerate() {
            let (ty, index) = (self::name(each.ty), each.index);
            let parameter = format!("{ty} %a{i}");
            head += &match self.direct.contains(&index) {
                true => format!("  %v{index} = bitcast {parameter} to {ty}\n"),
                false => format!("  store {parameter}, ptr %s{index}\n"),
            };
            let passed = self.native.map_or(ty, |_| self::passed(each.ty));
            parameters.push(format!("{passed} %a{i}"));
        }
        // A record that enters the host or an engine keeps the stack of the
        // machine past the limit for them, and every other frame past the
        // limit faults in the guard pages below it.
        let hosted = record.body.iter().any(|each| {
            matches!(
                each,
                Instruction::Host { .. } | Instruction::MemoryGrow { .. }
            )
        });
        if self.native.is_some() && !leaf && (engine || hosted) {
            let limit = offset_of!(Native, limit);
            head += "  %sp = call ptr @llvm.stacksave.p0()\n";
            head +=
                &format!("  %lp = getelementptr i8, ptr %env, i64 {limit}\n");
            head += "  %l = load ptr, ptr %lp, !invariant.load !0\n";
            head += "  %low = icmp ult ptr %sp, %l\n";
            head += "  br i1 %low, label %trap, label %go\ngo:\n";
        }
        let parameters = parameters.join(", ");
        let results = match self.native {
            Some(_) => self::answers(&record.results),
            None => self::returns(record.results.iter().copied()),
        };
        let identity = record.extension.as_ref().map(|each| {
            let Extension { namespace, name } = each;
            format!(" \"{NAMESPACE}\"=\"{namespace}\" \"{NAME}\"=\"{name}\"")
        });
        let linkage = match (self.native, &identity) {
            (Some(_), _) if self.internal => "internal swiftcc ",
            (Some(_), _) => "hidden swiftcc ",
            (None, Some(_)) => "weak ",
            (None, None) => "",
        };
        let identity = identity.filter(|_| self.native.is_none());
        let identity = identity.unwrap_or_default();
        let group = u8::from(leaf || math);
        let define = format!(
            "define {linkage}{results} @r{k}({parameters}) #{group}{identity} \
             {{\n"
        );
        Ok(define + &head + &self.text + "}\n")
    }

    /// Writes the body of the record of ordinal `k` as the call of the engine
    /// of its extension function.
    fn extend(&mut self, k: usize, record: &Record) {
        self.words = record.parameters.len().max(record.results.len());
        self.put(&record.parameters);
        let entry = self.field(offset_of!(Native, extend), "ptr");
        let status =
            self.temp(&format!("call i32 {entry}(ptr %env, ptr %w, i32 {k})"));
        self.check(&status);
        let mut parts = Vec::new();
        for (i, &ty) in record.results.iter().enumerate() {
            let at = self.temp(&format!("getelementptr i64, ptr %w, i64 {i}"));
            let bits = self.temp(&format!("load i64, ptr {at}"));
            let value = self.unword(ty, &bits);
            parts.push(format!("{} {value}", self::name(ty)));
        }
        let ty = self::returns(record.results.iter().copied());
        self.answer(&ty, &parts);
    }

    /// Answers the function of the set of `namespace`, as `N` names it, the
    /// record of ordinal `k` holds, where the machine accelerates it in the
    /// native spelling.
    fn spelled<N: FromStr>(
        &self,
        k: usize,
        record: &Record,
        namespace: &str,
    ) -> Option<N> {
        let native = self.native?;
        let extension = record.extension.as_ref()?;
        let accelerated = native.extensions.get(k) == Some(&true);
        let set = extension.namespace == namespace;
        extension.name.parse().ok().filter(|_| accelerated && set)
    }

    /// Answers whether the record of ordinal `k` holds a function of the math
    /// set the machine accelerates, which the native spelling writes as the
    /// code of its body for the processor, joining every caller.
    fn math(&self, k: usize, record: &Record) -> bool {
        let native = self.native.and_then(|it| it.extensions.get(k).copied());
        let extension = record.extension.as_ref();
        let set = extension.is_some_and(|it| it.namespace == MATH);
        native == Some(true) && set
    }

    /// Writes the body of the record of the function `name` of the memory
    /// set as vector code over linear memory, and answers whether the
    /// parameters and the results of the record fit the function, whose
    /// record otherwise runs its body. A region
    /// past the end of linear memory traps, a copy or a fill calls the
    /// intrinsic of LLVM, and a comparison or a search reads runs of `LANES`
    /// bytes as vectors, the last run over bytes before it where the region
    /// spans more than one run, and a shorter region in one run inside
    /// linear memory or byte by byte; a search of a substring of four bytes
    /// or more compares each candidate over its first and last words of four
    /// bytes, then in words of four bytes between them, the last word over
    /// bytes before it.
    fn memory(&mut self, name: memory::Name, record: &Record) -> bool {
        use memory::Name;
        let (p, results) = (&record.parameters[..], &record.results[..]);
        if name.shape() != (p.len(), results.len()) {
            return false;
        }
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let text = match name {
            Name::Copy | Name::CopyWithin | Name::Fill => {
                let (to, n) = (self.wide(p[0]), self.wide(p[2]));
                let to = self.inside(&to, &n, &bytes);
                let call = match name {
                    Name::Fill => {
                        let value = self.narrow(p[1], "i8");
                        format!("memset.p0.i64(ptr {to}, i8 {value}")
                    }
                    _ => {
                        let from = self.wide(p[1]);
                        let from = self.inside(&from, &n, &bytes);
                        let copy = ["memmove", "memcpy"]
                            [usize::from(name == Name::Copy)];
                        format!("{copy}.p0.p0.i64(ptr {to}, ptr {from}")
                    }
                };
                format!(
                    "  call void @llvm.{call}, i64 {n}, i1 false)\n  ret void\n"
                )
            }
            Name::Compare => self.comparison(p, &bytes),
            Name::FindSubstring => self.substring(p, &bytes, results),
            Name::Find
            | Name::FindLast
            | Name::FindTwo
            | Name::FindLastTwo
            | Name::FindThree
            | Name::FindLastThree => {
                let last = matches!(
                    name,
                    Name::FindLast | Name::FindLastTwo | Name::FindLastThree
                );
                self.find(last, p, &bytes, results)
            }
        };
        self.text += &text;
        self.open = false;
        true
    }

    /// Writes the body of the record of the function `name` of the vector
    /// set as one operation of LLVM over the vectors of its lanes, and
    /// answers whether the record takes the lanes of each vector as its
    /// parameters and answers the lanes of one vector, whose record otherwise
    /// runs its body.
    fn vector(&mut self, name: vector::Name, record: &Record) -> bool {
        let (p, results) = (&record.parameters[..], &record.results[..]);
        let (Some((op, arity)), Some(&ty)) =
            (self::lanewise(name), results.first())
        else {
            return false;
        };
        let lanes = results.len();
        if lanes < 2 || p.len() != arity * lanes {
            return false;
        }
        let element = match ty.float() {
            true => self::name(ty).to_string(),
            false => format!("i{}", 128 / lanes),
        };
        let v = format!("<{lanes} x {element}>");
        let mut operands = Vec::new();
        for chunk in p.chunks(lanes) {
            let mut vector = "poison".to_string();
            for (i, &each) in chunk.iter().enumerate() {
                let value = self.narrow(each, &element);
                let insert =
                    format!("{v} {vector}, {element} {value}, i64 {i}");
                vector = self.temp(&format!("insertelement {insert}"));
            }
            operands.push(vector);
        }
        let answer = match op.strip_prefix('@') {
            Some(intrinsic) => {
                let suffix = match ty.float() {
                    true => self::suffix(ty),
                    false => element.as_str(),
                };
                let flag = if intrinsic == "abs" { ", i1 false" } else { "" };
                let values = operands.iter().map(|each| format!("{v} {each}"));
                let values = values.collect::<Vec<_>>().join(", ");
                let callee = format!("@llvm.{intrinsic}.v{lanes}{suffix}");
                self.temp(&format!("call {v} {callee}({values}{flag})"))
            }
            None => self.temp(&format!("{op} {v} {}", operands.join(", "))),
        };
        let mut parts = Vec::new();
        for i in 0..lanes {
            let lane = format!("extractelement {v} {answer}, i64 {i}");
            let lane = self.temp(&lane);
            let lane = self.widen(lane, &element, ty, false);
            parts.push(format!("{} {lane}", self::name(ty)));
        }
        self.answer(&self::returns(results.iter().copied()), &parts);
        true
    }

    /// Writes the body of the record of the binary32 exponential of the math
    /// set as code over binary64 values, and answers whether the record takes
    /// one binary32 value and answers one, whose record otherwise runs its
    /// body: `x · log2(e)` splits into its nearest whole number `n` and the
    /// rest `r`, the series of `2^r` sums in the order of Estrin, its last two
    /// terms scaled by `2^n` through the bits of its exponent, the sum rounds
    /// to binary32, an argument past the bounds of the set answers zero or
    /// infinity, and the answer passes through its absolute value, which
    /// tells every caller its sign bit stays clear.
    fn exponential(&mut self, record: &Record) -> bool {
        let (p, results) = (&record.parameters[..], &record.results[..]);
        if p.len() != 1 || p[0].ty != Type::F32 || results != [Type::F32] {
            return false;
        }
        let x = self.get(p[0]);
        let wide = self.temp(&format!("fpext float {x} to double"));
        let [log2, round] = EXPONENTIAL.map(|bits| format!("0x{bits:016X}"));
        let z = self.temp(&format!("fmul double {wide}, {log2}"));
        let sum = format!("double {wide}, double {log2}, double {round}");
        let whole = self.temp(&format!("call double @llvm.fmuladd.f64({sum})"));
        let n = self.temp(&format!("fsub double {whole}, {round}"));
        let mut power = self.temp(&format!("fsub double {z}, {n}"));
        let bits = self.temp(&format!("bitcast double {whole} to i64"));
        let digits = f64::MANTISSA_DIGITS - 1;
        let exponent = self.temp(&format!("shl i64 {bits}, {digits}"));
        let one = 1.0_f64.to_bits();
        let scale = self.temp(&format!("add i64 {exponent}, {one}"));
        let scale = self.temp(&format!("bitcast i64 {scale} to double"));
        let mut terms = SERIES.map(|bits| format!("0x{bits:016X}")).to_vec();
        while terms.len() > 1 {
            if terms.len() == 2 {
                terms = terms
                    .iter()
                    .map(|it| self.temp(&format!("fmul double {it}, {scale}")))
                    .collect();
            }
            terms = terms
                .chunks(2)
                .map(|pair| {
                    let (low, high) = (&pair[0], &pair[1]);
                    let sum =
                        format!("double {high}, double {power}, double {low}");
                    self.temp(&format!("call double @llvm.fmuladd.f64({sum})"))
                })
                .collect();
            power = self.temp(&format!("fmul double {power}, {power}"));
        }
        let mut y = self.temp(&format!("fptrunc double {} to float", terms[0]));
        let answers = [("olt", "0.0"), ("ogt", "0x7FF0000000000000")];
        for (bound, (order, answer)) in EXP_BOUNDS.iter().zip(answers) {
            let past = self.temp(&format!("fcmp {order} float {x}, {bound:?}"));
            let pick = format!("select i1 {past}, float {answer}, float {y}");
            y = self.temp(&pick);
        }
        let y = self.temp(&format!("call float @llvm.fabs.f32(float {y})"));
        self.answer("float", &[format!("float {y}")]);
        true
    }

    /// Answers the vector code of the comparison of the regions of the
    /// addresses of `p[0]` and `p[1]` and the count of bytes of `p[2]`.
    fn comparison(&mut self, p: &[Register], bytes: &str) -> String {
        let (a, b, n) = (self.wide(p[0]), self.wide(p[1]), self.wide(p[2]));
        let (pa, pb) = (self.read(&a, &n, bytes), self.read(&b, &n, bytes));
        let v = format!("<{LANES} x i8>");
        let mask = format!("<{LANES} x i1>");
        format!(
            "  br label %qsize\nqsize:\n  %qbig = icmp uge i64 {n}, {LANES}\n  \
             br i1 %qbig, label %qloop, label %qsmall\nqsmall:\n  \
             %qea = add i64 {a}, {LANES}\n  %qeb = add i64 {b}, {LANES}\n  \
             %qra = icmp ule i64 %qea, {bytes}\n  \
             %qrb = icmp ule i64 %qeb, {bytes}\n  \
             %qroom = and i1 %qra, %qrb\n  \
             br i1 %qroom, label %qshort, label %qbyte\nqshort:\n  \
             %qsx = load {v}, ptr {pa}, align 1, !tbaa !5\n  \
             %qsy = load {v}, ptr {pb}, align 1, !tbaa !5\n  \
             %qsd = icmp ne {v} %qsx, %qsy\n  \
             %qsm0 = bitcast {mask} %qsd to i32\n  \
             %qn32 = trunc i64 {n} to i32\n  %qlow0 = shl i32 1, %qn32\n  \
             %qlow = sub i32 %qlow0, 1\n  %qsm = and i32 %qsm0, %qlow\n  \
             br label %qtest\nqloop:\n  \
             %qi = phi i64 [ 0, %qsize ], [ %qnext, %qmore ]\n  \
             %qlast = sub i64 {n}, {LANES}\n  \
             %qat = call i64 @llvm.umin.i64(i64 %qi, i64 %qlast)\n  \
             %qpx = getelementptr i8, ptr {pa}, i64 %qat\n  \
             %qpy = getelementptr i8, ptr {pb}, i64 %qat\n  \
             %qx = load {v}, ptr %qpx, align 1, !tbaa !5\n  \
             %qy = load {v}, ptr %qpy, align 1, !tbaa !5\n  \
             %qd = icmp ne {v} %qx, %qy\n  %qxm = bitcast {mask} %qd to i32\n  \
             br label %qtest\nqtest:\n  \
             %qti = phi i64 [ 0, %qshort ], [ %qi, %qloop ]\n  \
             %qta = phi i64 [ 0, %qshort ], [ %qat, %qloop ]\n  \
             %qtm = phi i32 [ %qsm, %qshort ], [ %qxm, %qloop ]\n  \
             %qhit = icmp ne i32 %qtm, 0\n  \
             br i1 %qhit, label %qmatch, label %qmore\nqmore:\n  \
             %qnext = add i64 %qti, {LANES}\n  \
             %qgo = icmp ult i64 %qnext, {n}\n  \
             br i1 %qgo, label %qloop, label %qsame\nqmatch:\n  \
             %qk0 = call i32 @llvm.cttz.i32(i32 %qtm, i1 true)\n  \
             %qk = zext i32 %qk0 to i64\n  %qpos = add i64 %qta, %qk\n  \
             br label %qdiffer\nqbyte:\n  \
             %qj = phi i64 [ 0, %qsmall ], [ %qj1, %qbody ]\n  \
             %qjend = icmp eq i64 %qj, {n}\n  \
             br i1 %qjend, label %qsame, label %qbody\nqbody:\n  \
             %qbx = getelementptr i8, ptr {pa}, i64 %qj\n  \
             %qby = getelementptr i8, ptr {pb}, i64 %qj\n  \
             %qcx = load i8, ptr %qbx, !tbaa !5\n  \
             %qcy = load i8, ptr %qby, !tbaa !5\n  %qj1 = add i64 %qj, 1\n  \
             %qne = icmp ne i8 %qcx, %qcy\n  \
             br i1 %qne, label %qdiffer, label %qbyte\nqdiffer:\n  \
             %qdp = phi i64 [ %qpos, %qmatch ], [ %qj, %qbody ]\n  \
             %qdx = getelementptr i8, ptr {pa}, i64 %qdp\n  \
             %qdy = getelementptr i8, ptr {pb}, i64 %qdp\n  \
             %qex = load i8, ptr %qdx, !tbaa !5\n  \
             %qey = load i8, ptr %qdy, !tbaa !5\n  \
             %qwx = zext i8 %qex to i32\n  %qwy = zext i8 %qey to i32\n  \
             %qdiff = sub i32 %qwx, %qwy\n  ret i32 %qdiff\nqsame:\n  \
             ret i32 0\n"
        )
    }

    /// Answers the vector code of the search of the haystack of `p[0]` and
    /// `p[1]` for any byte of the parameters past them, the last one where
    /// `last` holds.
    fn find(
        &mut self,
        last: bool,
        p: &[Register],
        bytes: &str,
        results: &[Type],
    ) -> String {
        let (h, n) = (self.wide(p[0]), self.wide(p[1]));
        let ph = self.read(&h, &n, bytes);
        let mut text = String::new();
        for (k, &each) in p[2..].iter().enumerate() {
            let byte = self.narrow(each, "i8");
            text += &self::splat(k, &byte);
        }
        let (count, high, v) =
            (p.len() - 2, LANES - 1, format!("<{LANES} x i8>"));
        let (small, run) =
            (self::lanes("qsx", count), self::lanes("qx", count));
        let (at, bit) = match last {
            true => (
                format!(
                    "  %qrest = sub i64 {n}, %qi\n  \
                     %qat0 = sub i64 %qrest, {LANES}\n  \
                     %qat = call i64 @llvm.smax.i64(i64 %qat0, i64 0)\n"
                ),
                format!(
                    "  %qz = call i32 @llvm.ctlz.i32(i32 %qtm, i1 true)\n  \
                     %qk0 = sub i32 {high}, %qz\n"
                ),
            ),
            false => (
                format!(
                    "  %qlast = sub i64 {n}, {LANES}\n  \
                     %qat = call i64 @llvm.umin.i64(i64 %qi, i64 %qlast)\n"
                ),
                "  %qk0 = call i32 @llvm.cttz.i32(i32 %qtm, i1 true)\n".into(),
            ),
        };
        text += &format!(
            "  %qempty = icmp eq i64 {n}, 0\n  \
             br i1 %qempty, label %qnone, label %qsize\nqsize:\n  \
             %qbig = icmp uge i64 {n}, {LANES}\n  \
             br i1 %qbig, label %qloop, label %qsmall\nqsmall:\n  \
             %qe = add i64 {h}, {LANES}\n  \
             %qroom = icmp ule i64 %qe, {bytes}\n  \
             %qback = sub i64 {n}, {LANES}\n  \
             %qoff = select i1 %qroom, i64 0, i64 %qback\n  \
             %qsp = getelementptr i8, ptr {ph}, i64 %qoff\n  \
             %qsx = load {v}, ptr %qsp, align 1, !tbaa !5\n{small}  \
             %qn32 = trunc i64 {n} to i32\n  %qd0 = sub i32 {LANES}, %qn32\n  \
             %qd = select i1 %qroom, i32 0, i32 %qd0\n  \
             %qsm1 = lshr i32 %qsxm, %qd\n  %qlow0 = shl i32 1, %qn32\n  \
             %qlow = sub i32 %qlow0, 1\n  %qsm = and i32 %qsm1, %qlow\n  \
             br label %qtest\nqloop:\n  \
             %qi = phi i64 [ 0, %qsize ], [ %qnext, %qmore ]\n{at}  \
             %qp = getelementptr i8, ptr {ph}, i64 %qat\n  \
             %qx = load {v}, ptr %qp, align 1, !tbaa !5\n{run}  \
             br label %qtest\nqtest:\n  \
             %qti = phi i64 [ 0, %qsmall ], [ %qi, %qloop ]\n  \
             %qta = phi i64 [ 0, %qsmall ], [ %qat, %qloop ]\n  \
             %qtm = phi i32 [ %qsm, %qsmall ], [ %qxm, %qloop ]\n  \
             %qhit = icmp ne i32 %qtm, 0\n  \
             br i1 %qhit, label %qmatch, label %qmore\nqmore:\n  \
             %qnext = add i64 %qti, {LANES}\n  \
             %qgo = icmp ult i64 %qnext, {n}\n  \
             br i1 %qgo, label %qloop, label %qnone\nqmatch:\n{bit}  \
             %qk = zext i32 %qk0 to i64\n  %qpos = add i64 %qta, %qk\n  \
             br label %qfound\n"
        );
        text + &self::option("qfound", results, 1, "%qpos")
            + &self::option("qnone", results, 0, "0")
    }

    /// Answers the vector code of the search of the haystack of `p[0]` and
    /// `p[1]` for the needle of `p[2]` and `p[3]`: the runs of positions
    /// whose first and last bytes match the needle, each one compared byte by
    /// byte between them, or over its first and last words of four bytes,
    /// then over the words between them.
    fn substring(
        &mut self,
        p: &[Register],
        bytes: &str,
        results: &[Type],
    ) -> String {
        let (h, n) = (self.wide(p[0]), self.wide(p[1]));
        let (g, m) = (self.wide(p[2]), self.wide(p[3]));
        let (ph, pg) = (self.read(&h, &n, bytes), self.read(&g, &m, bytes));
        let (first, end) = (self::splat(0, "%qf"), self::splat(1, "%qlb"));
        let (v, mask) = (format!("<{LANES} x i8>"), format!("<{LANES} x i1>"));
        let text = format!(
            "  %qmz = icmp eq i64 {m}, 0\n  \
             br i1 %qmz, label %qzero, label %qlen\nqlen:\n  \
             %qlong = icmp ugt i64 {m}, {n}\n  \
             br i1 %qlong, label %qnone, label %qpre\nqpre:\n  \
             %qw0 = sub i64 {n}, {m}\n  %qw = add i64 %qw0, 1\n  \
             %ql = sub i64 {m}, 1\n  %qw4 = sub i64 {m}, 4\n  \
             %qf = load i8, ptr {pg}, !tbaa !5\n  \
             %qgl = getelementptr i8, ptr {pg}, i64 %ql\n  \
             %qlb = load i8, ptr %qgl, !tbaa !5\n{first}{end}  \
             %qbig = icmp uge i64 %qw, {LANES}\n  \
             br i1 %qbig, label %qloop, label %qsmall\nqsmall:\n  \
             %qj = phi i64 [ 0, %qpre ], [ %qj1, %qsstep ]\n  \
             %qsm = phi i32 [ 0, %qpre ], [ %qsm1, %qsstep ]\n  \
             %qjend = icmp eq i64 %qj, %qw\n  \
             br i1 %qjend, label %qtest, label %qsstep\nqsstep:\n  \
             %qa1 = getelementptr i8, ptr {ph}, i64 %qj\n  \
             %qc1 = load i8, ptr %qa1, !tbaa !5\n  \
             %qjl = add i64 %qj, %ql\n  \
             %qa2 = getelementptr i8, ptr {ph}, i64 %qjl\n  \
             %qc2 = load i8, ptr %qa2, !tbaa !5\n  \
             %qm1 = icmp eq i8 %qc1, %qf\n  %qm2 = icmp eq i8 %qc2, %qlb\n  \
             %qm3 = and i1 %qm1, %qm2\n  %qb = zext i1 %qm3 to i32\n  \
             %qj32 = trunc i64 %qj to i32\n  %qbit = shl i32 %qb, %qj32\n  \
             %qsm1 = or i32 %qsm, %qbit\n  %qj1 = add i64 %qj, 1\n  \
             br label %qsmall, !llvm.loop !6\nqloop:\n  \
             %qi = phi i64 [ 0, %qpre ], [ %qnext, %qmore ]\n  \
             %qlast = sub i64 %qw, {LANES}\n  \
             %qat = call i64 @llvm.umin.i64(i64 %qi, i64 %qlast)\n  \
             %qp = getelementptr i8, ptr {ph}, i64 %qat\n  \
             %qx = load {v}, ptr %qp, align 1, !tbaa !5\n  \
             %qatl = add i64 %qat, %ql\n  \
             %qpl = getelementptr i8, ptr {ph}, i64 %qatl\n  \
             %qy = load {v}, ptr %qpl, align 1, !tbaa !5\n  \
             %qe0 = icmp eq {v} %qx, %qv0\n  %qe1 = icmp eq {v} %qy, %qv1\n  \
             %qe = and {mask} %qe0, %qe1\n  %qxm = bitcast {mask} %qe to i32\n  \
             br label %qtest\nqtest:\n  \
             %qti = phi i64 [ 0, %qsmall ], [ %qi, %qloop ]\n  \
             %qta = phi i64 [ 0, %qsmall ], [ %qat, %qloop ]\n  \
             %qtm = phi i32 [ %qsm, %qsmall ], [ %qxm, %qloop ]\n  \
             %qhit = icmp ne i32 %qtm, 0\n  \
             br i1 %qhit, label %qcand, label %qmore\nqcand:\n  \
             %qcm = phi i32 [ %qtm, %qtest ], [ %qcm1, %qreject ]\n  \
             %qk0 = call i32 @llvm.cttz.i32(i32 %qcm, i1 true)\n  \
             %qk = zext i32 %qk0 to i64\n  %qpos = add i64 %qta, %qk\n  \
             %qph = getelementptr i8, ptr {ph}, i64 %qpos\n  \
             %qnarrow = icmp ult i64 {m}, 4\n  \
             br i1 %qnarrow, label %qcheck, label %qends\nqends:\n  \
             %qha = load i32, ptr %qph, align 1, !tbaa !5\n  \
             %qga = load i32, ptr {pg}, align 1, !tbaa !5\n  \
             %qhl = getelementptr i8, ptr %qph, i64 %qw4\n  \
             %qgw = getelementptr i8, ptr {pg}, i64 %qw4\n  \
             %qhb = load i32, ptr %qhl, align 1, !tbaa !5\n  \
             %qgb = load i32, ptr %qgw, align 1, !tbaa !5\n  \
             %qda = xor i32 %qha, %qga\n  %qdb = xor i32 %qhb, %qgb\n  \
             %qdab = or i32 %qda, %qdb\n  %qsame = icmp eq i32 %qdab, 0\n  \
             %qfew = icmp ule i64 {m}, 8\n  \
             br i1 %qsame, label %qmid, label %qreject\nqmid:\n  \
             br i1 %qfew, label %qfound, label %qword\nqword:\n  \
             %qwo = phi i64 [ 4, %qmid ], [ %qwo1, %qwnext ]\n  \
             %qwat = call i64 @llvm.umin.i64(i64 %qwo, i64 %qw4)\n  \
             %qwh = getelementptr i8, ptr %qph, i64 %qwat\n  \
             %qwg = getelementptr i8, ptr {pg}, i64 %qwat\n  \
             %qwx = load i32, ptr %qwh, align 1, !tbaa !5\n  \
             %qwy = load i32, ptr %qwg, align 1, !tbaa !5\n  \
             %qweq = icmp eq i32 %qwx, %qwy\n  \
             br i1 %qweq, label %qwnext, label %qreject\nqwnext:\n  \
             %qwo1 = add i64 %qwo, 4\n  %qwend = icmp eq i64 %qwat, %qw4\n  \
             br i1 %qwend, label %qfound, label %qword\nqcheck:\n  \
             %qo = phi i64 [ 1, %qcand ], [ %qo1, %qbyte ]\n  \
             %qod = icmp uge i64 %qo, %ql\n  \
             br i1 %qod, label %qfound, label %qbyte\nqbyte:\n  \
             %qbh = getelementptr i8, ptr %qph, i64 %qo\n  \
             %qbg = getelementptr i8, ptr {pg}, i64 %qo\n  \
             %qch = load i8, ptr %qbh, !tbaa !5\n  \
             %qcg = load i8, ptr %qbg, !tbaa !5\n  %qo1 = add i64 %qo, 1\n  \
             %qeq = icmp eq i8 %qch, %qcg\n  \
             br i1 %qeq, label %qcheck, label %qreject\nqreject:\n  \
             %qcm0 = sub i32 %qcm, 1\n  %qcm1 = and i32 %qcm, %qcm0\n  \
             %qrest = icmp ne i32 %qcm1, 0\n  \
             br i1 %qrest, label %qcand, label %qmore\nqmore:\n  \
             %qnext = add i64 %qti, {LANES}\n  \
             %qgo = icmp ult i64 %qnext, %qw\n  \
             br i1 %qgo, label %qloop, label %qnone\n"
        );
        text + &self::option("qfound", results, 1, "%qpos")
            + &self::option("qzero", results, 1, "0")
            + &self::option("qnone", results, 0, "0")
    }

    /// Branches to the trap where the `n` bytes from the word `at` on pass
    /// the `bytes` of linear memory, and answers the pointer to the first.
    fn inside(&mut self, at: &str, n: &str, bytes: &str) -> String {
        let room = self.temp(&format!("sub i64 {bytes}, {at}"));
        let past = self.temp(&format!("icmp ugt i64 {at}, {bytes}"));
        let over = self.temp(&format!("icmp ugt i64 {n}, {room}"));
        let outside = self.temp(&format!("or i1 {past}, {over}"));
        self.guard(&outside);
        self.temp(&format!("getelementptr i8, ptr %m, i64 {at}"))
    }

    /// Answers the pointer to the first of the `n` bytes from the word `at`
    /// on that vector code reads, whose reads past the end of linear memory
    /// the hardware of the machine traps inside the reach it guards, and
    /// otherwise branches to the trap where they pass the `bytes` of linear
    /// memory.
    fn read(&mut self, at: &str, n: &str, bytes: &str) -> String {
        if !self.guarded {
            return self.inside(at, n, bytes);
        }
        self.bound(at, n);
        self.temp(&format!("getelementptr i8, ptr %m, i64 {at}"))
    }

    /// Answers the pointer to the bits of `global` in the native spelling,
    /// which lie right below the [`Native`] words in the order of the globals.
    fn global(&mut self, global: u32) -> String {
        let k = usize::try_from(global).unwrap_or(usize::MAX);
        let below = 8 * self.globals.saturating_sub(k);
        self.temp(&format!("getelementptr i8, ptr %env, i64 -{below}"))
    }

    /// Answers the word of 64 bits `register` holds.
    fn wide(&mut self, register: Register) -> String {
        let value = self.get(register);
        self.word(register.ty, &value)
    }

    /// Answers the function `@e<k>`, which enters the record of ordinal `k`
    /// over the passed words.
    fn entry(&mut self, k: usize, record: &Record) -> String {
        (self.text, self.count, self.open) = (self::environment(), 0, true);
        let words = self.field(offset_of!(Native, words), "ptr");
        let mut values = vec![SELF.to_string()];
        for (i, each) in record.parameters.iter().enumerate() {
            let at =
                self.temp(&format!("getelementptr i64, ptr {words}, i64 {i}"));
            let bits = self.temp(&format!("load i64, ptr {at}"));
            let value = self.unword(each.ty, &bits);
            values.push(format!("{} {value}", self::passed(each.ty)));
        }
        let ty = self::answers(&record.results);
        let call = format!("call swiftcc {ty} @r{k}({})", values.join(", "));
        if record.results.is_empty() {
            self.line(&call);
        }
        let answer = record.results.first().map(|_| self.temp(&call));
        for (i, &each) in record.results.iter().enumerate() {
            let mut value = answer.clone().unwrap_or_default();
            if record.results.len() > 1 {
                value = self.temp(&format!("extractvalue {ty} {value}, {i}"));
            }
            let bits = self.word(each, &value);
            let at =
                self.temp(&format!("getelementptr i64, ptr {words}, i64 {i}"));
            self.line(&format!("store i64 {bits}, ptr {at}"));
        }
        self.end("ret i32 0");
        let head = format!("define hidden swiftcc i32 @e{k}({SELF}) #0");
        format!("{head} {{\n{}}}\n", self.text)
    }

    /// Writes `instruction` in the native spelling where it reaches the
    /// [`Native`] words or the code table, and answers whether it does.
    fn natively(&mut self, instruction: &Instruction) -> bool {
        match *instruction {
            Instruction::Host {
                import,
                ref arguments,
                ref results,
            } => {
                self.words = self.words.max(arguments.len()).max(results.len());
                self.put(arguments);
                let entry = self.field(offset_of!(Native, host), "ptr");
                let call = format!("call i32 {entry}(ptr %env, i32 {import}");
                let status = self.temp(&format!("{call}, ptr %w)"));
                self.check(&status);
                for (i, &to) in results.iter().enumerate() {
                    let at = self
                        .temp(&format!("getelementptr i64, ptr %w, i64 {i}"));
                    let bits = self.temp(&format!("load i64, ptr {at}"));
                    let value = self.unword(to.ty, &bits);
                    self.set(to, &value);
                }
            }
            Instruction::GlobalGet { to, global } => {
                let at = self.global(global);
                let ty = self::name(to.ty);
                let value =
                    self.temp(&format!("load {ty}, ptr {at}, !tbaa !3"));
                self.set(to, &value);
            }
            Instruction::GlobalSet { global, from } => {
                let value = self.values(&[from]).join("");
                let at = self.global(global);
                self.line(&format!("store {value}, ptr {at}, !tbaa !3"));
            }
            Instruction::MemorySize { to } => {
                let bytes = self.field(offset_of!(Native, bytes), "i64");
                let shift = PAGE.trailing_zeros();
                let pages = self.temp(&format!("lshr i64 {bytes}, {shift}"));
                let pages = self.unword(to.ty, &pages);
                self.set(to, &pages);
            }
            Instruction::MemoryGrow { to, pages } => {
                let value = self.get(pages);
                let word = self.word(pages.ty, &value);
                let entry = self.field(offset_of!(Native, grow), "ptr");
                let call = format!("call i64 {entry}(ptr %env, i64 {word})");
                let before = self.temp(&call);
                let before = self.unword(to.ty, &before);
                self.set(to, &before);
            }
            Instruction::CallIndirect {
                callee,
                ref arguments,
                ref results,
            } => {
                let (ty, value) = (self::name(callee.ty), self.get(callee));
                let count = self.records;
                let past =
                    self.temp(&format!("icmp uge {ty} {value}, {count}"));
                self.guard(&past);
                let index = self.word(callee.ty, &value);
                let at = format!("getelementptr ptr, ptr @table, i64 {index}");
                let at = self.temp(&at);
                let pointer = self.temp(&format!("load ptr, ptr {at}"));
                self.call(&pointer, arguments, results);
            }
            Instruction::Trap => self.end("br label %trap"),
            _ => return false,
        }
        true
    }

    /// Writes one instruction.
    fn instruction(&mut self, instruction: &Instruction) -> Result<()> {
        if self.native.is_some() && self.natively(instruction) {
            return Ok(());
        }
        if let Some((name, registers, answer)) = crate::encode(instruction) {
            self.row(name, answer, &registers);
            return Ok(());
        }
        match *instruction {
            Instruction::Label(Label(label)) => {
                if self.open {
                    self.end(&format!("br label %L{label}"));
                }
                self.text += &format!("L{label}:\n");
                self.open = true;
            }
            Instruction::Jump(to) => self.end(&format!("br label %L{}", to.0)),
            Instruction::Branch { condition, to } => {
                let condition = self.truth(condition);
                self.fork(&condition, &format!("L{}", to.0));
            }
            Instruction::Switch {
                index,
                ref targets,
                default,
            } => {
                let value = self.values(&[index]).join("");
                let ty = self::name(index.ty);
                let mut line =
                    format!("switch {value}, label %L{} [", default.0);
                for (k, to) in targets.iter().enumerate() {
                    line += &format!(" {ty} {k}, label %L{}", to.0);
                }
                self.end(&(line + " ]"));
            }
            Instruction::Call {
                record,
                ref arguments,
                ref results,
            } => {
                self.call(&format!("@r{record}"), arguments, results);
            }
            Instruction::CallIndirect {
                callee,
                ref arguments,
                ref results,
            } => {
                let (ty, value) = (self::name(callee.ty), self.get(callee));
                let place = self.temp(&format!("add {ty} {value}, 1"));
                let pointer =
                    self.temp(&format!("inttoptr {ty} {place} to ptr"));
                self.call(&pointer, arguments, results);
            }
            Instruction::Host {
                import,
                ref arguments,
                ref results,
            } => {
                let imports = self.imports;
                let index = usize::try_from(import).ok();
                let Some(target) = index.and_then(|k| imports.get(k)) else {
                    bail!(
                        InvalidInput,
                        "import {import} lies outside the program"
                    )
                };
                self.call(&format!("@\"{}\"", target.name), arguments, results);
            }
            Instruction::Return(ref values) => self.ret(values),
            Instruction::Trap => {
                self.line("call void @llvm.trap()");
                self.end("unreachable");
            }
            Instruction::Const { to, value } => {
                self.set(to, &self::constant(value));
            }
            Instruction::Move { to, from } => {
                let value = self.get(from);
                self.set(to, &value);
            }
            Instruction::Select {
                to,
                condition,
                then,
                otherwise,
            } => {
                let condition = self.truth(condition);
                let values = self.values(&[then, otherwise]).join(", ");
                let value =
                    self.temp(&format!("select i1 {condition}, {values}"));
                self.set(to, &value);
            }
            Instruction::Unary { op, to, from } => {
                let value = self.unary(op, from)?;
                self.set(to, &value);
            }
            Instruction::Binary { op, to, a, b } => {
                let value = self.binary(op, a, b)?;
                self.set(to, &value);
            }
            Instruction::Compare { op, to, a, b } => {
                let flag = self.compare(op, a, b)?;
                let ty = self::name(to.ty);
                let value = self.temp(&format!("zext i1 {flag} to {ty}"));
                self.set(to, &value);
            }
            Instruction::Convert { op, to, from } => {
                let value = self.convert(op, to.ty, from);
                self.set(to, &value);
            }
            Instruction::Load { to, access, signed } => {
                let (pointer, memory) = self.pointer(to.ty, access);
                let (atomic, order, align) = self::order(access);
                let load = format!("load {atomic}{memory}, ptr {pointer}");
                let tag = self.tag();
                let value =
                    self.temp(&format!("{load}{order}, align {align}{tag}"));
                let value = self.widen(value, &memory, to.ty, signed);
                self.set(to, &value);
            }
            Instruction::Store { from, access } => {
                let (pointer, memory) = self.pointer(from.ty, access);
                let (atomic, order, align) = self::order(access);
                let value = self.narrow(from, &memory);
                let store = format!("store {atomic}{memory} {value}");
                let tag = self.tag();
                self.line(&format!(
                    "{store}, ptr {pointer}{order}, align {align}{tag}"
                ));
            }
            Instruction::Atomic {
                op,
                to,
                access,
                value,
            } => {
                let (pointer, memory) = self.pointer(to.ty, access);
                let value = self.narrow(value, &memory);
                let op = match op {
                    Atomic::Add => "add",
                    Atomic::Sub => "sub",
                    Atomic::And => "and",
                    Atomic::Or => "or",
                    Atomic::Xor => "xor",
                    Atomic::Swap => "xchg",
                };
                let align = access.bytes.count();
                let rmw =
                    format!("atomicrmw {op} ptr {pointer}, {memory} {value}");
                let value = self.temp(&format!("{rmw} seq_cst, align {align}"));
                let value = self.widen(value, &memory, to.ty, false);
                self.set(to, &value);
            }
            Instruction::Exchange {
                to,
                access,
                expected,
                replacement,
            } => {
                let (pointer, memory) = self.pointer(to.ty, access);
                let expected = self.narrow(expected, &memory);
                let replacement = self.narrow(replacement, &memory);
                let align = access.bytes.count();
                let values =
                    format!("{memory} {expected}, {memory} {replacement}");
                let pair = format!("cmpxchg ptr {pointer}, {values} seq_cst");
                let pair = self.temp(&format!("{pair} seq_cst, align {align}"));
                let pair = format!("{{ {memory}, i1 }} {pair}, 0");
                let value = self.temp(&format!("extractvalue {pair}"));
                let value = self.widen(value, &memory, to.ty, false);
                self.set(to, &value);
            }
            Instruction::Fence => self.line("fence seq_cst"),
            Instruction::GlobalGet { to, global } => {
                let ty = self::name(to.ty);
                let global = format!("ptr addrspace({GLOBALS}) @g{global}");
                let value = self.temp(&format!("load {ty}, {global}"));
                self.set(to, &value);
            }
            Instruction::GlobalSet { global, from } => {
                let value = self.values(&[from]).join("");
                let global = format!("ptr addrspace({GLOBALS}) @g{global}");
                self.line(&format!("store {value}, {global}"));
            }
            Instruction::MemoryCopy { to, from, length } => {
                self.region(to, length);
                self.region(from, length);
                let (to, from) = (self.address(to), self.address(from));
                let (ty, length) = (self::name(length.ty), self.get(length));
                let values = format!("ptr {to}, ptr {from}, {ty} {length}");
                let callee = format!("@llvm.memmove.p0.p0.{ty}");
                self.line(&format!("call void {callee}({values}, i1 false)"));
            }
            Instruction::MemoryFill { to, value, length } => {
                self.region(to, length);
                let (to, value) = (self.address(to), self.narrow(value, "i8"));
                let (ty, length) = (self::name(length.ty), self.get(length));
                let values = format!("ptr {to}, i8 {value}, {ty} {length}");
                let callee = format!("@llvm.memset.p0.{ty}");
                self.line(&format!("call void {callee}({values}, i1 false)"));
            }
            _ => bail!(
                Unsupported,
                "{instruction:?} lies outside the LLVM spelling"
            ),
        }
        Ok(())
    }

    /// Writes the return of `values`, more than one in a structure.
    fn ret(&mut self, values: &[Register]) {
        let ty = self::returns(values.iter().map(|each| each.ty));
        let parts = self.values(values);
        self.answer(&ty, &parts);
    }

    /// Writes the return of `parts`, each value after its type, as `ty`.
    fn answer(&mut self, ty: &str, parts: &[String]) {
        let value = match parts[..] {
            [] => ty.to_string(),
            [ref one] => one.clone(),
            _ => {
                let mut value = "poison".to_string();
                for (k, part) in parts.iter().enumerate() {
                    let insert = format!("{ty} {value}, {part}, {k}");
                    value = self.temp(&format!("insertvalue {insert}"));
                }
                format!("{ty} {value}")
            }
        };
        self.end(&format!("ret {value}"));
    }

    /// Answers the value of `op` over `from`.
    fn unary(&mut self, op: Unary, from: Register) -> Result<String> {
        let ty = self::name(from.ty);
        let name = match (op, from.ty.float()) {
            (Unary::Clz, false) => "ctlz",
            (Unary::Ctz, false) => "cttz",
            (Unary::Popcnt, false) => "ctpop",
            (Unary::Abs, true) => "fabs",
            (Unary::Ceil, true) => "ceil",
            (Unary::Floor, true) => "floor",
            (Unary::Nearest, true) => "roundeven",
            (Unary::Sqrt, true) => "sqrt",
            (Unary::Trunc, true) => "trunc",
            (Unary::Neg, true) => "fneg",
            (Unary::Eqz, false) => "icmp eq",
            (Unary::Extend8S, false) => "i8",
            (Unary::Extend16S, false) => "i16",
            (Unary::Extend32S, false) => "i32",
            _ => bail!(
                Unsupported,
                "{op:?} of {:?} lies outside PolyASM IR",
                from.ty
            ),
        };
        if from.ty.float() && op != Unary::Neg || op == Unary::Popcnt {
            return Ok(self.intrinsic(name, from.ty, &[from]));
        }
        let value = self.get(from);
        Ok(match op {
            Unary::Neg => self.temp(&format!("fneg {ty} {value}")),
            Unary::Eqz => {
                let flag = self.temp(&format!("icmp eq {ty} {value}, 0"));
                self.temp(&format!("zext i1 {flag} to i32"))
            }
            Unary::Clz | Unary::Ctz => {
                let values = format!("{ty} {value}, i1 false");
                self.temp(&format!("call {ty} @llvm.{name}.{ty}({values})"))
            }
            _ => {
                let low = self.temp(&format!("trunc {ty} {value} to {name}"));
                self.temp(&format!("sext {name} {low} to {ty}"))
            }
        })
    }

    /// Answers the value of `op` over `a` and `b`, a division by zero and a
    /// signed quotient past its type branching to the trap.
    fn binary(
        &mut self,
        op: Binary,
        a: Register,
        b: Register,
    ) -> Result<String> {
        let name = match (op, a.ty.float()) {
            (Binary::Add, false) => "add",
            (Binary::Sub, false) => "sub",
            (Binary::Mul, false) => "mul",
            (Binary::DivS, false) => "sdiv",
            (Binary::DivU, false) => "udiv",
            (Binary::RemS, false) => "srem",
            (Binary::RemU, false) => "urem",
            (Binary::And, false) => "and",
            (Binary::Or, false) => "or",
            (Binary::Xor, false) => "xor",
            (Binary::Shl, false) => "shl",
            (Binary::ShrS, false) => "ashr",
            (Binary::ShrU, false) => "lshr",
            (Binary::Rotl, false) => "fshl",
            (Binary::Rotr, false) => "fshr",
            (Binary::Add, true) => "fadd",
            (Binary::Sub, true) => "fsub",
            (Binary::Mul, true) => "fmul",
            (Binary::Div, true) => "fdiv",
            (Binary::Min, true) => "minimum",
            (Binary::Max, true) => "maximum",
            (Binary::Copysign, true) => "copysign",
            _ => bail!(
                Unsupported,
                "{op:?} of {:?} lies outside PolyASM IR",
                a.ty
            ),
        };
        if matches!(op, Binary::Rotl | Binary::Rotr) {
            return Ok(self.intrinsic(name, a.ty, &[a, a, b]));
        }
        if matches!(op, Binary::Copysign | Binary::Max | Binary::Min) {
            return Ok(self.intrinsic(name, a.ty, &[a, b]));
        }
        let (ty, bits) = (self::name(a.ty), width(a.ty));
        let (x, mut y) = (self.get(a), self.get(b));
        if matches!(op, Binary::Shl | Binary::ShrS | Binary::ShrU) {
            y = self.temp(&format!("and {ty} {y}, {}", bits - 1));
        }
        if matches!(
            op,
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU
        ) {
            let zero = self.temp(&format!("icmp eq {ty} {y}, 0"));
            self.guard(&zero);
            let minus = self.temp(&format!("icmp eq {ty} {y}, -1"));
            if op == Binary::DivS {
                let low = self::signed(1 << (bits - 1), bits);
                let least = self.temp(&format!("icmp eq {ty} {x}, {low}"));
                let past = self.temp(&format!("and i1 {least}, {minus}"));
                self.guard(&past);
            }
            if op == Binary::RemS {
                let one = format!("{ty} 1, {ty} {y}");
                y = self.temp(&format!("select i1 {minus}, {one}"));
            }
        }
        Ok(self.temp(&format!("{name} {ty} {x}, {y}")))
    }

    /// Answers the flag of the comparison `op` of `a` and `b`.
    fn compare(
        &mut self,
        op: Compare,
        a: Register,
        b: Register,
    ) -> Result<String> {
        let predicate = match (op, a.ty.float()) {
            (Compare::Eq, false) => "icmp eq",
            (Compare::Ne, false) => "icmp ne",
            (Compare::LtS, false) => "icmp slt",
            (Compare::LtU, false) => "icmp ult",
            (Compare::GtS, false) => "icmp sgt",
            (Compare::GtU, false) => "icmp ugt",
            (Compare::LeS, false) => "icmp sle",
            (Compare::LeU, false) => "icmp ule",
            (Compare::GeS, false) => "icmp sge",
            (Compare::GeU, false) => "icmp uge",
            (Compare::Eq, true) => "fcmp oeq",
            (Compare::Ne, true) => "fcmp une",
            (Compare::Lt, true) => "fcmp olt",
            (Compare::Gt, true) => "fcmp ogt",
            (Compare::Le, true) => "fcmp ole",
            (Compare::Ge, true) => "fcmp oge",
            _ => bail!(
                Unsupported,
                "{op:?} of {:?} lies outside PolyASM IR",
                a.ty
            ),
        };
        let (ty, x, y) = (self::name(a.ty), self.get(a), self.get(b));
        Ok(self.temp(&format!("{predicate} {ty} {x}, {y}")))
    }

    /// Answers the value of `op` over `from` at `to`, a trapping truncation
    /// branching to the trap where its value lies past `to`.
    fn convert(&mut self, op: Convert, to: Type, from: Register) -> String {
        let (target, source) = (self::name(to), self::name(from.ty));
        let name = match op {
            Convert::Wrap => "trunc",
            Convert::ExtendS => "sext",
            Convert::ExtendU => "zext",
            Convert::TruncS | Convert::TruncSatS => "fptosi",
            Convert::TruncU | Convert::TruncSatU => "fptoui",
            Convert::FloatS => "sitofp",
            Convert::FloatU => "uitofp",
            Convert::Demote => "fptrunc",
            Convert::Promote => "fpext",
            Convert::Reinterpret => "bitcast",
        };
        if matches!(op, Convert::TruncSatS | Convert::TruncSatU)
            && self.native.is_some()
        {
            return self.saturate(op == Convert::TruncSatS, to, from);
        }
        if matches!(op, Convert::TruncSatS | Convert::TruncSatU) {
            let value = self.get(from);
            let suffix = self::suffix(from.ty);
            let callee = format!("@llvm.{name}.sat.{target}.{suffix}");
            return self
                .temp(&format!("call {target} {callee}({source} {value})"));
        }
        if matches!(op, Convert::TruncS | Convert::TruncU) {
            let signed = op == Convert::TruncS;
            let bits = width(to) - u32::from(signed);
            let low = match signed {
                true => self::power(bits, true),
                false => "0.0".to_string(),
            };
            let whole = self.intrinsic("trunc", from.ty, &[from]);
            let below = self.temp(&format!("fcmp ult {source} {whole}, {low}"));
            let value = self.get(from);
            let high = self::power(bits, false);
            let above =
                self.temp(&format!("fcmp uge {source} {value}, {high}"));
            let past = self.temp(&format!("or i1 {below}, {above}"));
            self.guard(&past);
        }
        let value = self.get(from);
        self.temp(&format!("{name} {source} {value} to {target}"))
    }

    /// Answers the integer of `to` the float `from` truncates to, saturating
    /// at the limits of `to` and zero for NaN, signed where `signed` holds, as
    /// the conversion and the selections the code generation of LLVM turns
    /// into vector code across lanes.
    fn saturate(&mut self, signed: bool, to: Type, from: Register) -> String {
        let (target, source) = (self::name(to), self::name(from.ty));
        let bits = width(to) - u32::from(signed);
        let (value, high) = (self.get(from), self::power(bits, false));
        let convert = ["fptoui", "fptosi"][usize::from(signed)];
        let whole =
            self.temp(&format!("{convert} {source} {value} to {target}"));
        let above = self.temp(&format!("fcmp oge {source} {value}, {high}"));
        let most = if signed {
            (1_u64 << bits) - 1
        } else {
            u64::MAX
        };
        let most = self::signed(most, width(to));
        let select = format!("select i1 {above}, {target} {most}");
        let mut answer = self.temp(&format!("{select}, {target} {whole}"));
        let (low, order, least) = match signed {
            true => (
                self::power(bits, true),
                "ult",
                format!("-{}", 1_u64 << bits),
            ),
            false => (self::power(0, true), "ule", "0".to_string()),
        };
        let below = self.temp(&format!("fcmp {order} {source} {value}, {low}"));
        let select = format!("select i1 {below}, {target} {least}");
        answer = self.temp(&format!("{select}, {target} {answer}"));
        if signed {
            let nan = self.temp(&format!("fcmp uno {source} {value}, 0.0"));
            answer = self.temp(&format!(
                "select i1 {nan}, {target} 0, {target} {answer}"
            ));
        }
        answer
    }

    /// Answers the value of the LLVM intrinsic `name` over `registers`, at
    /// `ty`.
    fn intrinsic(
        &mut self,
        name: &str,
        ty: Type,
        registers: &[Register],
    ) -> String {
        let (result, suffix) = (self::name(ty), self::suffix(ty));
        let values = self.values(registers).join(", ");
        self.temp(&format!("call {result} @llvm.{name}.{suffix}({values})"))
    }

    /// Writes one call of `callee`, each result taken into its register.
    fn call(
        &mut self,
        callee: &str,
        arguments: &[Register],
        results: &[Register],
    ) {
        let mut values = self.values(arguments);
        let mut ty = self::returns(results.iter().map(|each| each.ty));
        let mut cc = "";
        if self.native.is_some() {
            for (value, each) in values.iter_mut().zip(arguments) {
                let bare = &value[self::name(each.ty).len()..];
                *value = format!("{}{bare}", self::passed(each.ty));
            }
            values.insert(0, SELF.to_string());
            let types = results.iter().map(|each| each.ty);
            (ty, cc) = (self::answers(&types.collect::<Vec<_>>()), "swiftcc ");
        }
        let values = values.join(", ");
        let call = format!("call {cc}{ty} {callee}({values})");
        if results.is_empty() {
            return self.line(&call);
        }
        let pair = self.temp(&call);
        if let &[to] = results {
            return self.set(to, &pair);
        }
        for (k, &to) in results.iter().enumerate() {
            let value = self.temp(&format!("extractvalue {ty} {pair}, {k}"));
            self.set(to, &value);
        }
    }

    /// Writes one call of the declaration of `row` over the `registers`, its
    /// answer taken into `answer`.
    fn row(&mut self, row: &str, answer: Register, registers: &[Register]) {
        let types: Vec<_> =
            registers.iter().map(|each| self::name(each.ty)).collect();
        let ty = self::name(answer.ty);
        let callee = format!("@\"polyasm.{row}.{ty}.{}\"", types.join("."));
        let declaration =
            format!("declare {ty} {callee}({})\n", types.join(", "));
        self.rows.insert(declaration);
        let values = self.values(registers).join(", ");
        let value = self.temp(&format!("call {ty} {callee}({values})"));
        self.set(answer, &value);
    }

    /// Answers the pointer an access reaches, and the type of LLVM IR its
    /// bytes hold as `ty`.
    fn pointer(&mut self, ty: Type, access: Access) -> (String, String) {
        let bytes = access.bytes.count();
        let memory = match ty.float() {
            true => self::name(ty).to_string(),
            false => format!("i{}", 8 * bytes),
        };
        let address = access.address;
        if self.native.is_some() {
            let align = if access.atomic { bytes } else { 1 };
            let span = access.offset + u64::from(bytes);
            return (self.place(address, access.offset, (align, span)), memory);
        }
        let offset = self::signed(access.offset, width(address.ty));
        let (ty, at) = (self::name(address.ty), self.address(address));
        if offset == 0 {
            return (at, memory);
        }
        let step = format!("getelementptr nuw i8, ptr {at}, {ty} {offset}");
        (self.temp(&step), memory)
    }

    /// Answers the pointer to the address `register` holds.
    fn address(&mut self, register: Register) -> String {
        if self.native.is_some() {
            return self.place(register, 0, (1, 0));
        }
        let (ty, value) = (self::name(register.ty), self.get(register));
        self.temp(&format!("inttoptr {ty} {value} to ptr"))
    }

    /// Answers the pointer to the byte of linear memory at the address
    /// `register` holds plus `offset`, in the native spelling, which branches
    /// to the trap off the alignment of `align` bytes and, where the hardware
    /// guards the record, past the reach of `span` bytes from the address.
    fn place(
        &mut self,
        register: Register,
        offset: u64,
        (align, span): (u8, u64),
    ) -> String {
        let value = self.get(register);
        let mut at = self.word(register.ty, &value);
        if self.hardware {
            self.bound(&at, &span.to_string());
        }
        if offset != 0 {
            let offset = offset.cast_signed();
            at = self.temp(&format!("add i64 {at}, {offset}"));
        }
        if align > 1 {
            let low = self.temp(&format!("and i64 {at}, {}", align - 1));
            let off = self.temp(&format!("icmp ne i64 {low}, 0"));
            self.guard(&off);
        }
        self.temp(&format!("getelementptr i8, ptr %m, i64 {at}"))
    }

    /// Branches to the trap where `span` bytes from the word `at` on pass the
    /// reach inside which the hardware of the machine traps.
    fn bound(&mut self, at: &str, span: &str) {
        let past = self.temp(&format!("icmp ugt i64 {span}, {REACH}"));
        self.guard(&past);
        let room = self.temp(&format!("sub i64 {REACH}, {span}"));
        let over = self.temp(&format!("icmp ugt i64 {at}, {room}"));
        self.guard(&over);
    }

    /// Branches to the trap where the region of `length` bytes from the
    /// address `register` holds on passes the reach inside which the hardware
    /// of the machine traps.
    fn region(&mut self, register: Register, length: Register) {
        if self.hardware {
            let (at, span) = (self.get(register), self.get(length));
            let (at, span) =
                (self.word(register.ty, &at), self.word(length.ty, &span));
            self.bound(&at, &span);
        }
    }

    /// Answers the tag of an access to linear memory, in the native spelling.
    fn tag(&self) -> &'static str {
        if self.native.is_some() {
            ", !tbaa !5"
        } else {
            ""
        }
    }

    /// Answers the value of `ty` the [`Native`] words hold at `offset`.
    fn field(&mut self, offset: usize, ty: &str) -> String {
        let at =
            self.temp(&format!("getelementptr i8, ptr %env, i64 {offset}"));
        self.temp(&format!("load {ty}, ptr {at}, !tbaa !3"))
    }

    /// Writes the word of each of `registers` into the words `%w` names.
    fn put(&mut self, registers: &[Register]) {
        for (i, &each) in registers.iter().enumerate() {
            let value = self.get(each);
            let word = self.word(each.ty, &value);
            let at = self.temp(&format!("getelementptr i64, ptr %w, i64 {i}"));
            self.line(&format!("store i64 {word}, ptr {at}"));
        }
    }

    /// Branches to the trap where the entry status `status` holds a value
    /// other than zero.
    fn check(&mut self, status: &str) {
        let stop = self.temp(&format!("icmp ne i32 {status}, 0"));
        self.guard(&stop);
    }

    /// Answers the word of 64 bits that `value` of `ty` holds.
    fn word(&mut self, ty: Type, value: &str) -> String {
        match ty {
            Type::I32 => self.temp(&format!("zext i32 {value} to i64")),
            Type::I64 => value.to_string(),
            Type::F32 => {
                let bits = self.temp(&format!("bitcast float {value} to i32"));
                self.temp(&format!("zext i32 {bits} to i64"))
            }
            Type::F64 => self.temp(&format!("bitcast double {value} to i64")),
        }
    }

    /// Answers the value of `ty` the word of 64 bits `bits` holds.
    fn unword(&mut self, ty: Type, bits: &str) -> String {
        match ty {
            Type::I32 => self.temp(&format!("trunc i64 {bits} to i32")),
            Type::I64 => bits.to_string(),
            Type::F32 => {
                let low = self.temp(&format!("trunc i64 {bits} to i32"));
                self.temp(&format!("bitcast i32 {low} to float"))
            }
            Type::F64 => self.temp(&format!("bitcast i64 {bits} to double")),
        }
    }

    /// Answers the value of `register` cut to the integer type `memory`.
    fn narrow(&mut self, register: Register, memory: &str) -> String {
        let (ty, value) = (self::name(register.ty), self.get(register));
        if ty == memory {
            return value;
        }
        self.temp(&format!("trunc {ty} {value} to {memory}"))
    }

    /// Answers `value` of the type `memory` extended to `ty`, with its sign
    /// where `signed` holds.
    fn widen(
        &mut self,
        value: String,
        memory: &str,
        ty: Type,
        signed: bool,
    ) -> String {
        let (ty, extend) =
            (self::name(ty), if signed { "sext" } else { "zext" });
        if ty == memory {
            return value;
        }
        self.temp(&format!("{extend} {memory} {value} to {ty}"))
    }

    /// Answers the flag that `register` holds a value other than zero.
    fn truth(&mut self, register: Register) -> String {
        let (ty, value) = (self::name(register.ty), self.get(register));
        self.temp(&format!("icmp ne {ty} {value}, 0"))
    }

    /// Answers each value of `registers` after its type.
    fn values(&mut self, registers: &[Register]) -> Vec<String> {
        let typed = |(ty, value)| format!("{ty} {value}");
        let names = registers.iter().map(|each| self::name(each.ty));
        let values: Vec<_> =
            registers.iter().map(|&each| self.get(each)).collect();
        names.zip(values).map(typed).collect()
    }

    /// Answers the value `register` holds.
    fn get(&mut self, register: Register) -> String {
        if self.direct.contains(&register.index) {
            return format!("%v{}", register.index);
        }
        self.slots.insert(register.index);
        let ty = self::name(register.ty);
        self.temp(&format!("load {ty}, ptr %s{}", register.index))
    }

    /// Writes `value` into `register`.
    fn set(&mut self, register: Register, value: &str) {
        let (ty, index) = (self::name(register.ty), register.index);
        if self.direct.contains(&index) {
            return self
                .line(&format!("%v{index} = bitcast {ty} {value} to {ty}"));
        }
        self.slots.insert(index);
        self.line(&format!("store {ty} {value}, ptr %s{index}"));
    }

    /// Writes `expression` into a fresh value and answers its name.
    fn temp(&mut self, expression: &str) -> String {
        let value = format!("%t{}", self.number());
        self.line(&format!("{value} = {expression}"));
        value
    }

    /// Branches to the trap where `condition` holds.
    fn guard(&mut self, condition: &str) {
        self.trap = true;
        self.fork(condition, "trap");
    }

    /// Branches to `target` where `condition` holds, and opens the block that
    /// follows.
    fn fork(&mut self, condition: &str, target: &str) {
        let next = self.number();
        self.end(&format!(
            "br i1 {condition}, label %{target}, label %b{next}"
        ));
        self.text += &format!("b{next}:\n");
        self.open = true;
    }

    /// Writes `line` as the last line of the open block.
    fn end(&mut self, line: &str) {
        self.line(line);
        self.open = false;
    }

    /// Writes `line` into the open block, opening a fresh block first where
    /// the last block ended.
    fn line(&mut self, line: &str) {
        if !self.open {
            let next = self.number();
            self.text += &format!("b{next}:\n");
            self.open = true;
        }
        self.text += &format!("  {line}\n");
    }

    /// Answers the next fresh number of the open function.
    fn number(&mut self) -> u32 {
        self.count += 1;
        self.count - 1
    }
}

/// Answers the line of the native spelling that names `%env`, the address of
/// the [`Native`] words, which lie right below linear memory at `%m`.
fn environment() -> String {
    let below = size_of::<Native>();
    format!("  %env = getelementptr i8, ptr %m, i64 -{below}\n")
}

/// Answers the lines that spread the byte `byte` over the lanes of the
/// vector `%qv<k>`.
fn splat(k: usize, byte: &str) -> String {
    let v = format!("<{LANES} x i8>");
    format!(
        "  %qs{k} = insertelement {v} poison, i8 {byte}, i64 0\n  \
         %qv{k} = shufflevector {v} %qs{k}, {v} poison, \
         <{LANES} x i32> zeroinitializer\n"
    )
}

/// Answers the lines that set `%<x>m` to the mask of the lanes of the vector
/// `%<x>` that hold the byte of any of the first `count` vectors `%qv<k>`.
fn lanes(x: &str, count: usize) -> String {
    let (v, mask) = (format!("<{LANES} x i8>"), format!("<{LANES} x i1>"));
    let mut text = String::new();
    let mut any = format!("%{x}e0");
    for k in 0..count {
        text += &format!("  %{x}e{k} = icmp eq {v} %{x}, %qv{k}\n");
        if k > 0 {
            text += &format!("  %{x}o{k} = or {mask} {any}, %{x}e{k}\n");
            any = format!("%{x}o{k}");
        }
    }
    text + &format!("  %{x}m = bitcast {mask} {any} to i32\n")
}

/// Answers the block `label`, which returns the `Option` of the types of
/// `results` that holds the word `offset` where `tag` holds one.
fn option(label: &str, results: &[Type], tag: u8, offset: &str) -> String {
    let ty = self::returns(results.iter().copied());
    let (flag, word) = (self::name(results[0]), self::name(results[1]));
    let cast = if results[1] == Type::I64 {
        "bitcast"
    } else {
        "trunc"
    };
    format!(
        "{label}:\n  %{label}w = {cast} i64 {offset} to {word}\n  \
         %{label}a = insertvalue {ty} poison, {flag} {tag}, 0\n  \
         %{label}b = insertvalue {ty} %{label}a, {word} %{label}w, 1\n  \
         ret {ty} %{label}b\n"
    )
}

/// Answers `body` past each bounds guard the hardware of the machine holds: a
/// branch under a value that derives from `MemorySize`, to a landing that
/// traps, drops, and such a branch past which a jump to a landing that traps
/// follows becomes a jump to its own landing. A value derives from
/// `MemorySize` in the same run of instructions, or anywhere in the record for
/// the registers of `once`, which the record writes once.
fn unguarded(body: &[Instruction], once: &BTreeSet<u32>) -> Vec<Instruction> {
    let mut landings = BTreeSet::new();
    let mut pending = Vec::new();
    for each in body {
        match *each {
            Instruction::Label(Label(label)) => pending.push(label),
            Instruction::Trap => landings.extend(pending.drain(..)),
            _ => pending.clear(),
        }
    }
    let mut sized = BTreeSet::new();
    let mut out = Vec::with_capacity(body.len());
    let mut k = 0;
    while let Some(each) = body.get(k) {
        k += 1;
        if let Instruction::Branch { condition, to } = *each
            && sized.contains(&condition.index)
        {
            if landings.contains(&to.0) {
                continue;
            }
            if let Some(&Instruction::Jump(Label(next))) = body.get(k)
                && landings.contains(&next)
            {
                out.push(Instruction::Jump(to));
                k += 1;
                continue;
            }
        }
        let inputs = self::inputs(each);
        let derived = inputs.iter().any(|it| sized.contains(&it.index));
        match *each {
            Instruction::Label(_) => sized.retain(|it| once.contains(it)),
            Instruction::MemorySize { to } => _ = sized.insert(to.index),
            _ => {
                for written in self::writes(each) {
                    match derived {
                        true => sized.insert(written.index),
                        false => sized.remove(&written.index),
                    };
                }
            }
        }
        out.push(each.clone());
    }
    out
}

/// Answers the registers the result of `instruction` derives from, for each
/// operation over values alone.
fn inputs(instruction: &Instruction) -> Vec<Register> {
    match *instruction {
        Instruction::Move { from, .. }
        | Instruction::Convert { from, .. }
        | Instruction::Unary { from, .. } => vec![from],
        Instruction::Binary { a, b, .. }
        | Instruction::Compare { a, b, .. } => {
            vec![a, b]
        }
        Instruction::Select {
            condition,
            then,
            otherwise,
            ..
        } => vec![condition, then, otherwise],
        _ => Vec::new(),
    }
}

/// Answers the access of linear memory of `instruction`.
fn access(instruction: &Instruction) -> Option<Access> {
    match *instruction {
        Instruction::Load { access, .. }
        | Instruction::Store { access, .. }
        | Instruction::Atomic { access, .. }
        | Instruction::Exchange { access, .. }
        | Instruction::Notify { access, .. }
        | Instruction::Wait { access, .. } => Some(access),
        _ => None,
    }
}

/// Answers the registers `instruction` writes.
fn writes(instruction: &Instruction) -> &[Register] {
    match instruction {
        Instruction::Const { to, .. }
        | Instruction::Move { to, .. }
        | Instruction::Select { to, .. }
        | Instruction::Unary { to, .. }
        | Instruction::Binary { to, .. }
        | Instruction::Compare { to, .. }
        | Instruction::Convert { to, .. }
        | Instruction::Load { to, .. }
        | Instruction::Atomic { to, .. }
        | Instruction::Exchange { to, .. }
        | Instruction::Notify { to, .. }
        | Instruction::Wait { to, .. }
        | Instruction::GlobalGet { to, .. }
        | Instruction::MemorySize { to }
        | Instruction::MemoryGrow { to, .. }
        | Instruction::TableGet { to, .. }
        | Instruction::TableSize { to, .. }
        | Instruction::TableGrow { to, .. } => from_ref(to),
        Instruction::Call { results, .. }
        | Instruction::CallIndirect { results, .. }
        | Instruction::Host { results, .. } => results,
        _ => &[],
    }
}

/// Answers the type of the addresses `instruction` reaches.
fn address(instruction: &Instruction) -> Option<Type> {
    match *instruction {
        Instruction::Load { access, .. }
        | Instruction::Store { access, .. }
        | Instruction::Atomic { access, .. }
        | Instruction::Exchange { access, .. } => Some(access.address.ty),
        Instruction::MemorySize { to }
        | Instruction::MemoryGrow { to, .. }
        | Instruction::MemoryCopy { to, .. }
        | Instruction::MemoryFill { to, .. } => Some(to.ty),
        _ => None,
    }
}

/// Answers the atomic word, the order and the alignment of `access`, each
/// atomic access sequentially consistent at its natural alignment.
const fn order(access: Access) -> (&'static str, &'static str, u8) {
    match access.atomic {
        true => ("atomic ", " seq_cst", access.bytes.count()),
        false => ("", "", 1),
    }
}

/// Answers the LLVM type of `results`: `void`, one type, or their structure.
fn returns(results: impl Iterator<Item = Type>) -> String {
    let names: Vec<_> = results.map(self::name).collect();
    match names[..] {
        [] => "void".to_string(),
        [one] => one.to_string(),
        _ => format!("{{ {} }}", names.join(", ")),
    }
}

/// Answers the LLVM spelling of `value`.
fn constant(value: Value) -> String {
    match value {
        Value::I32(bits) => self::signed(bits.into(), 32).to_string(),
        Value::I64(bits) => bits.cast_signed().to_string(),
        Value::F32(bits) => {
            let bits = self::signed(bits.into(), 32);
            format!("bitcast (i32 {bits} to float)")
        }
        Value::F64(bits) => {
            let bits = bits.cast_signed();
            format!("bitcast (i64 {bits} to double)")
        }
    }
}

/// Answers the float `2^k`, negated where `negative` holds, in the hexadecimal
/// spelling of LLVM.
fn power(k: u32, negative: bool) -> String {
    let bits = (u64::from(negative) << 63) | (u64::from(1023 + k) << 52);
    format!("0x{bits:016X}")
}

/// Answers the low `bits` bits of `number` extended with their sign.
const fn signed(number: u64, bits: u32) -> i64 {
    (number << (64 - bits)).cast_signed() >> (64 - bits)
}

/// Answers the LLVM type of `ty`.
const fn name(ty: Type) -> &'static str {
    match ty {
        Type::I32 => "i32",
        Type::I64 => "i64",
        Type::F32 => "float",
        Type::F64 => "double",
    }
}

/// Answers the LLVM type a function of the native spelling passes `ty` as,
/// each 32-bit integer with its upper bits zero.
const fn passed(ty: Type) -> &'static str {
    match ty {
        Type::I32 => "i32 zeroext",
        _ => self::name(ty),
    }
}

/// Answers the LLVM type a function of the native spelling answers `results`
/// as, one 32-bit integer with its upper bits zero.
fn answers(results: &[Type]) -> String {
    match results {
        [Type::I32] => "zeroext i32".to_string(),
        _ => self::returns(results.iter().copied()),
    }
}

/// Answers the operation of LLVM, an intrinsic after `@`, that the function
/// `name` of the vector set applies to each lane, and the count of vectors
/// it takes.
const fn lanewise(name: vector::Name) -> Option<(&'static str, usize)> {
    use vector::Name::*;
    Some(match name {
        I8x16Add | I16x8Add | I32x4Add | I64x2Add => ("add", 2),
        I8x16Sub | I16x8Sub | I32x4Sub | I64x2Sub => ("sub", 2),
        I16x8Mul | I32x4Mul | I64x2Mul => ("mul", 2),
        F32x4Add | F64x2Add => ("fadd", 2),
        F32x4Sub | F64x2Sub => ("fsub", 2),
        F32x4Mul | F64x2Mul => ("fmul", 2),
        F32x4Div | F64x2Div => ("fdiv", 2),
        F32x4Min | F64x2Min => ("@minimum", 2),
        F32x4Max | F64x2Max => ("@maximum", 2),
        I8x16MinS | I16x8MinS | I32x4MinS => ("@smin", 2),
        I8x16MinU | I16x8MinU | I32x4MinU => ("@umin", 2),
        I8x16MaxS | I16x8MaxS | I32x4MaxS => ("@smax", 2),
        I8x16MaxU | I16x8MaxU | I32x4MaxU => ("@umax", 2),
        F32x4Neg | F64x2Neg => ("fneg", 1),
        F32x4Abs | F64x2Abs => ("@fabs", 1),
        I8x16Abs | I16x8Abs | I32x4Abs | I64x2Abs => ("@abs", 1),
        F32x4Sqrt | F64x2Sqrt => ("@sqrt", 1),
        F32x4Ceil | F64x2Ceil => ("@ceil", 1),
        F32x4Floor | F64x2Floor => ("@floor", 1),
        F32x4Trunc | F64x2Trunc => ("@trunc", 1),
        F32x4Nearest | F64x2Nearest => ("@roundeven", 1),
        _ => return None,
    })
}

/// Answers the suffix the intrinsics of LLVM spell for `ty`.
const fn suffix(ty: Type) -> &'static str {
    match ty {
        Type::I32 => "i32",
        Type::I64 => "i64",
        Type::F32 => "f32",
        Type::F64 => "f64",
    }
}
