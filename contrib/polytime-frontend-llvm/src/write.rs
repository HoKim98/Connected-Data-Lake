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
use ::inkwell::targets::TargetMachine;

use ::polyasm_plugin_math::{self as math, consts::NAMESPACE as MATH};
use ::polyasm_plugin_memory::{self as memory, consts::NAMESPACE as MEMORY};
use ::polyasm_plugin_vector::{self as vector, consts::NAMESPACE as VECTOR};
use ::polytime_core::{
    Result,
    consts::{GAP, PAGE},
    ir::{
        Access, Atomic, Binary, Compare, Convert, Extension, Hint, Import,
        Instruction, Label, Program, Record, Register, Type, Unary, Value,
    },
    machine::Native,
};
use ::wasm_direct_core::{error::bail, primitive::U64Primitive};

use crate::{
    consts::{
        ARCHITECTURES, ATTRIBUTES, BULK, GLOBALS, HELD, HINT, LANES, METADATA,
        NAME, NAMESPACE, NATIVE, REACH, SELF, V128,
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
/// calling convention, reaches the entries of the machine through the
/// [`Native`] words right below it and the globals at their place below those
/// words, the record of an accelerated function entering the engine of the
/// machine. The module defines the records `native` names, each with the
/// function `@e<k>` that enters the record of ordinal `k` over the passed
/// words, and declares every other record but the records of the memory and
/// the vector sets the machine accelerates, which it writes as internal copies
/// of vector code, and of the math set and of every set it leaves to the
/// fallback, which it writes as internal copies of their bodies, the fused
/// product and sum as one fused step and the scale by a power of two as one
/// scale step.
pub(crate) fn write(
    program: &Program,
    native: Option<Spelling<'_>>,
) -> Result<String> {
    let mut out = String::new();
    if native.is_none() {
        let body = program.records.iter().flat_map(|record| &record.body);
        let address = body.filter_map(self::address).next();
        let bits = width(address.unwrap_or(Type::I64));
        // The layout and the globals stay as they stand: they reach every
        // record of every image at once, so a change moves the rows of every
        // work both ways; the speed of a work comes from the native spelling of
        // the extension-set names the work calls.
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
    // The reach the hardware guards stays as it stands: it reaches every record
    // of every image at once, so a change moves the rows of every work both
    // ways; the speed of a work comes from the native spelling of the
    // extension-set names the work calls.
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
    writer.rows.iter().for_each(|row| out += row);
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
    /// The labels the open record has written, each jump to which closes a
    /// loop.
    labels: BTreeSet<u32>,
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
        self.labels.clear();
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
        let function = self.spelled(k, record, MATH);
        let leaf = leaf || function.is_some_and(|it| self.fused(it, record));
        let leaf = leaf || function.is_some_and(|it| self.scaled(it, record));
        let unspelled = spelled.is_none() && lanes.is_none() && !math;
        let engine = engine && (leaf || unspelled);
        if engine && !leaf {
            self.extend(k, record);
        }
        // The reach of each access stays as it stands: it reaches every record
        // of every image at once, so a change moves the rows of every work both
        // ways; the speed of a work comes from the native spelling of the
        // extension-set names the work calls.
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
            // The place of the globals below the words and the frame of the
            // words stay as they stand: they reach every record of every image
            // at once, so a change moves the rows of every work both ways; the
            // speed of a work comes from the native spelling of the extension-
            // set names the work calls.
            let below = GAP + 8 * self.globals.to_u64();
            head += &self::environment();
            head +=
                &format!("  %g = getelementptr i8, ptr %env, i64 -{below}\n");
            head += &format!("  %w = alloca [{} x i64]\n", self.words);
            parameters.push(SELF.to_string());
        }
        // The frame of one slot a register, filled with zero, stays as it
        // stands: it reaches every record of every image at once, so a change
        // moves the rows of every work both ways; the speed of a work comes
        // from the native spelling of the extension-set names the work calls.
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
        // This stays as it stands: it reaches every record of every image at
        // once, so a change moves the rows of every work both ways; the speed
        // of a work comes from the native spelling of the extension-set names
        // the work calls.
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
        // The attributes of each record stay as they stand: they reach every
        // record of every image at once, so a change moves the rows of every
        // work both ways; the speed of a work comes from the native spelling of
        // the extension-set names the work calls. A record of a set joins its
        // callers as its internal copies do.
        let copied = leaf || math || self.sets.get(k) == Some(&true);
        let group = u8::from(copied || self.internal);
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
    /// set the machine accelerates or of a set it leaves to the fallback,
    /// which the native spelling writes as the code of its body for the
    /// processor, joining every caller.
    fn math(&self, k: usize, record: &Record) -> bool {
        let native = self.native.and_then(|it| it.extensions.get(k).copied());
        let extension = record.extension.as_ref();
        let set = extension.is_some_and(|it| it.namespace == MATH);
        let fallback = native == Some(false) && extension.is_some();
        (native == Some(true) && set) || fallback
    }

    /// Writes the body of the record of the fetch of the memory set as one
    /// prefetch of LLVM of its address inside linear memory, and answers
    /// whether the parameters and the results of the record fit the function,
    /// whose record otherwise runs its body, as the record of every other
    /// function of the set runs it.
    fn memory(&mut self, name: memory::Name, record: &Record) -> bool {
        let (p, results) = (&record.parameters[..], &record.results[..]);
        let fetch = name == memory::Name::Fetch;
        if !fetch || name.shape() != (p.len(), results.len()) {
            return false;
        }
        let at = self.wide(p[0]);
        let at = self.temp(&format!("getelementptr i8, ptr %m, i64 {at}"));
        self.line(&format!(
            "call void @llvm.prefetch.p0(ptr {at}, i32 0, i32 3, i32 1)"
        ));
        self.text += "  ret void\n";
        self.open = false;
        true
    }

    /// Writes the body of the record of the function `name` of the vector
    /// set as one operation of LLVM over the vectors of its lanes, and
    /// answers whether the record takes the lanes of each vector as its
    /// parameters and answers the lanes of one vector, or takes the address
    /// of the vector it answers and of each vector it reads, as the Rust ABI
    /// of PolyASM passes them, or takes the lanes of the
    /// `f32x16_bitselect`, which [`Writer::bitselect`] writes, or the slice
    /// and the lanes of the partial loads and stores of sixteen 32-bit and
    /// of eight 64-bit lanes, which [`Writer::partial`] writes, or the
    /// slices of the masks of sixty-four bytes, which [`Writer::mask`]
    /// writes, or the elements and the indices of the gather of sixteen
    /// lanes, which [`Writer::gather`] writes, whose record otherwise runs
    /// its body.
    fn vector(&mut self, name: vector::Name, record: &Record) -> bool {
        use vector::Name::{
            F32x16Bitselect, F32x16DotBf16x32Add, F32x16DotBf16x32WordsAdd,
            F32x16LoadPartial, F32x16StorePartial, F64x8LoadPartial,
            F64x8StorePartial, I8x64EqMask, I8x64NeMask, I32x16LoadPartial,
            I32x16StorePartial, I64x8LoadPartial, I64x8StorePartial,
            U32x16Gather,
        };
        let (p, results) = (&record.parameters[..], &record.results[..]);
        match name {
            I8x64EqMask | I8x64NeMask => return self.mask(name, p, results),
            F32x16Bitselect => return self.bitselect(p, results),
            F32x16DotBf16x32Add => return self.dotted(p, results),
            F32x16DotBf16x32WordsAdd => return self.worded(p, results),
            F32x16LoadPartial | F32x16StorePartial => {
                return self.partial(p, results, (Type::F32, 16));
            }
            F64x8LoadPartial | F64x8StorePartial => {
                return self.partial(p, results, (Type::F64, 8));
            }
            I32x16LoadPartial | I32x16StorePartial => {
                return self.partial(p, results, (Type::I32, 16));
            }
            I64x8LoadPartial | I64x8StorePartial => {
                return self.partial(p, results, (Type::I64, 8));
            }
            U32x16Gather => return self.gather(p, results),
            _ => {}
        }
        if results.is_empty() {
            return self.pointed(name, p);
        }
        let compare = self::compared(name);
        let lanewise = self::lanewise(name).or(compare.map(|_| ("", 2)));
        let (Some((op, arity)), Some(&ty), Some(&first)) =
            (lanewise, results.first(), p.first())
        else {
            return false;
        };
        let lanes = results.len();
        if lanes < 2 || p.len() != arity * lanes {
            return false;
        }
        let width = |ty: Type| match ty.float() {
            true => self::name(ty).to_string(),
            false => format!("i{}", self::bits(name) / lanes),
        };
        let (element, answered) = (width(first.ty), width(ty));
        let v = format!("<{lanes} x {element}>");
        let w = format!("<{lanes} x {answered}>");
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
        let suffix = match ty.float() {
            true => self::suffix(ty),
            false => element.as_str(),
        };
        let answer = match compare {
            Some(compare) => {
                let truth = format!("{compare} {v} {}", operands.join(", "));
                let truth = self.temp(&truth);
                self.temp(&format!("sext <{lanes} x i1> {truth} to {w}"))
            }
            None => self.operation(op, (&v, lanes, suffix), &operands),
        };
        let mut parts = Vec::new();
        for i in 0..lanes {
            let lane = format!("extractelement {w} {answer}, i64 {i}");
            let lane = self.temp(&lane);
            let lane = self.widen(lane, &answered, ty, false);
            parts.push(format!("{} {lane}", self::name(ty)));
        }
        self.answer(&self::returns(results.iter().copied()), &parts);
        true
    }

    /// Writes the body of the record of the function `name` of the vector
    /// set over the address of the vector it answers and of each vector it
    /// reads in `p` as one operation of LLVM over the vectors it loads from
    /// linear memory, or as one comparison whose truth fills each lane with
    /// ones, and answers whether one operation spells the function.
    fn pointed(&mut self, name: vector::Name, p: &[Register]) -> bool {
        let compare = self::compared(name);
        let lanewise = self::lanewise(name).or(compare.map(|_| ("", 2)));
        let (Some((op, arity)), Some((lanes, element, suffix))) =
            (lanewise, self::shape(name))
        else {
            return false;
        };
        if p.len() != arity + 1 {
            return false;
        }
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let (v, span) = (format!("<{lanes} x {element}>"), V128.to_string());
        let mut operands = Vec::new();
        for &each in &p[1..] {
            let at = self.wide(each);
            let from = self.read(&at, &span, &bytes);
            let load = format!("load {v}, ptr {from}, align 1, !tbaa !5");
            operands.push(self.temp(&load));
        }
        let (answer, w) = match compare {
            Some(compare) => {
                let truth = format!("{compare} {v} {}", operands.join(", "));
                let (truth, bits) = (self.temp(&truth), 128 / lanes);
                let w = format!("<{lanes} x i{bits}>");
                (self.temp(&format!("sext <{lanes} x i1> {truth} to {w}")), w)
            }
            None => (self.operation(op, (&v, lanes, suffix), &operands), v),
        };
        let to = self.wide(p[0]);
        let to = self.inside(&to, &span, &bytes);
        self.line(&format!("store {w} {answer}, ptr {to}, align 1, !tbaa !5"));
        self.end("ret void");
        true
    }

    /// Writes the body of the `f32x16_bitselect` of the vector set over the
    /// lanes of two vectors of binary32 elements and a vector of 32-bit
    /// masks in `p` as the bits of the first where the mask holds ones and of
    /// the second where it holds zeros, and answers whether `p` and
    /// `results` hold the lanes of the function.
    fn bitselect(&mut self, p: &[Register], results: &[Type]) -> bool {
        let lanes = p.iter().map(|it| it.ty);
        let floats = lanes.clone().take(32).all(|ty| ty == Type::F32);
        let masks = lanes.skip(32).all(|ty| ty == Type::I32);
        if p.len() != 48 || results.len() != 16 || !floats || !masks {
            return false;
        }
        let [a, b] = [&p[..16], &p[16..32]].map(|it| {
            let v = self.gathered("float", it);
            self.temp(&format!("bitcast <16 x float> {v} to <16 x i32>"))
        });
        let c = self.gathered("i32", &p[32..]);
        let kept = self.temp(&format!("and <16 x i32> {a}, {c}"));
        let off = self.temp(&format!("xor <16 x i32> {c}, splat (i32 -1)"));
        let other = self.temp(&format!("and <16 x i32> {b}, {off}"));
        let bits = self.temp(&format!("or <16 x i32> {kept}, {other}"));
        let answer =
            self.temp(&format!("bitcast <16 x i32> {bits} to <16 x float>"));
        self.lanes(&answer, results)
    }

    /// Writes the body of the `f32x16_dot_bf16x32_add` of the vector set over
    /// the lanes of a vector of sixteen binary32 sums in `p` and the addresses
    /// of two vectors of thirty-two BFloat16 elements after them, as the Rust
    /// ABI of PolyASM passes them, as the one pair dot of AVX512-BF16, whose
    /// lanes add the odd pair, then the even pair, each sum rounded once,
    /// subnormals as zeros, as the body answers, and answers whether the
    /// processor running the process holds that pair dot and `p` and
    /// `results` hold the lanes and the addresses of the function.
    fn dotted(&mut self, p: &[Register], results: &[Type]) -> bool {
        let features = TargetMachine::get_host_cpu_features();
        let held = features.to_string_lossy();
        let held = held.split(',').any(|it| it == "+avx512bf16");
        let lanes = p.iter().map(|it| it.ty);
        let sums = lanes.take(16).all(|ty| ty == Type::F32);
        if !held || p.len() != 18 || results.len() != 16 || !sums {
            return false;
        }
        let c = self.gathered("float", &p[..16]);
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let [a, b] = [p[16], p[17]].map(|each| {
            let at = self.wide(each);
            let from = self.read(&at, "64", &bytes);
            let load =
                format!("load <32 x bfloat>, ptr {from}, align 1, !tbaa !5");
            self.temp(&load)
        });
        let call = format!(
            "call <16 x float> @llvm.x86.avx512bf16.dpbf16ps.512(<16 x float> \
             {c}, <32 x bfloat> {a}, <32 x bfloat> {b})"
        );
        let answer = self.temp(&call);
        self.lanes(&answer, results)
    }

    /// Writes the body of the `f32x16_dot_bf16x32_words_add` of the vector set
    /// over the lanes of a vector of sixteen binary32 sums and of two vectors
    /// of sixteen words in `p`, each word two BFloat16 elements, the lane `2k`
    /// in the low half of the word `k`, as [`Writer::dotted`] writes its pair
    /// dot, and answers whether the processor running the process holds that
    /// pair dot and `p` and `results` hold the lanes of the function.
    fn worded(&mut self, p: &[Register], results: &[Type]) -> bool {
        let features = TargetMachine::get_host_cpu_features();
        let held = features.to_string_lossy();
        let held = held.split(',').any(|it| it == "+avx512bf16");
        let lanes = p.iter().map(|it| it.ty);
        let sums = lanes.clone().take(16).all(|ty| ty == Type::F32);
        let words = lanes.skip(16).all(|ty| ty == Type::I32);
        if !held || p.len() != 48 || results.len() != 16 || !sums || !words {
            return false;
        }
        let c = self.gathered("float", &p[..16]);
        let [a, b] = [&p[16..32], &p[32..]].map(|it| {
            let vector = self.gathered("i32", it);
            self.temp(&format!("bitcast <16 x i32> {vector} to <32 x bfloat>"))
        });
        let call = format!(
            "call <16 x float> @llvm.x86.avx512bf16.dpbf16ps.512(<16 x float> \
             {c}, <32 x bfloat> {a}, <32 x bfloat> {b})"
        );
        let answer = self.temp(&call);
        self.lanes(&answer, results)
    }

    /// Writes the body of a partial load or store of the vector set, of
    /// sixteen 32-bit or eight 64-bit lanes, over the address and the
    /// count of a slice of elements of `ty` in `p[0]` and `p[1]` and, for
    /// the store, the `count` lanes after them, as one load or store of LLVM
    /// masked to the first lanes, as many as the slice holds up to `count`,
    /// over a region inside linear memory, and answers whether `p` and
    /// `results` hold the words of the function.
    fn partial(
        &mut self,
        p: &[Register],
        results: &[Type],
        (ty, count): (Type, usize),
    ) -> bool {
        let lanes = p.iter().skip(2).map(|it| it.ty);
        let lanes = lanes.chain(results.iter().copied());
        let typed = lanes.clone().all(|it| it == ty);
        if p.len() < 2 || lanes.count() != count || !typed {
            return false;
        }
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let (at, held) = (self.wide(p[0]), self.wide(p[1]));
        let n = format!("call i64 @llvm.umin.i64(i64 {held}, i64 {count})");
        let n = self.temp(&n);
        let shift = (64 / count).trailing_zeros();
        let span = self.temp(&format!("shl i64 {n}, {shift}"));
        let high = self.temp(&format!("shl i64 -1, {n}"));
        let low = self.temp(&format!("xor i64 {high}, -1"));
        let bits = self.temp(&format!("trunc i64 {low} to i{count}"));
        let mask = format!("bitcast i{count} {bits} to <{count} x i1>");
        let mask = self.temp(&mask);
        let (e, of) = (self::name(ty), self::suffix(ty));
        let v = format!("<{count} x {e}>");
        if results.is_empty() {
            let to = self.inside(&at, &span, &bytes);
            let lanes = self.gathered(e, &p[2..]);
            self.line(&format!(
                "call void @llvm.masked.store.v{count}{of}.p0({v} {lanes}, \
                 ptr align 1 {to}, <{count} x i1> {mask}), !tbaa !5"
            ));
            self.end("ret void");
            return true;
        }
        let from = self.read(&at, &span, &bytes);
        let load = self.temp(&format!(
            "call {v} @llvm.masked.load.v{count}{of}.p0(ptr align 1 {from}, \
             <{count} x i1> {mask}, {v} zeroinitializer), !tbaa !5"
        ));
        self.lanes(&load, results)
    }

    /// Writes the body of the `i8x64_eq_mask` or the `i8x64_ne_mask` of the
    /// vector set over the address and the count of a slice of bytes in
    /// `p[0]` and `p[1]` and the byte of `p[2]` or the slice of `p[2]` and
    /// `p[3]`, as loads of LLVM masked to the first lanes, as many as the
    /// slices hold up to sixty-four, over regions inside linear memory, and
    /// one comparison of their lanes into the bits of one word, and answers
    /// whether `p` and `results` hold the words of the function.
    fn mask(
        &mut self,
        name: vector::Name,
        p: &[Register],
        results: &[Type],
    ) -> bool {
        let pair = name == vector::Name::I8x64NeMask;
        if p.len() != 3 + usize::from(pair) || results != [Type::I64] {
            return false;
        }
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let (at, count) = (self.wide(p[0]), self.wide(p[1]));
        let n = format!("call i64 @llvm.umin.i64(i64 {count}, i64 64)");
        let mut n = self.temp(&n);
        let other = pair.then(|| (self.wide(p[2]), self.wide(p[3])));
        if let Some((_, others)) = &other {
            let fewer =
                format!("call i64 @llvm.umin.i64(i64 {n}, i64 {others})");
            n = self.temp(&fewer);
        }
        let none = self.temp(&format!("icmp eq i64 {n}, 0"));
        let past = self.temp(&format!("sub i64 64, {n}"));
        let ones = self.temp(&format!("lshr i64 -1, {past}"));
        let low = self.temp(&format!("select i1 {none}, i64 0, i64 {ones}"));
        let mask = self.temp(&format!("bitcast i64 {low} to <64 x i1>"));
        let (v, load) =
            ("<64 x i8>", "call <64 x i8> @llvm.masked.load.v64i8.p0");
        let from = self.read(&at, &n, &bytes);
        let a = self.temp(&format!(
            "{load}(ptr align 1 {from}, <64 x i1> {mask}, {v} \
             zeroinitializer), !tbaa !5"
        ));
        let truth = match other {
            Some((b, _)) => {
                let from = self.read(&b, &n, &bytes);
                let b = self.temp(&format!(
                    "{load}(ptr align 1 {from}, <64 x i1> {mask}, {v} \
                     zeroinitializer), !tbaa !5"
                ));
                self.temp(&format!("icmp ne {v} {a}, {b}"))
            }
            None => {
                let byte = self.narrow(p[2], "i8");
                let one = format!("insertelement {v} poison, i8 {byte}, i64 0");
                let one = self.temp(&one);
                let splat = self.temp(&format!(
                    "shufflevector {v} {one}, {v} poison, <64 x i32> \
                     zeroinitializer"
                ));
                let equal = self.temp(&format!("icmp eq {v} {a}, {splat}"));
                self.temp(&format!("and <64 x i1> {equal}, {mask}"))
            }
        };
        let bits = self.temp(&format!("bitcast <64 x i1> {truth} to i64"));
        self.answer(
            &self::returns(results.iter().copied()),
            &[format!("i64 {bits}")],
        );
        true
    }

    /// Writes the body of the `u32x16_gather` of the vector set over the
    /// address of the vector it answers in `p[0]`, the elements of `p[1]` and
    /// `p[2]` and the address of the sixteen indices of `p[3]` as one gather
    /// of LLVM of the elements the indices name, an index past the elements
    /// trapping, and answers whether `p` and `results` hold the words of the
    /// function.
    fn gather(&mut self, p: &[Register], results: &[Type]) -> bool {
        if p.len() != 4 || !results.is_empty() {
            return false;
        }
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let (at, count) = (self.wide(p[1]), self.wide(p[2]));
        let span = self.temp(&format!("shl i64 {count}, 2"));
        let from = self.read(&at, &span, &bytes);
        let indices = self.wide(p[3]);
        let indices = self.read(&indices, "64", &bytes);
        let v = "<16 x i32>";
        let load = format!("load {v}, ptr {indices}, align 1, !tbaa !5");
        let lanes = self.temp(&load);
        let n = self.temp(&format!("trunc i64 {count} to i32"));
        let one =
            self.temp(&format!("insertelement {v} poison, i32 {n}, i64 0"));
        let all = self.temp(&format!(
            "shufflevector {v} {one}, {v} poison, <16 x i32> zeroinitializer"
        ));
        let past = self.temp(&format!("icmp uge {v} {lanes}, {all}"));
        let bits = self.temp(&format!("bitcast <16 x i1> {past} to i16"));
        let any = self.temp(&format!("icmp ne i16 {bits}, 0"));
        self.guard(&any);
        let places =
            self.temp(&format!("getelementptr i32, ptr {from}, {v} {lanes}"));
        let found = self.temp(&format!(
            "call {v} @llvm.masked.gather.v16i32.v16p0(<16 x ptr> align 4 \
             {places}, <16 x i1> splat (i1 true), {v} poison), !tbaa !5"
        ));
        let to = self.wide(p[0]);
        let to = self.inside(&to, "64", &bytes);
        self.line(&format!("store {v} {found}, ptr {to}, align 1, !tbaa !5"));
        self.end("ret void");
        true
    }

    /// Answers the vector of LLVM of the element type `element` whose lanes
    /// `registers` hold in order.
    fn gathered(&mut self, element: &str, registers: &[Register]) -> String {
        let v = format!("<{} x {element}>", registers.len());
        let mut vector = "poison".to_string();
        for (i, &each) in registers.iter().enumerate() {
            let value = self.get(each);
            let insert = format!("{v} {vector}, {element} {value}, i64 {i}");
            vector = self.temp(&format!("insertelement {insert}"));
        }
        vector
    }

    /// Answers the lanes of the vector `answer`, one of each of the `results`
    /// of the record of their one type, as those results, and answers `true`.
    fn lanes(&mut self, answer: &str, results: &[Type]) -> bool {
        let e = results.first().map_or("float", |&ty| self::name(ty));
        let v = format!("<{} x {e}>", results.len());
        let mut parts = Vec::new();
        for i in 0..results.len() {
            let lane = format!("extractelement {v} {answer}, i64 {i}");
            parts.push(format!("{e} {}", self.temp(&lane)));
        }
        self.answer(&self::returns(results.iter().copied()), &parts);
        true
    }

    /// Answers the operation `op` of LLVM, an intrinsic after `@`, over the
    /// `operands` of the vector type `v` of `lanes` lanes, whose intrinsics
    /// take `suffix`.
    fn operation(
        &mut self,
        op: &str,
        (v, lanes, suffix): (&str, usize, &str),
        operands: &[String],
    ) -> String {
        match op.strip_prefix('@') {
            Some(intrinsic) => {
                let flag = if intrinsic == "abs" { ", i1 false" } else { "" };
                let values = operands.iter().map(|each| format!("{v} {each}"));
                let values = values.collect::<Vec<_>>().join(", ");
                let callee = format!("@llvm.{intrinsic}.v{lanes}{suffix}");
                self.temp(&format!("call {v} {callee}({values}{flag})"))
            }
            None => self.temp(&format!("{op} {v} {}", operands.join(", "))),
        }
    }

    /// Writes the body of the record of the fused product and sum of the math
    /// set at the width of `name` as the one `llvm.fma` of that width, and
    /// answers whether `name` names one of them and the record takes three
    /// values of that width and answers one, whose record otherwise runs its
    /// body.
    fn fused(&mut self, name: math::Name, record: &Record) -> bool {
        let ty = match name {
            math::Name::FmaF32 => Type::F32,
            math::Name::FmaF64 => Type::F64,
            _ => return false,
        };
        let (p, results) = (&record.parameters[..], &record.results[..]);
        if p.len() != 3 || p.iter().any(|it| it.ty != ty) || results != [ty] {
            return false;
        }
        let (e, of) = (self::name(ty), self::suffix(ty));
        let [a, b, c] = [p[0], p[1], p[2]].map(|it| self.get(it));
        let fused =
            format!("call {e} @llvm.fma.{of}({e} {a}, {e} {b}, {e} {c})");
        let y = self.temp(&fused);
        self.answer(e, &[format!("{e} {y}")]);
        true
    }

    /// Writes the body of the record of the scale by a power of two of the
    /// math set at the width of `name` as the one `llvm.ldexp` of that width,
    /// and answers whether `name` names one of them and the record takes a
    /// value of that width and a 32-bit exponent and answers one, whose
    /// record otherwise runs its body.
    fn scaled(&mut self, name: math::Name, record: &Record) -> bool {
        let ty = match name {
            math::Name::LdexpF32 => Type::F32,
            math::Name::LdexpF64 => Type::F64,
            _ => return false,
        };
        let (p, results) = (&record.parameters[..], &record.results[..]);
        let types = p.iter().map(|it| it.ty);
        if !types.eq([ty, Type::I32]) || results != [ty] {
            return false;
        }
        let (e, of) = (self::name(ty), self::suffix(ty));
        let [value, exponent] = [p[0], p[1]].map(|it| self.get(it));
        let scale = format!("{e} {value}, i32 {exponent}");
        let y = self.temp(&format!("call {e} @llvm.ldexp.{of}.i32({scale})"));
        self.answer(e, &[format!("{e} {y}")]);
        true
    }

    /// Writes the copy of the `n` bytes from the pointer `from` on to the
    /// pointer `to` on, or where `name` fills, their fill with the byte
    /// `from`: a count the pipeline of LLVM knows moves through the intrinsic
    /// of LLVM, a region of fewer than twice `LANES` bytes moves as its first
    /// and its last word of the widest power of two bytes it spans, each read
    /// before either is written, a longer one of fewer than `BULK` bytes, or a
    /// copy of `HELD[0]` bytes or more and fewer than `HELD[1]`, apart
    /// from its source moves in vectors of `LANES` bytes as [`self::stream`]
    /// writes them, and every other one through the intrinsic of LLVM.
    fn bulk(&mut self, name: memory::Name, to: &str, from: &str, n: &str) {
        let (k, mut width) = (self.number(), 2 * LANES);
        let call = match name {
            memory::Name::Fill => format!("memset.p0.i64(ptr {to}, i8 {from}"),
            _ => format!("memmove.p0.p0.i64(ptr {to}, ptr {from}"),
        };
        self.line(&format!("%y{k}k = call i1 @llvm.is.constant.i64(i64 {n})"));
        self.end(&format!("br i1 %y{k}k, label %y{k}m{width}, label %y{k}z"));
        let fill = name == memory::Name::Fill;
        let mut text = format!(
            "y{k}z:\n  %y{k}n = icmp eq i64 {n}, 0\n  \
             br i1 %y{k}n, label %y{k}d, label %y{k}c{width}\n\
             y{k}c{width}:\n  %y{k}q{width} = icmp uge i64 {n}, {width}\n  \
             br i1 %y{k}q{width}, label %y{k}v, label %y{k}c{LANES}\n{}\
             y{k}m{width}:\n  call void @llvm.{call}, i64 {n}, i1 false)\n  \
             br label %y{k}d\n",
            self::stream(k, fill, (to, from), n)
        );
        while width > 1 {
            width /= 2;
            let (half, v) = (width / 2, format!("<{width} x i8>"));
            text += &format!("y{k}c{width}:\n");
            if width > 1 {
                text += &format!(
                    "  %y{k}q{width} = icmp uge i64 {n}, {width}\n  \
                     br i1 %y{k}q{width}, label %y{k}m{width}, label \
                     %y{k}c{half}\ny{k}m{width}:\n"
                );
            }
            let (a, b, e) = (
                format!("%y{k}a{width}"),
                format!("%y{k}b{width}"),
                format!("%y{k}e{width}"),
            );
            text += &format!("  {e} = sub i64 {n}, {width}\n");
            text += &match name {
                memory::Name::Fill => format!(
                    "  %y{k}s{width} = insertelement {v} poison, i8 {from}, \
                     i64 0\n  {a} = shufflevector {v} %y{k}s{width}, {v} \
                     poison, <{width} x i32> zeroinitializer\n  \
                     {b} = bitcast {v} {a} to {v}\n"
                ),
                _ => format!(
                    "  {a} = load {v}, ptr {from}, align 1, !tbaa !5\n  \
                     %y{k}f{width} = getelementptr i8, ptr {from}, i64 {e}\n  \
                     {b} = load {v}, ptr %y{k}f{width}, align 1, !tbaa !5\n"
                ),
            };
            text += &format!(
                "  %y{k}g{width} = getelementptr i8, ptr {to}, i64 {e}\n  \
                 store {v} {a}, ptr {to}, align 1, !tbaa !5\n  \
                 store {v} {b}, ptr %y{k}g{width}, align 1, !tbaa !5\n  \
                 br label %y{k}d\n"
            );
        }
        self.text += &format!("{text}y{k}d:\n");
        self.open = true;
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
                let at = self
                    .temp(&format!("getelementptr i64, ptr %g, i64 {global}"));
                let ty = self::name(to.ty);
                let value =
                    self.temp(&format!("load {ty}, ptr {at}, !tbaa !3"));
                self.set(to, &value);
            }
            Instruction::GlobalSet { global, from } => {
                let value = self.values(&[from]).join("");
                let at = self
                    .temp(&format!("getelementptr i64, ptr %g, i64 {global}"));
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
                self.labels.insert(label);
            }
            Instruction::Jump(to) => {
                let tag = self.closes(to);
                self.end(&format!("br label %L{}{tag}", to.0));
            }
            Instruction::Branch { condition, to } => {
                let (condition, tag) = (self.truth(condition), self.closes(to));
                self.fork(&condition, &format!("L{}", to.0), tag);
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
            } => self.call(&format!("@r{record}"), arguments, results),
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
                if self.native.is_some() {
                    let n = self.wide(length);
                    self.bulk(memory::Name::CopyWithin, &to, &from, &n);
                    return Ok(());
                }
                let (ty, length) = (self::name(length.ty), self.get(length));
                let values = format!("ptr {to}, ptr {from}, {ty} {length}");
                let callee = format!("@llvm.memmove.p0.p0.{ty}");
                self.line(&format!("call void {callee}({values}, i1 false)"));
            }
            Instruction::MemoryFill { to, value, length } => {
                self.region(to, length);
                let (to, value) = (self.address(to), self.narrow(value, "i8"));
                if self.native.is_some() {
                    let n = self.wide(length);
                    self.bulk(memory::Name::Fill, &to, &value, &n);
                    return Ok(());
                }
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
        self.fork(condition, "trap", "");
    }

    /// Answers the tag of a jump to `to` in the native spelling, which names
    /// the loop the jump closes where the open record has written `to`.
    ///
    /// It stays as it stands: it reaches every record of every image at once,
    /// so a change moves the rows of every work both ways; the speed of a work
    /// comes from the native spelling of the extension-set names the work
    /// calls.
    fn closes(&self, to: Label) -> &'static str {
        match self.native.is_some() && self.labels.contains(&to.0) {
            true => ", !llvm.loop !12",
            false => "",
        }
    }

    /// Branches to `target` where `condition` holds, the branch tagged with
    /// `tag`, and opens the block that follows.
    fn fork(&mut self, condition: &str, target: &str, tag: &str) {
        let next = self.number();
        self.end(&format!(
            "br i1 {condition}, label %{target}, label %b{next}{tag}"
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

/// Answers the blocks of the bulk move `k` from `y<k>v` on over the region
/// of `n` bytes, from twice `LANES` on, at the pointer `to`, from the
/// pointer `from` or, where `fill` holds, of the byte `from`: a region of
/// fewer than `BULK` bytes apart from its source, or a copy of `HELD[0]`
/// bytes or more and fewer than `HELD[1]`, moves as its first and its
/// last two vectors of `LANES` bytes, read ahead of every write, and the
/// pairs of vectors between them, each pair written from a bound of `LANES`
/// bytes of `to` on, and every other one branches to `y<k>m<2 LANES>`.
fn stream(k: u32, fill: bool, (to, from): (&str, &str), n: &str) -> String {
    let (v, pair) = (format!("<{LANES} x i8>"), 2 * LANES);
    let read = |x: &str, at: &str| match fill {
        true => format!("  {x} = bitcast {v} %y{k}sv to {v}\n"),
        false => format!(
            "  {x}p = getelementptr i8, ptr {from}, i64 {at}\n  \
             {x} = load {v}, ptr {x}p, align 1, !tbaa !5\n"
        ),
    };
    let write = |x: &str, at: &str| {
        format!(
            "  {x}q = getelementptr i8, ptr {to}, i64 {at}\n  \
             store {v} {x}, ptr {x}q, align 1, !tbaa !5\n"
        )
    };
    let gate = match fill {
        true => format!("  %y{k}go = icmp ult i64 {n}, {BULK}\n"),
        false => format!(
            "  %y{k}fi = ptrtoint ptr {from} to i64\n  \
             %y{k}u0 = sub i64 %y{k}ti, %y{k}fi\n  \
             %y{k}u1 = sub i64 %y{k}fi, %y{k}ti\n  \
             %y{k}um = call i64 @llvm.umin.i64(i64 %y{k}u0, i64 %y{k}u1)\n  \
             %y{k}ap = icmp uge i64 %y{k}um, {n}\n  \
             %y{k}nr = icmp ult i64 {n}, {BULK}\n  \
             %y{k}nl = add i64 {n}, -{}\n  \
             %y{k}nh = icmp ult i64 %y{k}nl, {}\n  \
             %y{k}nb = or i1 %y{k}nr, %y{k}nh\n  \
             %y{k}go = and i1 %y{k}ap, %y{k}nb\n",
            HELD[0],
            HELD[1] - HELD[0],
        ),
    };
    let [h, t, x, te, tf, i, j] =
        ["h", "t", "x", "te", "tf", "i", "j"].map(|it| format!("%y{k}{it}"));
    format!(
        "y{k}v:\n  %y{k}ti = ptrtoint ptr {to} to i64\n{gate}  \
         br i1 %y{k}go, label %y{k}h, label %y{k}m{pair}\ny{k}h:\n  \
         %y{k}ss = insertelement {v} poison, i8 {byte}, i64 0\n  \
         %y{k}sv = shufflevector {v} %y{k}ss, {v} poison, <{LANES} x i32> \
         zeroinitializer\n  {te} = sub i64 {n}, {pair}\n  \
         {tf} = add i64 {te}, {LANES}\n{}{}{}{}{}{}{}{}  \
         %y{k}ia = add i64 %y{k}ti, {pair}\n  \
         %y{k}ib = and i64 %y{k}ia, -{LANES}\n  \
         %y{k}i0 = sub i64 %y{k}ib, %y{k}ti\n  br label %y{k}l\ny{k}l:\n  \
         {i} = phi i64 [ %y{k}i0, %y{k}h ], [ %y{k}i1, %y{k}b ]\n  \
         %y{k}w = icmp ult i64 {i}, {te}\n  \
         br i1 %y{k}w, label %y{k}b, label %y{k}d\ny{k}b:\n  \
         {j} = add i64 {i}, {LANES}\n{}{}{}{}  %y{k}i1 = add i64 {i}, {pair}\n  \
         br label %y{k}l\n",
        read(&format!("{h}0"), "0"),
        read(&format!("{h}1"), &LANES.to_string()),
        read(&format!("{t}0"), &te),
        read(&format!("{t}1"), &tf),
        write(&format!("{h}0"), "0"),
        write(&format!("{h}1"), &LANES.to_string()),
        write(&format!("{t}0"), &te),
        write(&format!("{t}1"), &tf),
        read(&format!("{x}0"), &i),
        read(&format!("{x}1"), &j),
        write(&format!("{x}0"), &i),
        write(&format!("{x}1"), &j),
        byte = if fill { from } else { "0" },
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

/// Answers the bits one vector of the function `name` of the vector set
/// spans: 512 for the vectors of sixteen and eight lanes, 128 for each other.
const fn bits(name: vector::Name) -> usize {
    use vector::Name::*;
    match name {
        F32x16Add | F32x16Mul | F64x8Add | F64x8Mul | I32x16Add | I32x16Mul
        | I64x8Add | I64x8Mul | F32x16Fma | F64x8Fma | F32x16Sub
        | F32x16Div | F32x16Abs | F32x16Lt | F32x16Ne => 512,
        _ => 128,
    }
}

/// Answers the operation of LLVM, an intrinsic after `@`, that the function
/// `name` of the vector set applies to each lane, and the count of vectors
/// it takes.
const fn lanewise(name: vector::Name) -> Option<(&'static str, usize)> {
    use vector::Name::*;
    Some(match name {
        I8x16Add | I16x8Add | I32x4Add | I64x2Add | I32x16Add | I64x8Add => {
            ("add", 2)
        }
        V128And => ("and", 2),
        V128Or => ("or", 2),
        V128Xor => ("xor", 2),
        I8x16Sub | I16x8Sub | I32x4Sub | I64x2Sub => ("sub", 2),
        I16x8Mul | I32x4Mul | I64x2Mul | I32x16Mul | I64x8Mul => ("mul", 2),
        F32x4Add | F64x2Add | F32x16Add | F64x8Add => ("fadd", 2),
        F32x4Sub | F64x2Sub | F32x16Sub => ("fsub", 2),
        F32x4Mul | F64x2Mul | F32x16Mul | F64x8Mul => ("fmul", 2),
        F32x16Fma | F64x8Fma => ("@fma", 3),
        F32x4Div | F64x2Div | F32x16Div => ("fdiv", 2),
        F32x4Min | F64x2Min => ("@minimum", 2),
        F32x4Max | F64x2Max => ("@maximum", 2),
        I8x16MinS | I16x8MinS | I32x4MinS => ("@smin", 2),
        I8x16MinU | I16x8MinU | I32x4MinU => ("@umin", 2),
        I8x16MaxS | I16x8MaxS | I32x4MaxS => ("@smax", 2),
        I8x16MaxU | I16x8MaxU | I32x4MaxU => ("@umax", 2),
        F32x4Neg | F64x2Neg => ("fneg", 1),
        F32x4Abs | F64x2Abs | F32x16Abs => ("@fabs", 1),
        I8x16Abs | I16x8Abs | I32x4Abs | I64x2Abs => ("@abs", 1),
        F32x4Sqrt | F64x2Sqrt => ("@sqrt", 1),
        F32x4Ceil | F64x2Ceil => ("@ceil", 1),
        F32x4Floor | F64x2Floor => ("@floor", 1),
        F32x4Trunc | F64x2Trunc => ("@trunc", 1),
        F32x4Nearest | F64x2Nearest => ("@roundeven", 1),
        _ => return None,
    })
}

/// Answers the comparison of LLVM the function `name` of the vector set
/// applies to each pair of lanes, whose truth fills its lane with ones.
const fn compared(name: vector::Name) -> Option<&'static str> {
    use vector::Name::*;
    Some(match name {
        I8x16Eq | I16x8Eq | I32x4Eq | I64x2Eq => "icmp eq",
        I8x16Ne | I16x8Ne | I32x4Ne | I64x2Ne => "icmp ne",
        I8x16LtS | I16x8LtS | I32x4LtS | I64x2LtS => "icmp slt",
        I8x16LtU | I16x8LtU | I32x4LtU => "icmp ult",
        I8x16GtS | I16x8GtS | I32x4GtS | I64x2GtS => "icmp sgt",
        I8x16GtU | I16x8GtU | I32x4GtU => "icmp ugt",
        I8x16LeS | I16x8LeS | I32x4LeS | I64x2LeS => "icmp sle",
        I8x16LeU | I16x8LeU | I32x4LeU => "icmp ule",
        I8x16GeS | I16x8GeS | I32x4GeS | I64x2GeS => "icmp sge",
        I8x16GeU | I16x8GeU | I32x4GeU => "icmp uge",
        F32x4Eq | F64x2Eq => "fcmp oeq",
        F32x4Ne | F64x2Ne | F32x16Ne => "fcmp une",
        F32x4Lt | F64x2Lt | F32x16Lt => "fcmp olt",
        F32x4Gt | F64x2Gt => "fcmp ogt",
        F32x4Le | F64x2Le => "fcmp ole",
        F32x4Ge | F64x2Ge => "fcmp oge",
        _ => return None,
    })
}

/// Answers the lanes, the element type of LLVM and the suffix its
/// intrinsics take of the vector of the function `name` of the vector set,
/// read from the lanes its name opens with.
fn shape(name: vector::Name) -> Option<(usize, &'static str, &'static str)> {
    let name = format!("{name:?}");
    let shapes = [
        ("I8x16", 16, "i8", "i8"),
        ("I16x8", 8, "i16", "i16"),
        ("I32x4", 4, "i32", "i32"),
        ("I64x2", 2, "i64", "i64"),
        ("F32x4", 4, "float", "f32"),
        ("F64x2", 2, "double", "f64"),
        ("V128", 2, "i64", "i64"),
    ];
    let shape = shapes.into_iter().find(|it| name.starts_with(it.0))?;
    Some((shape.1, shape.2, shape.3))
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
