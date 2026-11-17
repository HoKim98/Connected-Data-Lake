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
use ::core::{
    array::from_fn,
    f64::consts::{FRAC_1_SQRT_2, PI},
    iter::successors,
    mem::{offset_of, replace, take},
    slice::from_ref,
    str::FromStr,
};

use ::polyasm_plugin_cipher::{self as cipher, consts::NAMESPACE as CIPHER};
use ::polyasm_plugin_math::{self as math, consts::NAMESPACE as MATH};
use ::polyasm_plugin_matrix::{self as matrix, consts::NAMESPACE as MATRIX};
use ::polyasm_plugin_memory::{self as memory, consts::NAMESPACE as MEMORY};
use ::polyasm_plugin_vector::{self as vector, consts::NAMESPACE as VECTOR};
use ::polytime_core::{
    Result,
    consts::{GAP, PAGE},
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Data, Extension,
        Families, Hint, Import, Instruction, Label, Program, Record, Register,
        Type, Unary, Value,
    },
    machine::Native,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    consts::{
        AHEAD, ARCHITECTURES, ATTRIBUTES, BAND, BLOCK, BULK, CHAINS, EXP_BOUND,
        EXPONENTIAL, FAR, FETCHED, FOLDS, GLOBALS, GROUP, HALVED, HELD, HINT,
        INDICES, INVERSE_PI, LANES, LINE, LOGARITHM, METADATA, NAME, NAMESPACE,
        NARROW, NARROWEST, NATIVE, PACKED, PAIRED, PANEL, PASS, POWER, POWERS,
        REACH, ROWS, RUNS, SELF, SERIES, SETS, SHIFTED, SHORT, SINE, SPLIT,
        STRANDS, STREAM, STREAMED, TILE, TURNED, V128, WAVE, WAVES, WIDE,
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
/// machine. The module
/// defines the records `native` names, each with the function `@e<k>` that
/// enters the record of ordinal `k` over the passed words, and declares every
/// other record but the records of the memory and the vector sets and the
/// products, dot products and sums of the matrix set the machine accelerates,
/// which it writes as internal copies of vector code, and of the math set,
/// which it writes as internal copies of their bodies, the binary32
/// exponential, sine and cosine as code over binary32 values and the binary32
/// power as binary64 code over binary32 values, and keeps every variant of a
/// function the vectorizer of LLVM calls.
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
    let (imports, hints, data) =
        (&program.imports, &program.hints, &program.data);
    let mut writer = Writer {
        imports,
        hints,
        data,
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
        let product = writer.spelled::<matrix::Name>(k, each, MATRIX);
        writer.spelled::<memory::Name>(k, each, MEMORY).is_some()
            || writer.spelled::<vector::Name>(k, each, VECTOR).is_some()
            || writer.spelled::<cipher::Name>(k, each, CIPHER)
                == Some(cipher::Name::Crc32)
            || product.and_then(self::product).is_some()
            || product.and_then(self::sums).is_some()
    });
    writer.sets = sets.collect();
    let kinds = (0..).zip(&program.records).map(|(k, each)| {
        let function = writer.spelled::<math::Name>(k, each, MATH);
        let product = writer.spelled::<matrix::Name>(k, each, MATRIX);
        [
            matches!(
                function,
                Some(
                    math::Name::ExpF32
                        | math::Name::SinF32
                        | math::Name::CosF32
                        | math::Name::PowF32
                )
            ),
            product.and_then(self::product).is_some(),
        ]
    });
    let kinds: Vec<_> = kinds.collect();
    let widest = program.records.iter().map(|each| {
        let callees = each.body.iter().filter_map(|it| match *it {
            Instruction::Call { record, .. } => kinds.get(record.to_usize()),
            _ => None,
        });
        let fold = |[a, b]: [bool; 2], &[c, d]: &[bool; 2]| [a || c, b || d];
        callees.fold([false; 2], fold) == [true, false]
    });
    writer.widest = widest.collect();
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
    if !writer.used.is_empty() {
        let used: Vec<_> = writer.used.iter().cloned().collect();
        out += &format!(
            "@llvm.compiler.used = appending global [{} x ptr] [{}], \
             section \"llvm.metadata\"\n",
            used.len(),
            used.join(", ")
        );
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
    /// The bytes linear memory holds on entry.
    data: &'p [Data],
    /// The native spelling of the module.
    native: Option<Spelling<'p>>,
    /// The count of records of the program.
    records: usize,
    /// The count of globals of the program.
    globals: usize,
    /// Whether each record holds a function of the memory or the vector set,
    /// a product, a dot product or a sum of the matrix set or the CRC-32 of
    /// the cipher set the machine accelerates, which every caller holds an
    /// internal copy of.
    sets: Vec<bool>,
    /// Whether each record calls the binary32 exponential, sine, cosine or
    /// power of the math set the machine accelerates and zero products of the
    /// matrix set, which LLVM writes in vectors of 512 bits.
    widest: Vec<bool>,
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
    /// The declaration of each row the program calls, and the function each
    /// long dot product or sum of the matrix set calls.
    rows: BTreeSet<String>,
    /// The variants of functions the vectorizer of LLVM calls, which the
    /// module keeps.
    used: BTreeSet<String>,
}

/// One loop of a record, which the native spelling writes as a function of an
/// extension set.
#[derive(Clone, Debug)]
struct Looped {
    /// The index of the jump back that closes the loop.
    last: usize,
    /// The landing of the loop and the landing its one branch leaves to.
    labels: [Label; 2],
    /// The state, the step of the next element and the step past the last
    /// element, which the loop reads.
    reads: [Register; 3],
    /// The next state and the next step, which the code past the loop reads.
    writes: [Register; 2],
    /// The path to the landing the branch leaves to, past the call.
    leave: Vec<Instruction>,
    /// The function of the set the loop runs.
    function: Function,
}

/// The function of an extension set one loop of a record runs.
#[derive(Clone, Debug)]
enum Function {
    /// The CRC-32 of the cipher set over the bytes from the address the step
    /// holds on, each read `offset` past its address.
    Crc32 { offset: u64 },
    /// The `reduce_f64` of the vector set by addition over the `zip_f64` by
    /// multiplication of two runs of binary64 elements, from the state on:
    /// element `i` of run `k` read `offsets[k]` past the 32-bit address
    /// `bases[k] + 8 i`, for each index `i` from the step on.
    Products {
        bases: [Register; 2],
        offsets: [u64; 2],
    },
    /// The `sum_i32` of the matrix set over the `gather_u32` of the vector
    /// set, from the state on: the 32-bit index at the address the step holds
    /// read `offsets[0]` past it, the element it names below the count
    /// `bases[1]` at the 32-bit address `bases[0] + 4 index` read
    /// `offsets[1]` past it, and an index of the count or more running the
    /// instructions `stop` of the record, which end in its trap.
    Gather {
        bases: [Register; 2],
        offsets: [u64; 2],
        stop: Vec<Instruction>,
    },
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
        let product = self.spelled(k, record, MATRIX);
        let leaf =
            leaf || product.is_some_and(|name| self.matrix(name, record));
        let crc = self.spelled(k, record, CIPHER);
        let leaf = leaf || crc.is_some_and(|name| self.cipher(name, record));
        let function = self.spelled(k, record, MATH);
        let exp = function == Some(math::Name::ExpF32);
        let leaf = leaf || (exp && self.exponential(record));
        let leaf =
            leaf || function.is_some_and(|it| self.trigonometric(it, record));
        let pow = function == Some(math::Name::PowF32);
        let leaf = leaf || (pow && self.power(record));
        let unspelled = spelled.is_none() && lanes.is_none() && !math;
        let unspelled = unspelled && product.is_none() && crc.is_none();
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
        let crcs = match self.native {
            Some(_) => self::crcs(&body, &once, self.data),
            None => BTreeMap::new(),
        };
        let (mut calls, mut past) = (0_u32, 0);
        for (i, instruction) in body.iter().enumerate().filter(|_| !engine) {
            if i < past {
                continue;
            }
            if let Some(crc) = crcs.get(&i) {
                self.crc(crc)?;
                past = crc.last + 1;
                continue;
            }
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
        // the extension-set names the work calls.
        let group = match (leaf || math, self.widest.get(k)) {
            (true, _) => 1,
            (false, Some(true)) => 2,
            (false, _) => 0,
        };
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
    /// past the end of linear memory traps, a copy or a fill moves as
    /// [`Writer::bulk`] writes it, a comparison reads runs of `WIDE` bytes
    /// as [`Writer::comparison`] writes it, and a search reads runs of
    /// `LANES` bytes as vectors, the last run over bytes before it where the
    /// region spans more than one run, and a shorter region in one run
    /// inside linear memory or byte by byte; a search of a substring of four
    /// bytes or more compares each candidate over its first and last words of
    /// four bytes, then in words of four bytes between them, the last word
    /// over bytes before it.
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
                let from = match name {
                    Name::Fill => self.narrow(p[1], "i8"),
                    _ => {
                        let from = self.wide(p[1]);
                        self.inside(&from, &n, &bytes)
                    }
                };
                self.bulk(name, &to, &from, &n);
                "  ret void\n".to_string()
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

    /// Writes the body of the record of the function `name` of the cipher
    /// set as the native code of its function, and answers whether the
    /// record takes the state, the address and the count of the bytes of the
    /// CRC-32 and answers its state, whose record otherwise runs its body:
    /// the CRC-32 calls the function the byte loop of a table CRC calls, over
    /// its bytes inside linear memory.
    fn cipher(&mut self, name: cipher::Name, record: &Record) -> bool {
        let (p, results) = (&record.parameters[..], &record.results[..]);
        if name != cipher::Name::Crc32 || (p.len(), results.len()) != (3, 1) {
            return false;
        }
        let (at, n) = (self.wide(p[1]), self.wide(p[2]));
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let pointer = self.read(&at, &n, &bytes);
        let state = self.get(p[0]);
        let call = format!("call i32 @{CIPHER}.crc32(i32 {state}, ptr");
        let value = self.temp(&format!("{call} {pointer}, i64 {n})"));
        self.rows.insert(self::crc32());
        self.end(&format!("ret i32 {value}"));
        true
    }

    /// Writes the body of the record of the function `name` of the vector
    /// set as one operation of LLVM over the vectors of its lanes, and
    /// answers whether the record takes the lanes of each vector as its
    /// parameters and answers the lanes of one vector, or takes the address
    /// of the vector it answers and of each vector it reads, as the Rust ABI
    /// of PolyASM passes them, whose record otherwise runs its body.
    fn vector(&mut self, name: vector::Name, record: &Record) -> bool {
        let (p, results) = (&record.parameters[..], &record.results[..]);
        if results.is_empty() {
            return self.pointed(name, p);
        }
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
        let suffix = match ty.float() {
            true => self::suffix(ty),
            false => element.as_str(),
        };
        let answer = self.operation(op, (&v, lanes, suffix), &operands);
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

    /// Writes the body of the record of the product `name` of the matrix set as
    /// vector code over linear memory, and answers whether the record takes the
    /// address of its shape and the address and the count of each of its three
    /// slices, whose record otherwise runs its body. A slice past the end
    /// of linear memory and a shape whose cells reach past their slices trap
    /// before the product runs, as the engine traps. A product of floats of
    /// `SHORT` rows or more, of columns that fill the vectors of
    /// `LINE` bytes of the wide tile of `TILE` or more, under `STREAMED`
    /// bytes of `b`, of rows of `c` apart calls the function [`self::tiled`]
    /// answers, as a product of binary32 elements of fewer rows does over
    /// more than one line of columns and one run of `BLOCK` bytes at most.
    /// Each panel of `PANEL` rows of the depth copies the runs of `BLOCK` bytes
    /// of `b` into the frame, each copy fetching the two lines of its row past
    /// the next run of `BLOCK` bytes ahead, for a product of `PACKED` rows or
    /// more, over `STREAMED` bytes of `b` or more or of rows of `b` off the
    /// bounds of lines and a multiple of `SETS` bytes apart, which every other
    /// reads straight, and each band of `BAND`
    /// rows of `a` adds the products of the panel into the runs of `c`, for
    /// fewer than `PACKED` rows over `SHIFTED` runs or more its first run
    /// ending on the bound of a line of the first row of `b`, the most of
    /// `ROWS` rows of `c` at once that fit, over loads and stores masked to the
    /// columns, each cell summing its products in order from zero, as the body
    /// sums them; a product of fewer than `SHORT` rows over more than one run,
    /// or of rows that share cells of `c`, sums each row in that order straight
    /// over the rows of `b`, `RUNS` runs at once, or half as many where they
    /// cover the columns left, the rows in order, two rows that share zero
    /// cells at once over the same loads of `b`, over `STREAMED` bytes of `b`
    /// or more `STREAM` rows of `b` a pass for integers, each pass after the
    /// first reading its runs of `c` back, and through the function
    /// [`self::streamed`] answers for floats. A product of `NARROWEST` to fewer
    /// than `NARROW` columns copies each column of `b` apart from its next
    /// element into the frame and sums each cell in vectors of `BLOCK` bytes,
    /// then their lanes.
    /// A product whose columns fill one line of `LINE` bytes and whose depth
    /// does too where it has `NARROWEST` to fewer than `NARROW` columns runs a
    /// second copy of these paths over vectors of `LINE` bytes, which sums the
    /// rows of every product of `NARROWEST` columns or more as for `NARROW`
    /// columns or more, the streamed rows of floats as of integers and each
    /// copy of a panel with zero fetches ahead. A
    /// product of a power of two columns from two to a quarter of the elements
    /// of a line, or of half of them over more than the
    /// first count of `ROWS` rows, whose rows of `b` follow each other in one
    /// run of a line or more runs the path [`self::folded`] answers, and the
    /// second copy calls for a product of the first count of `ROWS` rows at
    /// most over cells apart, from its panels on, and for a product of fewer
    /// rows and fewer than `NARROWEST` columns, from its thin path on, the
    /// function of the module of its element type whose paths [`self::rowed`]
    /// answers, one for each count of rows. A product of one row, one column
    /// and a depth of one writes its one product at once. Each product of
    /// floats joins its sum in one fused multiply-add. A product of one column,
    /// fewer rows than the first count of `ROWS` and a depth of `BLOCK` bytes
    /// or more whose rows of `b` follow each other calls the function
    /// [`self::dots`] answers. Every other product of binary64 or integer
    /// elements calls the function `@z` of its element type, which holds the
    /// frame of the panels and every path past the one product, so a caller
    /// of the record carries neither that frame nor the setup of those paths;
    /// the binary32 products keep these paths inline, where a caller in a
    /// loop computes their setup once, and sum the rows of `c` in the groups
    /// of `PAIRED` in place of `ROWS`.
    fn matrix(&mut self, name: matrix::Name, record: &Record) -> bool {
        let p = &record.parameters[..];
        let Some(ty) = self::product(name) else {
            return self::sums(name).is_some_and(|it| self.dot(it, record));
        };
        if p.len() != 7 || !record.results.is_empty() {
            return false;
        }
        let (e, suffix) = (self::name(ty), self::suffix(ty));
        let (size, word) = (u64::from(width(ty) / 8), self::name(p[0].ty));
        let v = format!("<{} x {e}>", BLOCK / size);
        let panel = format!("%zpanel = alloca [{PANEL} x {v}], align 64");
        let outlined = ty != Type::F32;
        if !outlined {
            self.line(&panel);
        }
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let (at, span) = (self.wide(p[0]), 6 * width(p[0].ty) / 8);
        let shape = self.read(&at, &span.to_string(), &bytes);
        let [rows, columns, depth, across, down, to] = from_fn(|i| {
            let at = format!("getelementptr {word}, ptr {shape}, i64 {i}");
            let at = self.temp(&at);
            let load = format!("load {word}, ptr {at}, align 1, !tbaa !5");
            let value = self.temp(&load);
            self.word(p[0].ty, &value)
        });
        let [(pa, a), (pb, b), (pc, c)] = from_fn(|i| {
            let (at, count) =
                (self.wide(p[2 * i + 1]), self.wide(p[2 * i + 2]));
            let (n, over) = self.overflow("mul", &count, &size.to_string());
            self.guard(&over);
            (self.read(&at, &n, &bytes), count)
        });
        let lines = self.temp(&format!("icmp ne i64 {rows}, 0"));
        let wide = self.temp(&format!("icmp ne i64 {columns}, 0"));
        let cells = self.temp(&format!("and i1 {lines}, {wide}"));
        let deep = self.temp(&format!("icmp ne i64 {depth}, 0"));
        let sums = self.temp(&format!("and i1 {cells}, {deep}"));
        let reaches = [
            (&cells, &rows, &to, &columns, &c),
            (&sums, &rows, &across, &depth, &a),
            (&sums, &depth, &down, &columns, &b),
        ];
        for (used, count, stride, extent, n) in reaches {
            let first = self.temp(&format!("sub i64 {count}, 1"));
            let last = self.temp(&format!("sub i64 {extent}, 1"));
            let (start, long) = self.overflow("mul", &first, stride);
            let (end, past) = self.overflow("add", &start, &last);
            let outside = self.temp(&format!("icmp uge i64 {end}, {n}"));
            let past = self.temp(&format!("or i1 {long}, {past}"));
            let past = self.temp(&format!("or i1 {past}, {outside}"));
            let past = self.temp(&format!("and i1 {used}, {past}"));
            self.guard(&past);
        }
        let one = self.temp(&format!("icmp eq i64 {columns}, 1"));
        let along = self.temp(&format!("icmp eq i64 {down}, 1"));
        let dots = self.temp(&format!("and i1 {one}, {along}"));
        let held = self.temp(&format!("icmp ult i64 {rows}, {}", ROWS[0]));
        let dots = self.temp(&format!("and i1 {dots}, {held}"));
        let spanned = BLOCK / size;
        let spanned = self.temp(&format!("icmp uge i64 {depth}, {spanned}"));
        let dots = self.temp(&format!("and i1 {dots}, {spanned}"));
        self.fork(&dots, "mvcall", "");
        let names =
            [&rows, &columns, &depth, &across, &down, &to, &pa, &pb, &pc];
        let names = names.map(String::clone);
        let product = match ty.float() {
            true => format!(
                "call {e} @llvm.fma.{suffix}({e} %ua, {e} %ub, {e} 0.0)"
            ),
            false => format!("mul {e} %ua, %ub"),
        };
        let single = |[pa, pb, pc]: [&str; 3]| {
            format!(
                "uone:\n  %ua = load {e}, ptr {pa}, align 1, !tbaa !5\n  \
                 %ub = load {e}, ptr {pb}, align 1, !tbaa !5\n  \
                 %uc = {product}\n  \
                 store {e} %uc, ptr {pc}, align 1, !tbaa !5\n  ret void\n"
            )
        };
        let mvcall = format!(
            "mvcall:\n  call void @m{suffix}(ptr {pa}, ptr {pb}, ptr {pc}, \
             i64 {rows}, i64 {depth}, i64 {across}, i64 {to})\n  ret void\n"
        );
        let held = match outlined {
            true => {
                let cells = self.temp(&format!("mul i64 {rows}, {columns}"));
                let cells = self.temp(&format!("mul i64 {cells}, {depth}"));
                let alone = self.temp(&format!("icmp eq i64 {cells}, 1"));
                self.fork(&alone, "uone", "");
                let passed = [&rows, &columns, &depth, &across, &down, &to];
                let passed = passed.map(|it| format!(", i64 {it}")).concat();
                self.line(&format!(
                    "call void @z{suffix}(ptr {pa}, ptr {pb}, ptr {pc}{passed})"
                ));
                self.end("ret void");
                self.text += &(single([&pa, &pb, &pc]) + &mvcall);
                self.open = true;
                Some((take(&mut self.text), replace(&mut self.count, 0)))
            }
            false => None,
        };
        let params = [
            "%rows", "%columns", "%depth", "%across", "%down", "%to", "%pa",
            "%pb", "%pc",
        ];
        let [rows, columns, depth, across, down, to, pa, pb, pc] =
            match outlined {
                true => params.map(String::from),
                false => names,
            };
        let few = u64::from(LINE) / size;
        let sizes: &[u64] = if outlined { &ROWS } else { &PAIRED };
        let fit = self.temp(&format!("icmp ule i64 {columns}, {few}"));
        let pair = self.temp(&format!("sub i64 {columns}, {NARROWEST}"));
        let span = NARROW - NARROWEST;
        let thin = self.temp(&format!("icmp ult i64 {pair}, {span}"));
        let deep = self.temp(&format!("icmp ugt i64 {depth}, {few}"));
        let dot = self.temp(&format!("and i1 {thin}, {deep}"));
        let line = self.temp(&format!("select i1 {dot}, i1 false, i1 {fit}"));
        let folds: Vec<u64> = successors(Some(2), |c| Some(2 * c))
            .take_while(|c| 2 * c <= few)
            .collect();
        let cases: String = folds
            .iter()
            .map(|c| format!("i64 {c}, label %f{c} "))
            .collect();
        self.line(&format!("%fdown = icmp eq i64 {down}, {columns}"));
        self.line(&format!("%fspan = mul i64 {depth}, {columns}"));
        self.line(&format!("%fdeep = icmp uge i64 %fspan, {few}"));
        self.line("%fgo = and i1 %fdown, %fdeep");
        self.line("br i1 %fgo, label %fs, label %fno");
        self.text += &format!(
            "fs:\n  switch i64 {columns}, label %fno [ {cases}]\nfno:\n  \
             br i1 {line}, label %Zstart, label %zstart\n"
        );
        let parts = (e, suffix, size, ty.float());
        let shape = [&rows, &depth, &across, &to, &pa, &pb, &pc];
        for &c in &folds {
            self.text +=
                &self::folded(c, few, parts, shape.map(String::as_str));
        }
        self.text += "fdone:\n  ret void\n";
        self.text += &single([&pa, &pb, &pc]);
        if !outlined {
            self.text += &mvcall;
        }
        self.rows.insert(self::dots(ty));
        for (copy, lanes) in [(false, BLOCK / size), (true, few)] {
            let v = format!("<{lanes} x {e}>");
            let mask = format!("<{lanes} x i1>");
            let float = ty.float();
            let add = |ty: &str, of: &str, [x, y, sum]: [&str; 3]| match float {
                true => format!(
                    "  {sum}1 = call {ty} @llvm.fma.{of}({ty} {x}, {ty} {y}, \
                     {ty} {sum})\n"
                ),
                false => format!(
                    "  {sum}p = mul {ty} {x}, {y}\n  \
                     {sum}1 = add {ty} {sum}, {sum}p\n"
                ),
            };
            let vector = format!("v{lanes}{suffix}");
            let bits = |to: &str, left: &str| {
                format!(
                    "  {to}n = call i64 @llvm.umin.i64(i64 {left}, \
                     i64 {lanes})\n  \
                     {to}h = shl i64 -1, {to}n\n  \
                     {to}l = xor i64 {to}h, -1\n  \
                     {to}t = trunc i64 {to}l to i{lanes}\n  \
                     {to} = bitcast i{lanes} {to}t to {mask}\n"
                )
            };
            let splat = format!("<{lanes} x i32> zeroinitializer");
            let masked = format!("v{lanes}{suffix}.p0");
            let (chunk, sum) =
                (PANEL * lanes, ["add", "fadd"][usize::from(float)]);
            let (stride, below) =
                (lanes * size, [NARROW, NARROWEST][usize::from(copy)]);
            let (flags, seed) = match float {
                true => ("reassoc ", format!("{e} -0.0, ")),
                false => ("", String::new()),
            };
            let [mut groups, mut thin] = [const { String::new() }; 2];
            let [mut x, mut y, mut xg, mut yg] = [const { String::new() }; 4];
            for (g, count) in (0..).zip(sizes.iter().copied()) {
                let [mut head, mut start, mut vectors, mut lines] =
                    [const { String::new() }; 4];
                let [mut sums, mut narrow, mut puts, mut keep] =
                    [const { String::new() }; 4];
                for q in 0..count {
                    let acc = format!("%xacc{q}");
                    let row = |r: &str, k: &str, j: &str| {
                        format!(
                            "  %xq{q} = add i64 %{r}, {q}\n  \
                             %xra{q} = mul i64 %xq{q}, {across}\n  \
                             %xrc{q} = mul i64 %xq{q}, {to}\n  \
                             %xab{q} = add i64 %xra{q}, %{k}\n  \
                             %xap{q} = getelementptr {e}, ptr {pa}, \
                             i64 %xab{q}\n  \
                             %xci{q} = add i64 %xrc{q}, %{j}\n  \
                             %xcb{q} = mul i64 %xci{q}, {size}\n  \
                             %xcp{q} = getelementptr i8, ptr {pc}, \
                             i64 %xcb{q}\n"
                        )
                    };
                    head += &(row("zr", "zk", "zj")
                        + &format!(
                            "  %xc{q} = call {v} \
                             @llvm.masked.load.{masked}(ptr align 1 %xcp{q}, \
                             {mask} %zmask, {v} zeroinitializer), !tbaa !5\n  \
                             %xs{q} = select i1 %zfirst, {v} zeroinitializer, \
                             {v} %xc{q}\n"
                        ));
                    start += &row("nr", "nk", "nm");
                    vectors += &format!(
                        "  {acc} = phi {v} [ %xs{q}, %xline ], \
                         [ {acc}1, %xsum ]\n"
                    );
                    lines += &format!(
                        "  {acc} = phi {v} [ zeroinitializer, %xline ], \
                         [ {acc}1, %xsum ]\n"
                    );
                    let at = format!(
                        "  %xip{q} = getelementptr {e}, ptr %xap{q}, \
                         i64 %xi\n"
                    );
                    sums += &(at.clone()
                        + &format!(
                            "  %xia{q} = load {e}, ptr %xip{q}, align 1, \
                             !tbaa !5\n  \
                             %xas{q} = insertelement {v} poison, {e} %xia{q}, \
                             i64 0\n  \
                             %xav{q} = shufflevector {v} %xas{q}, {v} poison, \
                             {splat}\n"
                        )
                        + &add(
                            &v,
                            &vector,
                            [&format!("%xav{q}"), "%xb", &acc],
                        ));
                    narrow +=
                        &(at + &format!(
                            "  %xav{q} = call {v} \
                             @llvm.masked.load.{masked}(ptr align 1 %xip{q}, \
                             {mask} %xmask, {v} zeroinitializer), !tbaa !5\n"
                        ) + &add(
                            &v,
                            &vector,
                            [&format!("%xav{q}"), "%xb", &acc],
                        ));
                    puts += &format!(
                        "  call void @llvm.masked.store.{masked}({v} {acc}, \
                         ptr align 1 %xcp{q}, {mask} %zmask), !tbaa !5\n"
                    );
                    keep += &format!(
                        "  %xred{q} = call {flags}{e} \
                         @llvm.vector.reduce.{sum}.{vector}(\
                         {seed}{v} {acc})\n  \
                         %xold{q} = load {e}, ptr %xcp{q}, align 1, \
                         !tbaa !5\n  \
                         %xbase{q} = select i1 %nfirst, {e} zeroinitializer, \
                         {e} %xold{q}\n  \
                         %xtot{q} = {sum} {e} %xbase{q}, %xred{q}\n  \
                         store {e} %xtot{q}, ptr %xcp{q}, align 1, !tbaa !5\n"
                    );
                }
                let group = format!(
                    "\nxline:\n{head}  br label %xk\nxk:\n  \
                     %xi = phi i64 [ 0, %xline ], [ %xi1, %xsum ]\n{vectors}  \
                     %xkend = icmp eq i64 %xi, %zkn\n  \
                     br i1 %xkend, label %xput, label %xsum\nxsum:\n  \
                     %xbo = mul i64 %xi, %zstride\n  \
                     %xbp = getelementptr i8, ptr %zbase, i64 %xbo\n  \
                     %xb = call {v} @llvm.masked.load.{masked}(ptr align 1 \
                     %xbp, {mask} %zmask, {v} zeroinitializer), \
                     !tbaa !5\n{sums}  \
                     %xi1 = add i64 %xi, 1\n  \
                     br label %xk, !llvm.loop !8\nxput:\n{puts}  \
                     %xr1 = add i64 %zr, {count}\n  br label %zrow"
                );
                let xbits = bits("%xmask", "%xleft");
                let one = format!(
                    "\nxline:\n{start}  br label %xk\nxk:\n  \
                     %xi = phi i64 [ 0, %xline ], [ %xi1, %xsum ]\n{lines}  \
                     %xkend = icmp uge i64 %xi, %nkn\n  \
                     br i1 %xkend, label %xput, label %xsum\nxsum:\n  \
                     %xleft = sub i64 %nkn, %xi\n{xbits}  \
                     %xbp = getelementptr {e}, ptr %nbase, i64 %xi\n  \
                     %xb = call {v} @llvm.masked.load.{masked}(ptr align 1 \
                     %xbp, {mask} %xmask, {v} zeroinitializer), !tbaa !5\n\
                     {narrow}  \
                     %xi1 = add i64 %xi, {lanes}\n  \
                     br label %xk, !llvm.loop !8\nxput:\n{keep}  \
                     %xr1 = add i64 %nr, {count}\n  br label %nrow"
                );
                groups += &group
                    .replace("%x", &format!("%x{g}"))
                    .replace("\nx", &format!("\nx{g}"));
                thin += &one
                    .replace("%x", &format!("%y{g}"))
                    .replace("\nx", &format!("\ny{g}"));
                x += &format!(", [ %x{g}r1, %x{g}put ]");
                y += &format!(", [ %y{g}r1, %y{g}put ]");
                let last = g + 1 == sizes.len();
                for (text, z, r, end, it) in [
                    (&mut xg, 'z', "zr", "%zilast", 'x'),
                    (&mut yg, 'n', "nr", rows.as_str(), 'y'),
                ] {
                    let next = match last {
                        true => format!("{it}{g}line"),
                        false => format!("{z}g{}", g + 1),
                    };
                    *text += &format!(
                        "{z}g{g}:\n  %{z}g{g}e = add i64 %{r}, {count}\n  \
                         %{z}g{g}f = icmp ule i64 %{z}g{g}e, {end}\n  \
                         br i1 %{z}g{g}f, label %{it}{g}line, label %{next}\n"
                    );
                }
            }
            let block = |count: u64, q: &str, pair: bool| {
                let [mut runs, mut accs, mut loads, mut stores] =
                    [const { String::new() }; 4];
                let [mut olds, mut second] = [const { String::new() }; 2];
                if pair {
                    second = format!(
                        "  %s{q}bai = add i64 %sra2, %s{q}i\n  \
                         %s{q}bab = mul i64 %s{q}bai, {size}\n  \
                         %s{q}bap = getelementptr i8, ptr {pa}, \
                         i64 %s{q}bab\n  \
                         %s{q}ba = load {e}, ptr %s{q}bap, align 1, \
                         !tbaa !5\n  \
                         %s{q}bs = insertelement {v} poison, {e} %s{q}ba, \
                         i64 0\n  \
                         %s{q}bv = shufflevector {v} %s{q}bs, {v} poison, \
                         {splat}\n"
                    );
                }
                for u in 0..count {
                    let at = u * lanes;
                    runs += &format!(
                        "  %s{q}j{u} = add i64 %sj, {at}\n  \
                         %s{q}bq{u} = getelementptr {e}, ptr {pb}, \
                         i64 %s{q}j{u}\n  \
                         %s{q}left{u} = call i64 @llvm.usub.sat.i64(\
                         i64 {columns}, i64 %s{q}j{u})\n"
                    );
                    let m = format!("%s{q}mask{u}");
                    runs += &bits(&m, &format!("%s{q}left{u}"));
                    loads += &format!(
                        "  %s{q}bp{u} = getelementptr {e}, ptr %s{q}bq{u}, \
                         i64 %s{q}br\n  \
                         %s{q}b{u} = call {v} @llvm.masked.load.{masked}(ptr \
                         align 1 %s{q}bp{u}, {mask} {m}, \
                         {v} zeroinitializer), !tbaa !5\n"
                    );
                    let b = format!("%s{q}b{u}");
                    let sides = [
                        ("acc", 'c', 'o', 'c', "src", "av"),
                        ("bcc", 'd', 'd', 'e', "src2", "bv"),
                    ];
                    let lines = sides.into_iter().take(1 + usize::from(pair));
                    for (acc, c, o, w, row, av) in lines {
                        let acc = format!("%s{q}{acc}{u}");
                        accs += &format!(
                            "  {acc} = phi {v} [ zeroinitializer, \
                             %s{q}block ], [ %s{q}{c}{u}, %s{q}old ], \
                             [ {acc}1, %s{q}sum ]\n"
                        );
                        olds += &format!(
                            "  %s{q}{o}i{u} = add i64 %{row}, %s{q}j{u}\n  \
                             %s{q}{o}b{u} = mul i64 %s{q}{o}i{u}, {size}\n  \
                             %s{q}{o}p{u} = getelementptr i8, ptr {pc}, \
                             i64 %s{q}{o}b{u}\n  \
                             %s{q}{c}{u} = call {v} \
                             @llvm.masked.load.{masked}(ptr align 1 \
                             %s{q}{o}p{u}, {mask} {m}, {v} zeroinitializer), \
                             !tbaa !5\n"
                        );
                        let av = format!("%s{q}{av}");
                        loads += &add(&v, &vector, [&av, &b, &acc]);
                        stores += &format!(
                            "  %s{q}{w}i{u} = add i64 %{row}, %s{q}j{u}\n  \
                             %s{q}{w}b{u} = mul i64 %s{q}{w}i{u}, {size}\n  \
                             %s{q}{w}p{u} = getelementptr i8, ptr {pc}, \
                             i64 %s{q}{w}b{u}\n  \
                             call void @llvm.masked.store.{masked}({v} \
                             {acc}, ptr align 1 %s{q}{w}p{u}, {mask} {m}), \
                             !tbaa !5\n"
                        );
                    }
                }
                format!(
                    "s{q}block:\n{runs}  \
                     br i1 %sfirst, label %s{q}k, label %s{q}old\n\
                     s{q}old:\n{olds}  br label %s{q}k\ns{q}k:\n  \
                     %s{q}i = phi i64 [ %sfrom, %s{q}block ], \
                     [ %sfrom, %s{q}old ], [ %s{q}i1, %s{q}sum ]\n{accs}  \
                     %s{q}kend = icmp eq i64 %s{q}i, %sstop\n  \
                     br i1 %s{q}kend, label %s{q}put, label %s{q}sum\n\
                     s{q}sum:\n  %s{q}ai = add i64 %sra, %s{q}i\n  \
                     %s{q}ab = mul i64 %s{q}ai, {size}\n  \
                     %s{q}ap = getelementptr i8, ptr {pa}, i64 %s{q}ab\n  \
                     %s{q}aa = load {e}, ptr %s{q}ap, align 1, !tbaa !5\n  \
                     %s{q}as = insertelement {v} poison, {e} %s{q}aa, i64 0\n  \
                     %s{q}av = shufflevector {v} %s{q}as, {v} poison, \
                     {splat}\n{second}  \
                     %s{q}br = mul i64 %s{q}i, {down}\n{loads}  \
                     %s{q}i1 = add i64 %s{q}i, 1\n  \
                     br label %s{q}k, !llvm.loop !8\ns{q}put:\n{stores}  \
                     %s{q}next = add i64 %sj, {}\n  br label %scol\n",
                    count * lanes
                )
            };
            let [wide, half, pwide, phalf] = [
                (RUNS, "", false),
                (RUNS / 2, "q", false),
                (RUNS, "p", true),
                (RUNS / 2, "v", true),
            ]
            .map(|(count, q, pair)| match pair && !outlined {
                true => String::new(),
                false => block(count, q, pair),
            });
            let [pairs, joins, fork, step] = match outlined {
                true => [
                    format!(
                        "  %sra2 = add i64 %sra, {across}\n  \
                         %src2 = add i64 %src, {to}\n  \
                         %sr2 = add i64 %sr, 2\n  \
                         %spair0 = icmp ule i64 %sr2, {rows}\n  \
                         %spair = select i1 %zshare, i1 false, i1 %spair0\n"
                    ),
                    String::from(", [ %spnext, %spput ], [ %svnext, %svput ]"),
                    String::from(
                        "br i1 %spair, label %spfit, label %ssfit\nssfit:\n  \
                         br i1 %shalf, label %sqblock, label %sblock\n\
                         spfit:\n  \
                         br i1 %shalf, label %svblock, label %spblock\n",
                    ),
                    String::from(
                        "%srstep = select i1 %spair, i64 2, i64 1\n  \
                         %sr1 = add i64 %sr, %srstep",
                    ),
                ],
                false => [
                    String::new(),
                    String::new(),
                    String::from(
                        "br i1 %shalf, label %sqblock, label %sblock\n",
                    ),
                    String::from("%sr1 = add i64 %sr, 1"),
                ],
            };
            let zbits = bits("%zmask", "%zleft");
            let (band, entry) =
                [("zkb", "zsome"), ("zrowed", "zrowed")][usize::from(copy)];
            let (lean, into) =
                [("ncol", "nsome"), ("nfew", "nfew")][usize::from(copy)];
            let fetch = match copy {
                true => String::new(),
                false => format!(
                    "%zbf = getelementptr i8, ptr %zbp, i64 {BLOCK}\n  \
                     call void @llvm.prefetch.p0(ptr %zbf, i32 0, i32 3, \
                     i32 1)\n  \
                     %zbg = getelementptr i8, ptr %zbp, i64 {}\n  \
                     call void @llvm.prefetch.p0(ptr %zbg, i32 0, i32 3, \
                     i32 1)\n  ",
                    BLOCK + u64::from(LINE)
                ),
            };
            let text = format!(
                "\nzstart:\n  \
                 %zover = icmp ult i64 {to}, {columns}\n  \
                 %zmany = icmp ugt i64 {rows}, 1\n  \
                 %zshare = and i1 %zover, %zmany\n  \
                 %zfew = icmp ult i64 {rows}, {SHORT}\n  \
                 %zlong = icmp ugt i64 {columns}, {lanes}\n  \
                 %zrun0 = and i1 %zfew, %zlong\n  \
                 %zrun = or i1 %zrun0, %zshare\n  \
                 %sspan = mul i64 {depth}, {columns}\n  \
                 %sbytes = mul i64 %sspan, {size}\n  \
                 %sbig = icmp uge i64 %sbytes, {STREAMED}\n  \
                 %sstep = select i1 %sbig, i64 {STREAM}, i64 {depth}\n  \
                 br i1 %zrun, label %srow, label %zsome\nzsome:\n  \
                 %zthin = icmp ult i64 {columns}, {below}\n  \
                 br i1 %zthin, label %nsome, label %{band}\nnsome:\n  \
                 %nwide = mul i64 {rows}, {columns}\n  \
                 %ncells = mul i64 %nwide, {depth}\n  \
                 %none = icmp eq i64 %ncells, 1\n  \
                 br i1 %none, label %uone, label %{lean}\nsrow:\n  \
                 %sr = phi i64 [ 0, %zstart ], [ %sr1, %srows ]\n  \
                 %srend = icmp uge i64 %sr, {rows}\n  \
                 br i1 %srend, label %zdone, label %sline\nsline:\n  \
                 %sra = mul i64 %sr, {across}\n  \
                 %src = mul i64 %sr, {to}\n{pairs}  \
                 br label %schunk\nschunk:\n  \
                 %sfrom = phi i64 [ 0, %sline ], [ %sstop, %scols ]\n  \
                 %sfirst = icmp eq i64 %sfrom, 0\n  \
                 %supto = add i64 %sfrom, %sstep\n  \
                 %sstop = call i64 @llvm.umin.i64(i64 %supto, i64 {depth})\n  \
                 br label %scol\nscol:\n  \
                 %sj = phi i64 [ 0, %schunk ], [ %snext, %sput ], \
                 [ %sqnext, %sqput ]{joins}\n  \
                 %sjend = icmp uge i64 %sj, {columns}\n  \
                 br i1 %sjend, label %scols, label %sfit\nsfit:\n  \
                 %sfree = sub i64 {columns}, %sj\n  \
                 %shalf = icmp ule i64 %sfree, {}\n  \
                 {fork}{wide}{half}{pwide}{phalf}scols:\n  \
                 %smore = icmp ult i64 %sstop, {depth}\n  \
                 br i1 %smore, label %schunk, label %srows\nsrows:\n  \
                 {step}\n  br label %srow\nncol:\n  \
                 %nm = phi i64 [ 0, %{into} ], [ %nm1, %nchunks ]\n  \
                 %nmend = icmp uge i64 %nm, {columns}\n  \
                 br i1 %nmend, label %zdone, label %nkb\nnkb:\n  \
                 %nk = phi i64 [ 0, %ncol ], [ %nk1, %nrows ]\n  \
                 %nfirst = icmp eq i64 %nk, 0\n  \
                 %nrest = sub i64 {depth}, %nk\n  \
                 %nkn = call i64 @llvm.umin.i64(i64 %nrest, i64 {chunk})\n  \
                 %ndirect = icmp eq i64 {down}, 1\n  \
                 %nbo0 = add i64 %nk, %nm\n  \
                 %nbo = mul i64 %nbo0, {size}\n  \
                 %nbrow = getelementptr i8, ptr {pb}, i64 %nbo\n  \
                 %nbase = select i1 %ndirect, ptr %nbrow, ptr %zpanel\n  \
                 br i1 %ndirect, label %nrow, label %np\nnp:\n  \
                 %npk = phi i64 [ 0, %nkb ], [ %npk1, %npput ]\n  \
                 %npend = icmp eq i64 %npk, %nkn\n  \
                 br i1 %npend, label %nrow, label %npput\nnpput:\n  \
                 %nbk = add i64 %nk, %npk\n  \
                 %nbi0 = mul i64 %nbk, {down}\n  \
                 %nbi = add i64 %nbi0, %nm\n  \
                 %nbb = mul i64 %nbi, {size}\n  \
                 %nbp = getelementptr i8, ptr {pb}, i64 %nbb\n  \
                 %nb = load {e}, ptr %nbp, align 1, !tbaa !5\n  \
                 %npp = getelementptr {e}, ptr %zpanel, i64 %npk\n  \
                 store {e} %nb, ptr %npp\n  \
                 %npk1 = add i64 %npk, 1\n  br label %np\nnrow:\n  \
                 %nr = phi i64 [ 0, %np ], [ 0, %nkb ]{y}\n  \
                 %nrend = icmp uge i64 %nr, {rows}\n  \
                 br i1 %nrend, label %nrows, label %ng0\n{yg}{thin}\nnrows:\n  \
                 %nk1 = add i64 %nk, {chunk}\n  \
                 %nmore = icmp ult i64 %nk1, {depth}\n  \
                 br i1 %nmore, label %nkb, label %nchunks\nnchunks:\n  \
                 %nm1 = add i64 %nm, 1\n  br label %ncol\nzkb:\n  \
                 %zk = phi i64 [ 0, %{entry} ], [ %zk1, %zbands ]\n  \
                 %zfirst = icmp eq i64 %zk, 0\n  \
                 %zrest = sub i64 {depth}, %zk\n  \
                 %zkn = call i64 @llvm.umin.i64(i64 %zrest, i64 {PANEL})\n  \
                 br label %zib\nzib:\n  \
                 %zi = phi i64 [ 0, %zkb ], [ %zilast, %zcols ]\n  \
                 %ziend = icmp uge i64 %zi, {rows}\n  \
                 br i1 %ziend, label %zbands, label %zband\nzband:\n  \
                 %zi0 = add i64 %zi, {BAND}\n  \
                 %zilast = call i64 @llvm.umin.i64(i64 %zi0, i64 {rows})\n  \
                 br label %zcol\nzcol:\n  \
                 %zj = phi i64 [ 0, %zband ], [ %zj1, %zrows ]\n  \
                 %zjend = icmp uge i64 %zj, {columns}\n  \
                 br i1 %zjend, label %zcols, label %zpack\nzpack:\n  \
                 %zbint = ptrtoint ptr {pb} to i64\n  \
                 %zblow = urem i64 %zbint, {LINE}\n  \
                 %zmis = udiv i64 %zblow, {size}\n  \
                 %zlead = sub i64 {lanes}, %zmis\n  \
                 %zfewer = icmp ult i64 {rows}, {PACKED}\n  \
                 %zruns = icmp uge i64 {columns}, {shifted}\n  \
                 %zshift = and i1 %zfewer, %zruns\n  \
                 %zat0 = icmp eq i64 %zj, 0\n  \
                 %zat = and i1 %zat0, %zshift\n  \
                 %zwide = select i1 %zat, i64 %zlead, i64 {lanes}\n  \
                 %zcut = sub i64 {columns}, %zj\n  \
                 %zleft = call i64 @llvm.umin.i64(i64 %zcut, i64 %zwide)\n\
                 {zbits}  \
                 %zlight = icmp ult i64 %sbytes, {STREAMED}\n  \
                 %zstep = mul i64 {down}, {size}\n  \
                 %zset = urem i64 %zstep, {SETS}\n  \
                 %zapart = icmp ne i64 %zset, 0\n  \
                 %zbline = icmp eq i64 %zblow, 0\n  \
                 %zspread = or i1 %zapart, %zbline\n  \
                 %zplain = and i1 %zfewer, %zlight\n  \
                 %zdirect = and i1 %zplain, %zspread\n  \
                 %zbo0 = mul i64 %zk, {down}\n  \
                 %zbo1 = add i64 %zbo0, %zj\n  \
                 %zbo = mul i64 %zbo1, {size}\n  \
                 %zbrow = getelementptr i8, ptr {pb}, i64 %zbo\n  \
                 %zbase = select i1 %zdirect, ptr %zbrow, ptr %zpanel\n  \
                 %zstride = select i1 %zdirect, i64 %zstep, i64 {stride}\n  \
                 br i1 %zdirect, label %zrow, label %zp\nzp:\n  \
                 %zpk = phi i64 [ 0, %zpack ], [ %zpk1, %zpput ]\n  \
                 %zpend = icmp eq i64 %zpk, %zkn\n  \
                 br i1 %zpend, label %zrow, label %zpput\nzpput:\n  \
                 %zbk = add i64 %zk, %zpk\n  \
                 %zbi0 = mul i64 %zbk, {down}\n  \
                 %zbi = add i64 %zbi0, %zj\n  \
                 %zbb = mul i64 %zbi, {size}\n  \
                 %zbp = getelementptr i8, ptr {pb}, i64 %zbb\n  \
                 %zbv = call {v} @llvm.masked.load.{masked}(ptr align 1 %zbp, \
                 {mask} %zmask, {v} zeroinitializer), !tbaa !5\n  \
                 {fetch}%zpp = getelementptr {v}, ptr %zpanel, i64 %zpk\n  \
                 store {v} %zbv, ptr %zpp, align 64\n  \
                 %zpk1 = add i64 %zpk, 1\n  br label %zp\nzrow:\n  \
                 %zr = phi i64 [ %zi, %zp ], [ %zi, %zpack ]{x}\n  \
                 %zrend = icmp uge i64 %zr, %zilast\n  \
                 br i1 %zrend, label %zrows, label %zg0\n{xg}{groups}\n\
                 zrows:\n  \
                 %zj1 = add i64 %zj, %zwide\n  br label %zcol\nzcols:\n  \
                 br label %zib\nzbands:\n  \
                 %zk1 = add i64 %zk, {PANEL}\n  \
                 %zmore = icmp ult i64 %zk1, {depth}\n  \
                 br i1 %zmore, label %zkb, label %zdone\nzdone:\n  \
                 ret void\n",
                RUNS / 2 * lanes,
                shifted = SHIFTED * lanes
            );
            let text = match ty.float() && !copy {
                true => {
                    self.rows.insert(self::streamed(few, (e, suffix, size)));
                    text.replace("%zrun, label %srow", "%zrun, label %sfork")
                        .replace("[ 0, %zstart ]", "[ 0, %sfork ]")
                        + &format!(
                            "sfork:\n  \
                             br i1 %sbig, label %scall, label %srow\n\
                             scall:\n  call void @stream.{suffix}(ptr {pa}, \
                             ptr {pb}, ptr {pc}, i64 {rows}, i64 {columns}, \
                             i64 {depth}, i64 {across}, i64 {down}, \
                             i64 {to})\n  ret void\n"
                        )
                }
                false => text,
            };
            let text = match copy {
                true => self::apart(&format!(
                    "{text}nfew:\n  %nsmall = icmp ult i64 {rows}, {0}\n  \
                     br i1 %nsmall, label %zcall, label %ncol\nzrowed:\n  \
                     %zsmall = icmp ule i64 {rows}, {0}\n  \
                     br i1 %zsmall, label %zcall, label %zkb\nzcall:\n  \
                     call void @rows.{suffix}(ptr {pa}, ptr {pb}, ptr {pc}, \
                     i64 {rows}, i64 {columns}, i64 {depth}, i64 {across}, \
                     i64 {down}, i64 {to})\n  br label %zdone\n",
                    ROWS[0]
                )),
                false if ty.float() => {
                    self.rows.insert(self::tiled(few, (e, suffix, size)));
                    let wide = match outlined {
                        true => String::from("%zt1 = and i1 %ztr, %ztw"),
                        false => format!(
                            "%ztn = icmp ugt i64 {columns}, {few}\n  \
                             %zt1 = select i1 %ztr, i1 %ztw, i1 %ztn"
                        ),
                    };
                    let fork = format!(
                        "label %ztile\nztile:\n  \
                         %ztr = icmp uge i64 {rows}, {SHORT}\n  \
                         %ztw = icmp uge i64 {columns}, {}\n  \
                         %zts0 = add i64 %sspan, -1\n  \
                         %zts = icmp ult i64 %zts0, {}\n  \
                         {wide}\n  \
                         %ztiles = and i1 %zt1, %zts\n  \
                         br i1 %ztiles, label %tcall, label %zsome\n",
                        TILE[1][1] * few,
                        STREAMED / size - 1
                    );
                    text.replace("label %zsome\n", &fork)
                        + &format!(
                            "tcall:\n  call void @tiles.{suffix}(ptr {pa}, \
                             ptr {pb}, ptr {pc}, i64 {rows}, i64 {columns}, \
                             i64 {depth}, i64 {across}, i64 {down}, \
                             i64 {to})\n  ret void\n"
                        )
                }
                false => text,
            };
            self.text += &text[1..];
        }
        let shape = ["%depth", "%across", "%down", "%to", "%pa", "%pb", "%pc"];
        let counts: String = (1..=ROWS[0])
            .map(|q| format!("i64 {q}, label %l{q} "))
            .collect();
        let paths: String = (1..=ROWS[0])
            .map(|q| self::rowed(q, few, parts, shape))
            .collect();
        self.rows.insert(format!(
            "define internal void @rows.{suffix}(ptr %pa, ptr %pb, ptr %pc, \
             i64 %rows, i64 %columns, i64 %depth, i64 %across, i64 %down, \
             i64 %to) #0 {{\n  \
             %lmn = call i64 @llvm.umin.i64(i64 %columns, i64 {few})\n  \
             %lmh = shl i64 -1, %lmn\n  %lml = xor i64 %lmh, -1\n  \
             %lmt = trunc i64 %lml to i{few}\n  \
             %lmask = bitcast i{few} %lmt to <{few} x i1>\n  \
             switch i64 %rows, label %l0 [ {counts}]\nl0:\n  ret void\n\
             {paths}}}\n"
        ));
        if let Some((record, count)) = held {
            let body = replace(&mut self.text, record);
            self.count = count;
            self.rows.insert(format!(
                "define internal void @z{suffix}(ptr %pa, ptr %pb, ptr %pc, \
                 i64 %rows, i64 %columns, i64 %depth, i64 %across, i64 %down, \
                 i64 %to) #0 {{\n  {panel}\n{body}}}\n"
            ));
        }
        self.open = false;
        true
    }

    /// Writes the body of the record of the dot product of `ty` elements of
    /// the matrix set over two slices, or of the sum over one, as vector code
    /// over linear memory, and answers whether the record takes the address
    /// and the count of each of its `slices` slices and answers one `ty`
    /// value, whose record otherwise runs its body. A slice past the end
    /// of linear memory traps before the sum runs, as the engine traps. The
    /// pairs of the shorter slice sum in order where they fill less than one
    /// run of `LANES` bytes, and otherwise in `CHAINS` chains of runs of
    /// `BLOCK` bytes, one run of each chain a step, the pairs past the last
    /// such run in one chain of runs of `LANES` bytes and the last ones in
    /// order, each chain summing its lanes once; each product of floats
    /// joins its sum in one fused multiply-add, and each element of a sum
    /// stands in the place of a product. A shorter slice of `FAR` bytes or
    /// more whose first slice starts off a line of `LINE` bytes sums in a
    /// function of its own, whose first chain starts from the pairs before
    /// the next bound of a line, so every run after them reads whole lines,
    /// but where its slices together pass `SPLIT[0]` bytes and it stays
    /// below `SPLIT[1]`, whose runs across two lines read the second level
    /// of the cache faster. There a dot product of floats whose first slice
    /// starts on a line, or whose slices together hold `HALVED` bytes or
    /// more, sums from the next bound of a line in the twin of that function
    /// over vectors of half a line, which read whole lines of the second
    /// level faster.
    fn dot(&mut self, (ty, slices): (Type, usize), record: &Record) -> bool {
        let p = &record.parameters[..];
        if p.len() != 2 * slices || record.results[..] != [ty] {
            return false;
        }
        let (e, suffix) = (self::name(ty), self::suffix(ty));
        let (size, float) = (u64::from(width(ty) / 8), ty.float());
        let [lanes, few] = [BLOCK / size, u64::from(LANES) / size];
        let [v, w] = [lanes, few].map(|n| format!("<{n} x {e}>"));
        let [long, short] = [lanes, few].map(|n| format!("v{n}{suffix}"));
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let [(pa, a), (pb, b)] = from_fn(|i| {
            let k = 2 * i.min(slices - 1);
            let (at, count) = (self.wide(p[k]), self.wide(p[k + 1]));
            let (n, over) = self.overflow("mul", &count, &size.to_string());
            self.guard(&over);
            (self.read(&at, &n, &bytes), count)
        });
        let (sum, flags, seed, zero) = match float {
            true => ("fadd", "reassoc ", format!("{e} -0.0, "), "0.0"),
            false => ("add", "", String::new(), "0"),
        };
        let form = (slices, float);
        let add =
            |to: &str, ty: &str, of: &str, [x, y, acc]: [&str; 3]| match form {
                (1, _) => format!("  {to} = {sum} {ty} {acc}, {x}\n"),
                (_, true) => format!(
                    "  {to} = call {ty} @llvm.fma.{of}({ty} {x}, {ty} {y}, \
                     {ty} {acc})\n"
                ),
                (_, false) => format!(
                    "  {to}p = mul {ty} {x}, {y}\n  \
                     {to} = add {ty} {acc}, {to}p\n"
                ),
            };
        let load = |to: &str, ty: &str, from: &str, at: &str| {
            format!(
                "  {to}p = getelementptr {e}, ptr {from}, i64 {at}\n  \
                 {to} = load {ty}, ptr {to}p, align 1, !tbaa !5\n"
            )
        };
        let (step, line, far) = (CHAINS * lanes, LINE - 1, FAR / size);
        let kernel = |[pa, pb]: [&str; 2],
                      [a, b]: [&str; 2],
                      gate: &str,
                      [start, first, bare]: [&str; 3]| {
            let [mut accs, mut runs, mut joins] = [const { String::new() }; 3];
            let mut total = "%dacc0".to_string();
            for u in 0..CHAINS {
                let (acc, at) = (format!("%dacc{u}"), u * lanes);
                let init = [first, "zeroinitializer"][usize::from(u > 0)];
                accs += &format!(
                    "  {acc} = phi {v} [ {init}, %dpre ], [ {acc}1, %dsum ]\n"
                );
                let [x, y, j] = ["a", "b", "j"].map(|it| format!("%d{it}{u}"));
                runs += &format!("  {j} = add i64 %di, {at}\n");
                runs += &(load(&x, &v, pa, &j) + &load(&y, &v, pb, &j));
                runs += &add(&format!("{acc}1"), &v, &long, [&x, &y, &acc]);
                if u > 0 {
                    joins +=
                        &format!("  %dall{u} = {sum} {v} {total}, {acc}\n");
                    total = format!("%dall{u}");
                }
            }
            let mid =
                load("%dma", &w, pa, "%dmi") + &load("%dmb", &w, pb, "%dmi");
            let mid =
                mid + &add("%dmacc1", &w, &short, ["%dma", "%dmb", "%dmacc"]);
            let last =
                load("%dta", e, pa, "%dti") + &load("%dtb", e, pb, "%dti");
            let last =
                last + &add("%dts1", e, suffix, ["%dta", "%dtb", "%dts"]);
            let one =
                load("%dfa", e, pa, "%dfi") + &load("%dfb", e, pb, "%dfi");
            let one = one + &add("%dfs1", e, suffix, ["%dfa", "%dfb", "%dfs"]);
            let one = format!(
                "df:\n  %dfz = icmp eq i64 %dn, 0\n  \
                 br i1 %dfz, label %dfout, label %dfrun\ndfrun:\n  \
                 %dfi = phi i64 [ 0, %df ], [ %dfi1, %dfrun ]\n  \
                 %dfs = phi {e} [ {zero}, %df ], [ %dfs1, %dfrun ]\n{one}  \
                 %dfi1 = add i64 %dfi, 1\n  \
                 %dfe = icmp eq i64 %dfi1, %dn\n  \
                 br i1 %dfe, label %dfout, label %dfrun, !llvm.loop !10\n\
                 dfout:\n  \
                 %dfr = phi {e} [ {zero}, %df ], [ %dfs1, %dfrun ]\n  \
                 ret {e} %dfr\n"
            );
            let s0 = format!("[ {zero}, %dstart ], ");
            let [fewer, one, i0, s0] = match float {
                true => ["%df", one.as_str(), "", ""],
                false => ["%dt", "", "[ 0, %dstart ], ", s0.as_str()],
            };
            format!(
                "  br label %dstart\ndstart:\n  \
                 %dn = call i64 @llvm.umin.i64(i64 {a}, i64 {b})\n  \
                 %dfew = icmp ult i64 %dn, {few}\n  \
                 br i1 %dfew, label {fewer}, label %dwide\n{one}\
                 dwide:\n{gate}dk:\n  \
                 %di = phi i64 [ {start}, %dpre ], [ %di1, %dsum ]\n{accs}  \
                 %dend = icmp eq i64 %di, %dmain\n  \
                 br i1 %dend, label %dlong, label %dsum\ndsum:\n{runs}  \
                 %di1 = add i64 %di, {step}\n  \
                 br label %dk, !llvm.loop !10\ndlong:\n{joins}  \
                 %dlr = call {flags}{e} @llvm.vector.reduce.{sum}.{long}(\
                 {seed}{v} {total})\n  \
                 br label %dmid\ndmid:\n  \
                 %ds = phi {e} {bare}[ %dlr, %dlong ]\n  \
                 br label %dm\ndm:\n  \
                 %dmi = phi i64 [ %dmain, %dmid ], [ %dmn, %dmrun ]\n  \
                 %dmacc = phi {w} [ zeroinitializer, %dmid ], \
                 [ %dmacc1, %dmrun ]\n  \
                 %dmn = add i64 %dmi, {few}\n  \
                 %dmend = icmp ugt i64 %dmn, %dn\n  \
                 br i1 %dmend, label %dmout, label %dmrun\ndmrun:\n{mid}  \
                 br label %dm, !llvm.loop !10\ndmout:\n  \
                 %dmany = icmp ne i64 %dmi, %dmain\n  \
                 br i1 %dmany, label %dmred, label %dlast\ndmred:\n  \
                 %dmr = call {flags}{e} @llvm.vector.reduce.{sum}.{short}(\
                 {seed}{w} %dmacc)\n  \
                 %dms = {sum} {e} %ds, %dmr\n  \
                 br label %dlast\ndlast:\n  \
                 %dls = phi {e} [ %ds, %dmout ], [ %dms, %dmred ]\n  \
                 br label %dt\ndt:\n  \
                 %dti = phi i64 {i0}[ %dmi, %dlast ], [ %dti1, %dtrun ]\n  \
                 %dts = phi {e} {s0}[ %dls, %dlast ], [ %dts1, %dtrun ]\n  \
                 %dtend = icmp uge i64 %dti, %dn\n  \
                 br i1 %dtend, label %dout, label %dtrun\ndtrun:\n{last}  \
                 %dti1 = add i64 %dti, 1\n  \
                 br label %dt, !llvm.loop !10\ndout:\n  \
                 ret {e} %dts\n"
            )
        };
        let (callee, two) = (format!("@d{slices}{suffix}"), slices > 1);
        let halved = two && float;
        let [args, params] = [[pa.as_str(), &pb], ["%fa", "%fb"]].map(|it| {
            let it = it[..slices].iter().map(|p| format!("ptr {p}"));
            it.collect::<Vec<_>>().join(", ")
        });
        let split = [SPLIT[0] / (size * slices.to_u64()), SPLIT[1] / size];
        let [kept, go] = match halved {
            true => [
                "or i1 %dsplit, %dfarn".to_string(),
                format!(
                    "  %don = icmp eq i64 %dodd, 0\n  \
                     %dhalf = icmp uge i64 %dn, {}\n  \
                     %dturn = or i1 %don, %dhalf\n  \
                     %dgo = select i1 %dsplit, i1 %dturn, i1 %doff\n  \
                     br i1 %dgo",
                    HALVED / (2 * size)
                ),
            ],
            false => [
                "select i1 %dsplit, i1 false, i1 %dfarn".to_string(),
                "  br i1 %doff".to_string(),
            ],
        };
        let gate = format!(
            "  %dmain = and i64 %dn, -{step}\n  \
             %dnone = icmp eq i64 %dmain, 0\n  \
             br i1 %dnone, label %dmid, label %dbig\ndbig:\n  \
             %dfarn = icmp uge i64 %dn, {far}\n  \
             %dsplit0 = icmp ugt i64 %dn, {}\n  \
             %dsplit1 = icmp ult i64 %dn, {}\n  \
             %dsplit = and i1 %dsplit0, %dsplit1\n  \
             %dfarm = {kept}\n  \
             %dfar = call i1 @llvm.expect.i1(i1 %dfarm, i1 false)\n  \
             br i1 %dfar, label %dskew, label %dpre\ndskew:\n  \
             %dpi = ptrtoint ptr {pa} to i64\n  \
             %dodd = and i64 %dpi, {line}\n  \
             %doff = icmp ne i64 %dodd, 0\n\
             {go}, label %dcall, label %dpre\ndcall:\n  \
             %dcr = call preserve_allcc {e} {callee}({args}, i64 %dn)\n  \
             ret {e} %dcr\ndpre:\n  \
             br label %dk\n",
            split[0], split[1],
        );
        let bare = format!("[ {zero}, %dwide ], ");
        self.text += &kernel(
            [&pa, &pb],
            [&a, &b],
            &gate,
            ["0", "zeroinitializer", &bare],
        );
        let fb = ["%fa", "%fb"][usize::from(two)];
        let head = |to: &str, from: &str| {
            format!(
                "  {to} = call {v} @llvm.masked.load.v{lanes}{suffix}.p0(\
                 ptr align 1 {from}, <{lanes} x i1> %dhm, {v} zeroinitializer), \
                 !tbaa !5\n"
            )
        };
        let gate = format!(
            "  %dpi = ptrtoint ptr %fa to i64\n  \
             %dpn = sub i64 0, %dpi\n  \
             %dpl = and i64 %dpn, {line}\n  \
             %dh = lshr i64 %dpl, {}\n  \
             %dhw = shl i64 -1, %dh\n  \
             %dhx = xor i64 %dhw, -1\n  \
             %dht = trunc i64 %dhx to i{lanes}\n  \
             %dhm = bitcast i{lanes} %dht to <{lanes} x i1>\n{}{}{}  \
             %dhr = sub i64 %dn, %dh\n  \
             %dhs = and i64 %dhr, -{step}\n  \
             %dmain = add i64 %dhs, %dh\n  \
             br label %dpre\ndpre:\n  \
             br label %dk\n",
            size.trailing_zeros(),
            head("%dha", "%fa"),
            head("%dhb", fb),
            add("%dhead", &v, &long, ["%dha", "%dhb", "zeroinitializer"]),
        );
        let text =
            kernel(["%fa", fb], ["%fc"; 2], &gate, ["%dh", "%dhead", ""]);
        let fork = match halved {
            true => {
                let twin = format!("@h{slices}{suffix}");
                self.rows.insert(format!(
                    "define internal preserve_allcc {e} {twin}({params}, \
                     i64 %fc) #4 {{\n{text}}}\n"
                ));
                format!(
                    "  %fsplit0 = icmp ugt i64 %fc, {}\n  \
                     %fsplit1 = icmp ult i64 %fc, {}\n  \
                     %fsplit = and i1 %fsplit0, %fsplit1\n  \
                     br i1 %fsplit, label %fh, label %fz\nfh:\n  \
                     %fhr = call preserve_allcc {e} {twin}({params}, i64 %fc)\n  \
                     ret {e} %fhr\nfz:\n",
                    split[0], split[1],
                )
            }
            false => String::new(),
        };
        self.rows.insert(format!(
            "define internal preserve_allcc {e} {callee}({params}, i64 %fc) #0 \
             {{\n{fork}{text}}}\n"
        ));
        self.open = false;
        true
    }

    /// Answers the word and the flag of overflow of the operation `op` of
    /// LLVM, `add` or `mul`, over the words `a` and `b`, without sign.
    fn overflow(&mut self, op: &str, a: &str, b: &str) -> (String, String) {
        let call = format!("@llvm.u{op}.with.overflow.i64(i64 {a}, i64 {b})");
        let pair = self.temp(&format!("call {{i64, i1}} {call}"));
        let word = self.temp(&format!("extractvalue {{i64, i1}} {pair}, 0"));
        (
            word,
            self.temp(&format!("extractvalue {{i64, i1}} {pair}, 1")),
        )
    }

    /// Writes the body of the record of the binary32 exponential of the math
    /// set as code over binary32 values, and answers whether the record takes
    /// one binary32 value and answers one, whose record otherwise runs its
    /// body: an argument whose size passes the bound of the set takes the
    /// bound with its sign, whose answer rounds to zero or infinity, NaN
    /// staying NaN, so the clamp takes one step of the fused steps and two
    /// steps over the sign bit, `x · log2(e)` rounds
    /// to its nearest whole number `k`, two fused steps take `k · ln(2)` from
    /// `x` into `r`, the series of `e^r` sums in the order of Horner, its sum
    /// scales by `2^k` in one step, so an answer below the normal range rounds
    /// once, and the answer passes through its absolute value, which tells
    /// every caller its sign bit stays clear.
    fn exponential(&mut self, record: &Record) -> bool {
        let (p, results) = (&record.parameters[..], &record.results[..]);
        if p.len() != 1 || p[0].ty != Type::F32 || results != [Type::F32] {
            return false;
        }
        let value = self.get(p[0]);
        let size = format!("call float @llvm.fabs.f32(float {value})");
        let size = self.temp(&size);
        let past = self.temp(&format!("fcmp ogt float {size}, {EXP_BOUND:?}"));
        let pick =
            format!("select i1 {past}, float {EXP_BOUND:?}, float {size}");
        let size = self.temp(&pick);
        let sign = format!("float {size}, float {value}");
        let x = self.temp(&format!("call float @llvm.copysign.f32({sign})"));
        let hex = |value: f32| format!("0x{:016X}", f64::from(value).to_bits());
        let fused = |[a, b, c]: [&str; 3]| {
            format!("call float @llvm.fma.f32(float {a}, float {b}, float {c})")
        };
        let [log2, round, high, low] = EXPONENTIAL.map(hex);
        let t = self.temp(&fused([&x, &log2, &round]));
        let k = self.temp(&format!("fsub float {t}, {round}"));
        let r = self.temp(&fused([&k, &high, &x]));
        let r = self.temp(&fused([&k, &low, &r]));
        let mut sum = hex(SERIES[0]);
        for &term in &SERIES[1..] {
            sum = self.temp(&fused([&sum, &r, &hex(term)]));
        }
        let sum = self.temp(&fused([&sum, &r, "1.0"]));
        let y = self.temp(&fused([&sum, &r, "1.0"]));
        let bits = self.temp(&format!("bitcast float {t} to i32"));
        let whole = EXPONENTIAL[1].to_bits();
        let whole = self.temp(&format!("sub i32 {bits}, {whole}"));
        let scale = format!("float {y}, i32 {whole}");
        let y = self.temp(&format!("call float @llvm.ldexp.f32.i32({scale})"));
        let y = self.temp(&format!("call float @llvm.fabs.f32(float {y})"));
        self.answer("float", &[format!("float {y}")]);
        true
    }

    /// Writes the body of the record of the binary32 sine or cosine of the
    /// math set as code over binary32 values, and answers whether `name`
    /// names one of them and the record takes one binary32 value and answers
    /// one, whose record otherwise runs its body: `|x| / π`, for the cosine
    /// `|x| / π + 1/2`, rounds to its nearest whole number `n`, three fused
    /// steps take `n · π`, for the cosine `(n - 1/2) · π`, from `|x|` into
    /// `r`, and [`self::series`] answers from `r`; an argument below
    /// `WAVE[6]` answers itself, for the cosine one, and an argument of
    /// `WAVE[5]` or more, infinity or NaN the function [`self::reduction`]
    /// writes, which a loop the vectorizer of LLVM writes in vectors calls
    /// for the lanes that hold one.
    fn trigonometric(&mut self, name: math::Name, record: &Record) -> bool {
        let cosine = match name {
            math::Name::SinF32 => false,
            math::Name::CosF32 => true,
            _ => return false,
        };
        let (p, results) = (&record.parameters[..], &record.results[..]);
        if p.len() != 1 || p[0].ty != Type::F32 || results != [Type::F32] {
            return false;
        }
        let x = self.get(p[0]);
        let [inverse, shift, high, middle, low, range, tiny] =
            WAVE.map(self::hex);
        let [half, offset] = [WAVE[2] / 2.0, 0.5].map(|it| match cosine {
            true => self::hex(it),
            false => self::hex(0.0),
        });
        let (c, small) = match cosine {
            true => (1, self::hex(1.0)),
            false => (0, x.clone()),
        };
        let variants = WAVES.map(|n| format!("_ZGV_LLVM_M{n}v_t{c}(t{c}.{n})"));
        self.text += &format!(
            "  br label %qa\nqa:\n  \
             %qx = call float @llvm.fabs.f32(float {x})\n  \
             %qi = fcmp olt float %qx, {tiny}\n  \
             br i1 %qi, label %qe, label %qf\nqf:\n  \
             %qh = fadd float %qx, {half}\n  \
             %qn0 = call float @llvm.fma.f32(float %qh, float {inverse}, \
             float {shift})\n  \
             %qnb = bitcast float %qn0 to i32\n  \
             %qo = shl i32 %qnb, 31\n  \
             %qn1 = fsub float %qn0, {shift}\n  \
             %qn = fsub float %qn1, {offset}\n  \
             %qm = fneg float %qn\n  \
             %qr0 = call float @llvm.fma.f32(float %qm, float {high}, \
             float %qx)\n  \
             %qr1 = call float @llvm.fma.f32(float %qm, float {middle}, \
             float %qr0)\n  \
             %qr = call float @llvm.fma.f32(float %qm, float {low}, \
             float %qr1)\n{}  \
             %qg = fcmp uge float %qx, {range}\n  \
             br i1 %qg, label %ql, label %qe\nql:\n  \
             %qt = call preserve_mostcc float @t{c}(float {x}) \
             \"vector-function-abi-variant\"=\"{}\"\n  \
             br label %qe\nqe:\n  \
             %qy = phi float [ {small}, %qa ], [ %qz, %qf ], [ %qt, %ql ]\n  \
             ret float %qy\n",
            self::series(&x, cosine),
            variants.join(","),
        );
        self.open = false;
        self.rows.insert(self::reduction(&mut self.used));
        true
    }

    /// Writes the body of the record of the binary32 power of the math set as
    /// binary64 code over binary32 values, and answers whether the record
    /// takes two binary32 values and answers one, whose record otherwise runs
    /// its body: an exponent of zero and a base of one answer one at once,
    /// [`self::exponent`] answers `2^E`, `E = y · log2(x)`, and a base below
    /// zero, infinite or NaN, an infinite or NaN exponent and `|E|` of
    /// `POWERS[1]` or more the function [`self::special`] writes, which a
    /// loop the vectorizer of LLVM writes in vectors calls for the lanes that
    /// hold one.
    fn power(&mut self, record: &Record) -> bool {
        let (p, results) = (&record.parameters[..], &record.results[..]);
        let binary32 = p.iter().all(|it| it.ty == Type::F32);
        if p.len() != 2 || !binary32 || results != [Type::F32] {
            return false;
        }
        let [x, y] = [p[0], p[1]].map(|it| self.get(it));
        let variants = WAVES.map(|n| format!("_ZGV_LLVM_M{n}vv_p(p.{n})"));
        let infinity = f32::INFINITY.to_bits();
        self.text += &format!(
            "  br label %pa0\npa0:\n  \
             %py0 = fcmp oeq float {y}, 0.0\n  \
             %px1 = fcmp oeq float {x}, 1.0\n  \
             %pone = or i1 %py0, %px1\n  \
             br i1 %pone, label %pj, label %pf\npf:\n{}  \
             %pEb = bitcast double %pEn to i64\n  \
             %pEa = and i64 %pEb, {}\n  \
             %pin = icmp ult i64 %pEa, {}\n  \
             %pxb = bitcast float {x} to i32\n  \
             %pxin = icmp ult i32 %pxb, {infinity}\n  \
             %pyb = bitcast float {y} to i32\n  \
             %pya = and i32 %pyb, {}\n  \
             %pyin = icmp ult i32 %pya, {infinity}\n  \
             %pc0 = and i1 %pxin, %pyin\n  \
             %pc = and i1 %pc0, %pin\n  \
             br i1 %pc, label %pj, label %pl\npl:\n  \
             %pv = call preserve_mostcc float @p(float {x}, float {y}) \
             \"vector-function-abi-variant\"=\"{}\"\n  \
             br label %pj\npj:\n  \
             %pw = phi float [ 1.0, %pa0 ], [ %pz, %pf ], [ %pv, %pl ]\n  \
             ret float %pw\n",
            self::exponent(&x, &y, false),
            i64::MAX,
            POWERS[1].to_bits(),
            i32::MAX,
            variants.join(","),
        );
        self.open = false;
        self.rows.insert(self::special(&mut self.used));
        true
    }

    /// Writes the loop `crc` as the call of the function of its set, then
    /// lands past the loop with the state of the call and the end, the path
    /// to that landing the loop holds following the call.
    ///
    /// The byte loop of a table CRC calls the CRC-32 of the cipher set over
    /// the bytes from its address on to its end, the bytes past the end of
    /// linear memory and the whole range of 64-bit addresses a loop entered at
    /// its end walks trapping before the call; the gather writes its code in
    /// the record, where an index past the count runs the stop instructions
    /// of the loop.
    fn crc(&mut self, crc: &Looped) -> Result<()> {
        let Looped {
            labels: [head, exit],
            reads: [state, at, end],
            writes: [next, past],
            ref leave,
            ref function,
            ..
        } = *crc;
        self.instruction(&Instruction::Label(head))?;
        let offset = match *function {
            Function::Crc32 { offset } => offset,
            Function::Products { bases, offsets } => {
                let value = self.products(state, [at, end], bases, offsets);
                let to = self.get(end);
                self.set(next, &value);
                self.set(past, &to);
                self.instruction(&Instruction::Jump(exit))?;
                return leave.iter().try_for_each(|it| self.instruction(it));
            }
            Function::Gather {
                bases,
                offsets,
                ref stop,
            } => {
                let (value, from, to) =
                    (self.get(state), self.get(at), self.get(end));
                let [base, count] = bases.map(|it| self.get(it));
                let k = self.number();
                let read = [&value, &from, &to, &base, &count];
                self.end(&format!("br label %ja{k}"));
                self.text += &self::gathered(k, read, offsets);
                self.open = true;
                self.set(next, &format!("%j{k}r"));
                self.set(past, &to);
                self.instruction(&Instruction::Jump(exit))?;
                self.text += &format!("jx{k}:\n");
                self.open = true;
                return stop.iter().try_for_each(|it| self.instruction(it));
            }
        };
        let (ty, from, to) = (self::name(at.ty), self.get(at), self.get(end));
        let span = self.temp(&format!("sub {ty} {to}, {from}"));
        let less = self.temp(&format!("add {ty} {span}, -1"));
        let less = self.word(at.ty, &less);
        let n = self.temp(&format!("add i64 {less}, 1"));
        if at.ty == Type::I64 {
            let whole = self.temp(&format!("icmp eq i64 {n}, 0"));
            self.guard(&whole);
        }
        let first = self.word(at.ty, &from);
        let first = self.temp(&format!("add i64 {first}, {offset}"));
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let pointer = self.read(&first, &n, &bytes);
        let value = self.get(state);
        let call = format!("call i32 @{CIPHER}.crc32(i32 {value}, ptr");
        let value = self.temp(&format!("{call} {pointer}, i64 {n})"));
        self.rows.insert(self::crc32());
        self.set(next, &value);
        self.set(past, &to);
        self.instruction(&Instruction::Jump(exit))?;
        leave.iter().try_for_each(|it| self.instruction(it))
    }

    /// Answers the call of the `reduce_f64` of the vector set by addition over
    /// the `zip_f64` by multiplication of the two runs of binary64 elements a
    /// loop over the indices from `at` on to `end` reads, element `i` of run
    /// `k` `offsets[k]` past the address `bases[k] + 8 i`, folded into
    /// `state`: the runs past the end of linear memory and the whole range of
    /// indices a loop entered at its end walks trap before the call.
    fn products(
        &mut self,
        state: Register,
        [at, end]: [Register; 2],
        bases: [Register; 2],
        offsets: [u64; 2],
    ) -> String {
        let (ty, from, to) = (self::name(at.ty), self.get(at), self.get(end));
        let n = self.temp(&format!("sub {ty} {to}, {from}"));
        let n = self.word(at.ty, &n);
        let whole = self.temp(&format!("icmp eq i64 {n}, 0"));
        self.guard(&whole);
        let far = self.temp(&format!("icmp ugt i64 {n}, {}", REACH >> 3));
        self.guard(&far);
        let span = self.temp(&format!("shl i64 {n}, 3"));
        let bytes = self.field(offset_of!(Native, bytes), "i64");
        let mut pointers = Vec::new();
        for (base, offset) in bases.into_iter().zip(offsets) {
            let index = match (at.ty, base.ty) {
                (Type::I64, Type::I32) => {
                    self.temp(&format!("trunc i64 {from} to i32"))
                }
                _ => from.clone(),
            };
            let (ty, value) = (self::name(base.ty), self.get(base));
            let scaled = self.temp(&format!("shl {ty} {index}, 3"));
            let address = self.temp(&format!("add {ty} {value}, {scaled}"));
            let first = self.word(base.ty, &address);
            let first = self.temp(&format!("add i64 {first}, {offset}"));
            pointers.push(self.read(&first, &span, &bytes));
        }
        let value = self.get(state);
        self.rows.insert(self::zipped());
        self.temp(&format!(
            "call double @{VECTOR}.reduce_f64.zip_f64(double {value}, ptr {}, \
             ptr {}, i64 {n})",
            pointers[0], pointers[1]
        ))
    }

    /// Writes the copy of the `n` bytes from the pointer `from` on to the
    /// pointer `to` on, or where `name` fills, their fill with the byte
    /// `from`: a count the pipeline of LLVM knows moves through the intrinsic
    /// of LLVM, which takes the two regions apart where `name` copies them
    /// apart, a region of fewer than twice `LANES` bytes moves as its first
    /// and its last word of the widest power of two bytes it spans, each read
    /// before either is written, a longer one of fewer than `BULK` bytes, or a
    /// copy of `HELD[0]` bytes or more and fewer than `HELD[1]`, apart
    /// from its source moves in vectors of `LANES` bytes as [`self::stream`]
    /// writes them, and every other one through the intrinsic of LLVM.
    fn bulk(&mut self, name: memory::Name, to: &str, from: &str, n: &str) {
        let (k, mut width) = (self.number(), 2 * LANES);
        let call = match name {
            memory::Name::Fill => format!("memset.p0.i64(ptr {to}, i8 {from}"),
            memory::Name::Copy => {
                format!("memcpy.p0.p0.i64(ptr {to}, ptr {from}")
            }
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

    /// Answers the vector code of the comparison of the regions of the
    /// addresses of `p[0]` and `p[1]` and the count of bytes of `p[2]`: a
    /// region of `WIDE` bytes or more in runs of `WIDE` bytes, the first one
    /// from its start, every one past it from a bound of `LINE` bytes of the
    /// first region and the last one over bytes before it, each tested once
    /// over the differences of its bytes, then in runs of `LANES` bytes from
    /// the first run that differs, a shorter region of `LANES` bytes or more
    /// in runs of `LANES` bytes, and the shortest, which the comparison tests
    /// first, in one run of loads masked to its bytes, the empty one equal at
    /// once.
    fn comparison(&mut self, p: &[Register], bytes: &str) -> String {
        let (a, b, n) = (self.wide(p[0]), self.wide(p[1]), self.wide(p[2]));
        let (pa, pb) = (self.read(&a, &n, bytes), self.read(&b, &n, bytes));
        let (v, w) = (format!("<{LANES} x i8>"), format!("<{LINE} x i8>"));
        let (mask, bits) = (format!("<{LANES} x i1>"), 8 * LINE);
        let load = format!("call {v} @llvm.masked.load.v{LANES}i8.p0(ptr");
        let run = |q: &str, at: &str, next: &str| {
            let mut text = String::new();
            for k in 0..WIDE / LINE {
                text += &format!(
                    "  {q}{k}o = add i64 {at}, {}\n  \
                     {q}{k}x = getelementptr i8, ptr {pa}, i64 {q}{k}o\n  \
                     {q}{k}y = getelementptr i8, ptr {pb}, i64 {q}{k}o\n  \
                     {q}{k}a = load {w}, ptr {q}{k}x, align 1, !tbaa !5\n  \
                     {q}{k}b = load {w}, ptr {q}{k}y, align 1, !tbaa !5\n  \
                     {q}{k}d = xor {w} {q}{k}a, {q}{k}b\n",
                    k * LINE
                );
                if k > 0 {
                    let prior = match k {
                        1 => format!("{q}0d"),
                        _ => format!("{q}o{}", k - 1),
                    };
                    text += &format!("  {q}o{k} = or {w} {prior}, {q}{k}d\n");
                }
            }
            let any = format!("{q}o{}", WIDE / LINE - 1);
            text + &format!(
                "  {q}m = bitcast {w} {any} to i{bits}\n  \
                 {q}hit = icmp ne i{bits} {q}m, 0\n  \
                 br i1 {q}hit, label %qloop, label {next}\n"
            )
        };
        let (first, each, last) = (
            run("%qf", "0", "%qwnext"),
            run("%qr", "%qwj", "%qwnext"),
            run("%qz", "%qwend", "%qsame"),
        );
        format!(
            "  br label %qsize\nqsize:\n  %qtiny = icmp ult i64 {n}, {LANES}\n  \
             br i1 %qtiny, label %qnil, label %qmid\nqnil:\n  \
             %qnone = icmp eq i64 {n}, 0\n  \
             br i1 %qnone, label %qsame, label %qshort\nqwide:\n  \
             %qwl = and i64 {a}, -{LINE}\n  %qwb = sub i64 %qwl, {a}\n  \
             %qwj0 = add i64 %qwb, {WIDE}\n  %qwend = sub i64 {n}, {WIDE}\n\
             {first}qwnext:\n  \
             %qwj = phi i64 [ %qwj0, %qwide ], [ %qwj1, %qwbody ]\n  \
             %qwgo = icmp ult i64 %qwj, %qwend\n  \
             br i1 %qwgo, label %qwbody, label %qwtail\nqwbody:\n  \
             %qwj1 = add i64 %qwj, {WIDE}\n{each}qwtail:\n{last}qmid:\n  \
             %qbig = icmp uge i64 {n}, {WIDE}\n  \
             br i1 %qbig, label %qwide, label %qloop\nqshort:\n  \
             %qn32 = trunc i64 {n} to i32\n  %qlow0 = shl i32 1, %qn32\n  \
             %qlow = sub i32 %qlow0, 1\n  %qkeep = bitcast i32 %qlow to {mask}\n  \
             %qsx = {load} align 1 {pa}, {mask} %qkeep, {v} zeroinitializer), \
             !tbaa !5\n  \
             %qsy = {load} align 1 {pb}, {mask} %qkeep, {v} zeroinitializer), \
             !tbaa !5\n  \
             %qsd = icmp ne {v} %qsx, %qsy\n  %qsm = bitcast {mask} %qsd to i32\n  \
             %qsany = icmp ne i32 %qsm, 0\n  \
             br i1 %qsany, label %qtest, label %qsame\nqloop:\n  \
             %qi = phi i64 [ 0, %qmid ], [ 0, %qwide ], [ %qwj, %qwbody ], \
             [ %qwend, %qwtail ], [ %qnext, %qmore ]\n  \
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
             %qdx = getelementptr i8, ptr {pa}, i64 %qpos\n  \
             %qdy = getelementptr i8, ptr {pb}, i64 %qpos\n  \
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
                    "  %qz = call i32 @llvm.ctlz.i32(i32 %qmm, i1 true)\n  \
                     %qk0 = sub i32 {high}, %qz\n"
                ),
            ),
            false => (
                format!(
                    "  %qlast = sub i64 {n}, {LANES}\n  \
                     %qat = call i64 @llvm.umin.i64(i64 %qi, i64 %qlast)\n"
                ),
                "  %qk0 = call i32 @llvm.cttz.i32(i32 %qmm, i1 true)\n".into(),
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
             %qshit = icmp ne i32 %qsm, 0\n  \
             br i1 %qshit, label %qmatch, label %qnone\nqloop:\n  \
             %qi = phi i64 [ 0, %qsize ], [ %qnext, %qmore ]\n{at}  \
             %qp = getelementptr i8, ptr {ph}, i64 %qat\n  \
             %qx = load {v}, ptr %qp, align 1, !tbaa !5\n{run}  \
             %qhit = icmp ne i32 %qxm, 0\n  \
             br i1 %qhit, label %qmatch, label %qmore\nqmore:\n  \
             %qnext = add i64 %qi, {LANES}\n  \
             %qgo = icmp ult i64 %qnext, {n}\n  \
             br i1 %qgo, label %qloop, label %qnone\nqmatch:\n  \
             %qmm = phi i32 [ %qsm, %qsmall ], [ %qxm, %qloop ]\n  \
             %qma = phi i64 [ 0, %qsmall ], [ %qat, %qloop ]\n{bit}  \
             %qk = zext i32 %qk0 to i64\n  %qpos = add i64 %qma, %qk\n  \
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
        let scan = |at: &str, k: &str| {
            format!(
                "  %q{k}p = getelementptr i8, ptr {ph}, i64 {at}\n  \
                 %q{k}x = load {v}, ptr %q{k}p, align 1, !tbaa !5\n  \
                 %q{k}atl = add i64 {at}, %ql\n  \
                 %q{k}pl = getelementptr i8, ptr {ph}, i64 %q{k}atl\n  \
                 %q{k}y = load {v}, ptr %q{k}pl, align 1, !tbaa !5\n  \
                 %q{k}x0 = xor {v} %q{k}x, %qv0\n  \
                 %q{k}y1 = xor {v} %q{k}y, %qv1\n  \
                 %q{k}xy = or {v} %q{k}x0, %q{k}y1\n  \
                 %q{k}sat = call {v} @llvm.usub.sat.v{LANES}i8({v} \
                 splat (i8 -128), {v} %q{k}xy)\n  \
                 %q{k}e = icmp slt {v} %q{k}sat, zeroinitializer\n  \
                 %q{k}m = bitcast {mask} %q{k}e to i32\n"
            )
        };
        let [head, run] = [scan("0", "f"), scan("%qto", "")];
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
             br i1 %qbig, label %qfirst, label %qsmall\nqfirst:\n{head}  \
             br label %qtest\nqsmall:\n  \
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
             br label %qsmall, !llvm.loop !10\nqloop:\n{run}  \
             br label %qtest\nqtest:\n  \
             %qta = phi i64 [ 0, %qsmall ], [ 0, %qfirst ], [ %qto, %qloop ]\n  \
             %qtm = phi i32 [ %qsm, %qsmall ], [ %qfm, %qfirst ], \
             [ %qm, %qloop ]\n  \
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
             %qnext = add i64 %qta, {LANES}\n  \
             %qgo = icmp ult i64 %qnext, %qw\n  \
             br i1 %qgo, label %qstep, label %qnone\nqstep:\n  \
             %qlast = sub i64 %qw, {LANES}\n  \
             %qto = call i64 @llvm.umin.i64(i64 %qnext, i64 %qlast)\n  \
             br label %qloop\n"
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

/// Answers each loop of `body` that runs a function of an extension set, by
/// the index of its landing: a loop from a landing to the jump back to it
/// whose instructions before its one branch out stand pure with two loads
/// among them, and whose moves after it, past the path to the landing it
/// leaves to where that path of moves and one jump out stands first, carry
/// the state `c` and the step `p` of the next element, where the branch
/// leaves at `p + 1` equal to an end the loop keeps, and where the code
/// past the loop reads only its next state and its next step of the
/// registers the loop writes and reaches only its first landing. Each loop
/// runs one function as [`self::looped`] reads it:
/// the byte loop of a table CRC, where `c` takes `t[(c & 0xff) ^ b] ^ (c >>
/// 8)` of the byte `b` at the address `p` from a table `t` in `data` equal to
/// the table of CRC-32/ISO-HDLC, and the ordered sum of products, where the
/// binary64 `c` takes `c + x · y` of the binary64 elements `x` and `y` at the
/// addresses `a + 8 p` and `b + 8 p` of two bases the loop keeps; a loop of
/// two branches out runs the gather as [`self::indexed`] reads it. `once`
/// holds the registers the record writes once.
fn crcs(
    body: &[Instruction],
    once: &BTreeSet<u32>,
    data: &[Data],
) -> BTreeMap<usize, Looped> {
    let (mut defs, mut landings) = (BTreeMap::new(), BTreeMap::new());
    for (i, each) in body.iter().enumerate() {
        if let Instruction::Label(Label(label)) = *each {
            landings.insert(label, i);
        }
        for written in self::writes(each) {
            if once.contains(&written.index) {
                defs.insert(written.index, (i, each));
            }
        }
    }
    let jumps =
        body.iter()
            .enumerate()
            .filter_map(|(last, each)| match *each {
                Instruction::Jump(Label(head)) => {
                    Some([*landings.get(&head)?, last])
                }
                _ => None,
            });
    let loops = jumps.filter(|&[first, last]| first < last);
    let found = loops.filter_map(|span| {
        let looped = self::looped(body, span, &defs, data);
        Some((
            span[0],
            looped.or_else(|| self::indexed(body, span, &defs))?,
        ))
    });
    found.collect()
}

/// Answers the loop of the `sum_i32` of the matrix set over the `gather_u32`
/// of the vector set from the landing at `first` to the jump back at `last` of
/// `body`: a loop whose instructions before its first branch, from the landing
/// that branch leaves to up to its second branch and the moves after that one
/// stand as [`self::crcs`] reads them, the first branch reading the 32-bit
/// index `i` at the 32-bit address `p` below a count the loop keeps, the
/// instructions it passes ending in the trap, and the second branch leaving
/// at `p + 4` equal to an end the loop keeps, where the 32-bit `c` takes `c +
/// v` of the 32-bit element `v` at the address `b + 4 i` of a base the loop
/// keeps. `defs` holds the index and the instruction of each register the
/// record writes once.
fn indexed(
    body: &[Instruction],
    [first, last]: [usize; 2],
    defs: &BTreeMap<u32, (usize, &Instruction)>,
) -> Option<Looped> {
    let span = &body[first..=last];
    let branch = |it: &Instruction| matches!(it, Instruction::Branch { .. });
    let at = span.iter().position(branch)?;
    let (
        Instruction::Label(head),
        &Instruction::Branch {
            condition: inside,
            to: fine,
        },
    ) = (&span[0], &span[at])
    else {
        return None;
    };
    let fine = Instruction::Label(fine);
    let landing = at + 1 + span[at + 1..].iter().position(|it| *it == fine)?;
    let out = landing + span[landing..].iter().position(branch)?;
    let Instruction::Branch {
        condition,
        to: exit,
    } = span[out]
    else {
        return None;
    };
    let pure = |(each, next): (&Instruction, &Instruction)| match *each {
        Instruction::Label(_)
        | Instruction::Const { .. }
        | Instruction::Move { .. }
        | Instruction::Select { .. }
        | Instruction::Compare { .. }
        | Instruction::MemorySize { .. } => true,
        Instruction::Jump(to) => *next == Instruction::Label(to),
        Instruction::Binary { .. } => {
            !each.families().contains(Families::DIVIDE)
        }
        Instruction::Convert { op, .. } => {
            matches!(op, Convert::Wrap | Convert::ExtendS | Convert::ExtendU)
        }
        Instruction::Load { access, .. } => !access.atomic,
        _ => false,
    };
    let stop = &span[at + 1..landing];
    let calls = stop
        .iter()
        .filter(|it| matches!(it, Instruction::Call { .. }));
    let stops = matches!(stop.last(), Some(Instruction::Trap))
        && calls.count() == 1
        && stop.iter().zip(&stop[1..]).all(|(each, next)| match *each {
            Instruction::Label(_)
            | Instruction::Const { .. }
            | Instruction::Call { .. } => true,
            Instruction::Jump(to) => *next == Instruction::Label(to),
            _ => false,
        });
    let steps = span[..at].iter().zip(&span[1..at + 1]);
    let further = span[landing..out].iter().zip(&span[landing + 1..out + 1]);
    let loads = |it: &[Instruction]| {
        it.iter()
            .filter(|each| matches!(each, Instruction::Load { .. }))
            .count()
    };
    let mut latch = Vec::new();
    for (each, next) in span[out + 1..].iter().zip(&span[out + 2..]) {
        match *each {
            Instruction::Label(_) | Instruction::Move { .. } => {}
            Instruction::Jump(to) if *next == Instruction::Label(to) => {}
            _ => return None,
        }
        if let Instruction::Move { to, from } = *each
            && !defs.contains_key(&to.index)
        {
            latch.push((to, from));
        }
    }
    let shaped = loads(&span[..at]) == 1 && loads(&span[landing..out]) == 1;
    let mut steps = steps.chain(further);
    if !stops || !shaped || latch.len() != 2 || !steps.all(pure) {
        return None;
    }
    let def = |r: Register| defs.get(&r.index).map(|&(_, it)| it);
    let step = |r: Register| {
        let &(i, it) = defs.get(&r.index)?;
        let inner = (first..first + at).contains(&i)
            || (first + landing..first + out).contains(&i);
        inner.then_some(it)
    };
    let source = |mut r: Register| {
        for _ in body {
            match def(r) {
                Some(
                    Instruction::Move { from, .. }
                    | Instruction::Convert {
                        op: Convert::ExtendU,
                        from,
                        ..
                    },
                ) => r = *from,
                _ => break,
            }
        }
        r
    };
    let number = |r: Register| match def(source(r)) {
        Some(&Instruction::Const {
            value: Value::I32(bits),
            ..
        }) => Some(u64::from(bits)),
        Some(&Instruction::Const {
            value: Value::I64(bits),
            ..
        }) => Some(bits),
        _ => None,
    };
    // `x` of `r = x op k` for the constant `k`, which an addition also takes
    // on the left.
    let by = |r: Register, op: Binary, k: u64| match *step(source(r))? {
        Instruction::Binary { op: o, a, b, .. }
            if o == op && number(b) == Some(k) =>
        {
            Some(source(a))
        }
        Instruction::Binary { op: o, a, b, .. }
            if o == op && number(a) == Some(k) && op == Binary::Add =>
        {
            Some(source(b))
        }
        _ => None,
    };
    let increments = |&(to, from): &(Register, Register)| {
        by(from, Binary::Add, 4) == Some(to)
    };
    let &(p, pn) = latch.iter().find(|&it| increments(it))?;
    let &(c, cn) = latch.iter().find(|&it| !increments(it))?;
    let (cn, pn) = (source(cn), source(pn));
    // The register `x` and the offset of `r = load u32 [x + offset]`.
    let word = |r: Register| match *step(source(r))? {
        Instruction::Load {
            to,
            access:
                Access {
                    address,
                    offset,
                    bytes: Bytes::Four,
                    atomic: false,
                },
            signed: false,
        } if to.ty == Type::I32 => Some((source(address), offset)),
        _ => None,
    };
    let Instruction::Compare {
        op: Compare::Eq,
        a,
        b,
        ..
    } = *step(source(condition))?
    else {
        return None;
    };
    let mut ends = [(a, b), (b, a)].into_iter();
    let end = ends.find(|&(x, _)| source(x) == source(pn))?.1;
    let Instruction::Compare {
        op: Compare::LtU,
        a: index,
        b: count,
        ..
    } = *step(source(inside))?
    else {
        return None;
    };
    let Instruction::Binary {
        op: Binary::Add,
        a,
        b,
        ..
    } = *step(cn)?
    else {
        return None;
    };
    let mut pairs = [(a, b), (b, a)].into_iter();
    let value = pairs.find(|&(s, _)| source(s) == c)?.1;
    let (at_index, near) = word(index)?;
    let (address, far) = word(value)?;
    let Instruction::Binary {
        op: Binary::Add,
        a,
        b,
        ..
    } = *step(address)?
    else {
        return None;
    };
    let mut pairs = [(a, b), (b, a)].into_iter();
    let base =
        pairs.find(|&(x, _)| by(x, Binary::Shl, 2) == Some(source(index)));
    let base = base?.1;
    let label = |each: &Instruction| match *each {
        Instruction::Label(Label(label)) => Some(label),
        _ => None,
    };
    let inner: BTreeSet<_> = span[1..].iter().filter_map(label).collect();
    let written = span.iter().flat_map(self::writes).map(|it| it.index);
    let kept = |r: Register| written.clone().all(|it| it != r.index);
    let past: BTreeSet<_> = written
        .clone()
        .filter(|&it| it != cn.index && it != pn.index)
        .collect();
    let mut outside = body[..first].iter().chain(&body[last + 1..]);
    let alone = outside.all(|each| {
        let read = self::reads(each);
        let reached = self::targets(each);
        read.iter().all(|it| !past.contains(&it.index))
            && reached.iter().all(|it| !inner.contains(it))
    });
    let typed = [c, cn, p, pn, end, base, count]
        .iter()
        .all(|it| it.ty == Type::I32);
    let found = typed
        && at_index == p
        && kept(end)
        && kept(base)
        && kept(count)
        && alone
        && !inner.contains(&exit.0);
    let function = Function::Gather {
        bases: [base, count],
        offsets: [near, far],
        stop: stop.to_vec(),
    };
    found.then_some(Looped {
        last,
        labels: [*head, exit],
        reads: [c, p, end],
        writes: [cn, pn],
        leave: Vec::new(),
        function,
    })
}

/// Answers the loop of a function of an extension set from the landing at
/// `first` to the jump back at `last` of `body`, as [`self::crcs`] reads it,
/// where `defs` holds the index and the instruction of each register the
/// record writes once.
fn looped(
    body: &[Instruction],
    [first, last]: [usize; 2],
    defs: &BTreeMap<u32, (usize, &Instruction)>,
    data: &[Data],
) -> Option<Looped> {
    let span = &body[first..=last];
    let at = span
        .iter()
        .position(|it| matches!(it, Instruction::Branch { .. }));
    let at = at?;
    let (
        Instruction::Label(head),
        Instruction::Branch {
            condition,
            to: exit,
        },
    ) = (&span[0], &span[at])
    else {
        return None;
    };
    let pure = |(each, next): (&Instruction, &Instruction)| match *each {
        Instruction::Label(_)
        | Instruction::Const { .. }
        | Instruction::Move { .. }
        | Instruction::Select { .. }
        | Instruction::Compare { .. }
        | Instruction::MemorySize { .. } => true,
        Instruction::Jump(to) => *next == Instruction::Label(to),
        Instruction::Binary { .. } => {
            !each.families().contains(Families::DIVIDE)
        }
        Instruction::Convert { op, .. } => {
            matches!(op, Convert::Wrap | Convert::ExtendS | Convert::ExtendU)
        }
        Instruction::Load { access, .. } => !access.atomic,
        _ => false,
    };
    let loads = span[..at].iter();
    let loads = loads.filter(|it| matches!(it, Instruction::Load { .. }));
    // The path to the landing the branch leaves to where it stands between the
    // branch and the latch: its landing, its moves and its jump out of the
    // loop, which the spelling writes past the call.
    let (mut back, mut leave) = (at + 1, Vec::new());
    if let (Some(&Instruction::Jump(rest)), Some(&Instruction::Label(out))) =
        (span.get(at + 1), span.get(at + 2))
        && out == *exit
        && rest != out
    {
        let jump = |it: &Instruction| matches!(it, Instruction::Jump(_));
        let end = at + 2 + span[at + 2..].iter().position(jump)?;
        (back, leave) = (end + 1, span[at + 2..=end].to_vec());
        let mut moves = leave[1..leave.len() - 1].iter();
        let moves = moves.all(|it| matches!(it, Instruction::Move { .. }));
        if !moves || span.get(back) != Some(&Instruction::Label(rest)) {
            return None;
        }
    }
    let mut latch = Vec::new();
    for (each, next) in span[back..].iter().zip(&span[back + 1..]) {
        match *each {
            Instruction::Label(_) | Instruction::Move { .. } => {}
            Instruction::Jump(to) if *next == Instruction::Label(to) => {}
            _ => return None,
        }
        if let Instruction::Move { to, from } = *each
            && !defs.contains_key(&to.index)
        {
            latch.push((to, from));
        }
    }
    let mut steps = span[..at].iter().zip(&span[1..]);
    if loads.count() != 2 || latch.len() != 2 || !steps.all(pure) {
        return None;
    }
    let def = |r: Register| defs.get(&r.index).map(|&(_, it)| it);
    let step = |r: Register| {
        let &(i, it) = defs.get(&r.index)?;
        (first..first + at).contains(&i).then_some(it)
    };
    let source = |mut r: Register| {
        for _ in body {
            match def(r) {
                Some(
                    Instruction::Move { from, .. }
                    | Instruction::Convert {
                        op: Convert::ExtendU,
                        from,
                        ..
                    },
                ) => r = *from,
                _ => break,
            }
        }
        r
    };
    let number = |r: Register| match def(source(r)) {
        Some(&Instruction::Const {
            value: Value::I32(bits),
            ..
        }) => Some(u64::from(bits)),
        Some(&Instruction::Const {
            value: Value::I64(bits),
            ..
        }) => Some(bits),
        _ => None,
    };
    // `x` of `r = x op k` for the constant `k`, which an addition, a
    // conjunction and an exclusive disjunction also take on the left.
    let by = |r: Register, op: Binary, k: u64| match *step(source(r))? {
        Instruction::Binary { op: o, a, b, .. }
            if o == op && number(b) == Some(k) =>
        {
            Some(source(a))
        }
        Instruction::Binary { op: o, a, b, .. }
            if o == op
                && number(a) == Some(k)
                && matches!(op, Binary::Add | Binary::And | Binary::Xor) =>
        {
            Some(source(b))
        }
        _ => None,
    };
    let increments = |&(to, from): &(Register, Register)| {
        by(from, Binary::Add, 1) == Some(to)
    };
    let &(p, pn) = latch.iter().find(|&it| increments(it))?;
    let &(c, cn) = latch.iter().find(|&it| !increments(it))?;
    let (cn, pn) = (source(cn), source(pn));
    let Instruction::Compare {
        op: Compare::Eq,
        a,
        b,
        ..
    } = *step(source(*condition))?
    else {
        return None;
    };
    let mut ends = [(a, b), (b, a)].into_iter();
    let end = ends.find(|&(x, _)| source(x) == source(pn))?.1;
    let label = |each: &Instruction| match *each {
        Instruction::Label(Label(label)) => Some(label),
        _ => None,
    };
    let inner: BTreeSet<_> = span[1..].iter().filter_map(label).collect();
    let looping = span[..=at].iter().chain(&span[back..]);
    let written = looping.flat_map(self::writes).map(|it| it.index);
    let kept = |r: Register| written.clone().all(|it| it != r.index);
    let past: BTreeSet<_> = written
        .clone()
        .filter(|&it| it != cn.index && it != pn.index)
        .collect();
    let outside = body[..first].iter().chain(&body[last + 1..]);
    let alone = outside.chain(&leave).all(|each| {
        let read = self::reads(each);
        let reached = self::targets(each);
        read.iter().all(|it| !past.contains(&it.index))
            && reached.iter().all(|it| !inner.contains(it))
    });
    let left = leave.is_empty() && inner.contains(&exit.0);
    if !kept(end) || !alone || left || pn.ty != p.ty {
        return None;
    }
    let (labels, reads, writes) = ([*head, *exit], [c, p, end], [cn, pn]);
    if c.ty == Type::F64 {
        let Instruction::Binary {
            op: Binary::Add,
            a,
            b,
            ..
        } = *step(cn)?
        else {
            return None;
        };
        let mut pairs = [(a, b), (b, a)].into_iter();
        let product = pairs.find(|&(s, _)| source(s) == c)?.1;
        let Instruction::Binary {
            op: Binary::Mul,
            a,
            b,
            ..
        } = *step(source(product))?
        else {
            return None;
        };
        // The base and the offset of a binary64 element at `base + 8 p`.
        let element = |r: Register| {
            let Instruction::Load {
                to,
                access:
                    Access {
                        address,
                        offset,
                        bytes: Bytes::Eight,
                        atomic: false,
                    },
                ..
            } = *step(source(r))?
            else {
                return None;
            };
            let Instruction::Binary {
                op: Binary::Add,
                a,
                b,
                ..
            } = *step(source(address))?
            else {
                return None;
            };
            let scaled = |(x, base): (Register, Register)| {
                let index = by(x, Binary::Shl, 3)?;
                let wrapped = match step(index) {
                    Some(&Instruction::Convert {
                        op: Convert::Wrap,
                        from,
                        ..
                    }) => from == p && p.ty == Type::I64,
                    _ => false,
                };
                let typed = wrapped || (index == p && p.ty == base.ty);
                (typed && base.ty == x.ty && kept(base)).then_some(base)
            };
            let base = [(a, b), (b, a)].into_iter().find_map(scaled)?;
            (to.ty == Type::F64).then_some((base, offset))
        };
        let ((x, left), (y, right)) = (element(a)?, element(b)?);
        let function = Function::Products {
            bases: [x, y],
            offsets: [left, right],
        };
        let found = Looped {
            last,
            labels,
            reads,
            writes,
            leave,
            function,
        };
        return (cn.ty == Type::F64).then_some(found);
    }
    let Instruction::Binary {
        op: Binary::Xor,
        a,
        b,
        ..
    } = *step(source(cn))?
    else {
        return None;
    };
    let mut pairs = [(a, b), (b, a)].into_iter();
    let t = pairs.find(|&(s, _)| by(s, Binary::ShrU, 8) == Some(c));
    let Instruction::Load {
        access:
            Access {
                address,
                offset,
                bytes: Bytes::Four,
                atomic: false,
            },
        ..
    } = *step(source(t?.1))?
    else {
        return None;
    };
    let Instruction::Binary {
        op: Binary::Add,
        a,
        b,
        ..
    } = *step(source(address))?
    else {
        return None;
    };
    let mut pairs = [(a, b), (b, a)].into_iter();
    let scaled = |(x, k)| Some((by(x, Binary::Shl, 2)?, number(k)?));
    let (index, base) = pairs.find_map(scaled)?;
    let Instruction::Binary {
        op: Binary::Xor,
        a,
        b,
        ..
    } = *step(index)?
    else {
        return None;
    };
    let mut pairs = [(a, b), (b, a)].into_iter();
    let byte = pairs.find(|&(m, _)| by(m, Binary::And, 255) == Some(c));
    let Instruction::Load {
        access:
            Access {
                address: from,
                offset: skew,
                bytes: Bytes::One,
                atomic: false,
            },
        signed: false,
        ..
    } = *step(source(byte?.1))?
    else {
        return None;
    };
    let start = base.checked_add(offset)?;
    let table = data.iter().find_map(|each| {
        let from = usize::try_from(start.checked_sub(each.at)?).ok()?;
        let size = size_of_val(&cipher::consts::CRC32);
        each.bytes.get(from..from.checked_add(size)?)
    })?;
    let crc32 = cipher::consts::CRC32.iter().flat_map(|it| it.to_le_bytes());
    let found = c.ty == Type::I32
        && cn.ty == Type::I32
        && source(from) == p
        && table.iter().copied().eq(crc32);
    found.then_some(Looped {
        last,
        labels,
        reads,
        writes,
        leave,
        function: Function::Crc32 { offset: skew },
    })
}

/// Answers the registers `instruction` reads.
fn reads(instruction: &Instruction) -> Vec<Register> {
    let mut read = self::inputs(instruction);
    read.extend(self::access(instruction).map(|it| it.address));
    match *instruction {
        Instruction::Branch { condition: one, .. }
        | Instruction::Switch { index: one, .. }
        | Instruction::Store { from: one, .. }
        | Instruction::Atomic { value: one, .. }
        | Instruction::Notify { count: one, .. }
        | Instruction::GlobalSet { from: one, .. }
        | Instruction::MemoryGrow { pages: one, .. }
        | Instruction::TableGet { index: one, .. } => read.push(one),
        Instruction::Exchange {
            expected: a,
            replacement: b,
            ..
        }
        | Instruction::Wait {
            expected: a,
            timeout: b,
            ..
        }
        | Instruction::TableSet {
            index: a, from: b, ..
        }
        | Instruction::TableGrow {
            value: a, count: b, ..
        } => read.extend([a, b]),
        Instruction::MemoryCopy {
            to: a,
            from: b,
            length: c,
        }
        | Instruction::MemoryFill {
            to: a,
            value: b,
            length: c,
        }
        | Instruction::MemoryInit {
            to: a,
            from: b,
            length: c,
            ..
        }
        | Instruction::TableFill {
            to: a,
            value: b,
            count: c,
            ..
        }
        | Instruction::TableCopy {
            to: a,
            from: b,
            count: c,
            ..
        }
        | Instruction::TableInit {
            to: a,
            from: b,
            count: c,
            ..
        } => read.extend([a, b, c]),
        Instruction::CallIndirect {
            callee,
            ref arguments,
            ..
        } => {
            read.push(callee);
            read.extend(arguments);
        }
        Instruction::Call { ref arguments, .. }
        | Instruction::Host { ref arguments, .. }
        | Instruction::Return(ref arguments) => read.extend(arguments),
        _ => {}
    }
    read
}

/// Answers the landings `instruction` transfers to.
fn targets(instruction: &Instruction) -> Vec<u32> {
    match instruction {
        Instruction::Jump(to) | Instruction::Branch { to, .. } => vec![to.0],
        Instruction::Switch {
            targets, default, ..
        } => targets.iter().chain([default]).map(|it| it.0).collect(),
        _ => Vec::new(),
    }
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

/// Answers the binary32 or binary64 `value` in the hexadecimal spelling of
/// LLVM.
fn hex(value: impl Into<f64>) -> String {
    format!("0x{:016X}", value.into().to_bits())
}

/// Answers the lines that sum the series `SINE` of `sin(%qr)` in the order of
/// Horner into `%qz`, its sign flipped where the high bit of `%qo` stands
/// and, for the sine, where `x` is negative.
fn series(x: &str, cosine: bool) -> String {
    let mut text = "  %qq = fmul float %qr, %qr\n".to_string();
    let mut sum = self::hex(SINE[3]);
    for (k, &term) in SINE[..3].iter().rev().enumerate() {
        text += &format!(
            "  %qc{k} = call float @llvm.fma.f32(float {sum}, float %qq, \
             float {})\n",
            self::hex(term)
        );
        sum = format!("%qc{k}");
    }
    let sign = if cosine { 0 } else { i32::MIN };
    text + &format!(
        "  %qu = fmul float {sum}, %qq\n  \
         %qy0 = call float @llvm.fma.f32(float %qu, float %qr, float %qr)\n  \
         %qyb = bitcast float %qy0 to i32\n  \
         %qab = bitcast float {x} to i32\n  \
         %qsg = and i32 %qab, {sign}\n  \
         %qso = xor i32 %qsg, %qo\n  \
         %qzb = xor i32 %qyb, %qso\n  \
         %qz = bitcast i32 %qzb to float\n"
    )
}

/// Answers the functions of the large arguments of the binary32 sine, `@t0`,
/// and cosine, `@t1`: the 96 bits of `INVERSE_PI` from the bit the exponent
/// of `|x|` reaches on, times the significand of `|x|`, hold `|x| / π`
/// modulo 2, for the cosine plus `1/2`, with 95 bits below its point; its
/// nearest whole number `n` and the rest `f` take `r = f · π`, and
/// [`self::series`] answers from `r`, infinity and NaN answering NaN, each
/// with the variants [`self::variants`] writes into `used` and keeping the
/// general registers of its callers.
fn reduction(used: &mut BTreeSet<String>) -> String {
    let [w0, w1, w2, w3] = INVERSE_PI;
    let (half, scale) = (1_u128 << 94, PI / 9_223_372_036_854_775_808.0);
    let (scale, mut text) =
        (format!("0x{:016X}", scale.to_bits()), String::new());
    for c in 0..2_u8 {
        let phase = half * u128::from(c);
        text += &format!(
            "define internal preserve_mostcc float @t{c}(float %qa) #3 \
             {{\n  \
             %qx = call float @llvm.fabs.f32(float %qa)\n  \
             %qb = bitcast float %qx to i32\n  \
             %qe = lshr i32 %qb, 23\n  \
             %qd = sub i32 311, %qe\n  \
             %qdw = zext i32 %qd to i256\n  \
             %qw = lshr i256 u0x{w0:016X}{w1:016X}{w2:016X}{w3:016X}, %qdw\n  \
             %qwt = trunc i256 %qw to i96\n  \
             %qmf = and i32 %qb, 8388607\n  \
             %qmo = or i32 %qmf, 8388608\n  \
             %qmz = zext i32 %qmo to i96\n  \
             %qp0 = mul i96 %qwt, %qmz\n  \
             %qp = add i96 %qp0, {phase}\n  \
             %qh = add i96 %qp, {half}\n  \
             %qn = lshr i96 %qh, 95\n  \
             %qnh = shl i96 %qn, 95\n  \
             %qf = sub i96 %qp, %qnh\n  \
             %qfh = ashr i96 %qf, 32\n  \
             %qft = trunc i96 %qfh to i64\n  \
             %qfd = sitofp i64 %qft to double\n  \
             %qrd = fmul double %qfd, {scale}\n  \
             %qr = fptrunc double %qrd to float\n  \
             %qnt = trunc i96 %qn to i32\n  \
             %qo = shl i32 %qnt, 31\n{}  \
             %qfin = fcmp one float %qx, 0x7FF0000000000000\n  \
             %qnan = fsub float %qa, %qa\n  \
             %qy = select i1 %qfin, float %qz, float %qnan\n  \
             ret float %qy\n}}\n",
            self::series("%qa", c == 1),
        );
        text += &self::variants(&format!("t{c}"), 1, used);
    }
    text
}

/// Answers the variants `@<f>.<lanes>` of the function `@<f>` of `arity`
/// binary32 values the vectorizer of LLVM calls over vectors of `WAVES`
/// lanes under a mask, each kept in `used`: each calls `@<f>`, which keeps
/// the general registers of its callers, on each lane where the mask holds
/// a lane, and joins its caller.
fn variants(f: &str, arity: usize, used: &mut BTreeSet<String>) -> String {
    let mut text = String::new();
    for n in WAVES {
        used.insert(format!("ptr @{f}.{n}"));
        let v = format!("<{n} x float>");
        let parameters: String =
            (0..arity).map(|k| format!("{v} %qx{k}, ")).collect();
        let lanes: String = (0..arity)
            .map(|k| format!("  %qy{k} = extractelement {v} %qx{k}, i32 %qi\n"))
            .collect();
        let arguments: Vec<_> =
            (0..arity).map(|k| format!("float %qy{k}")).collect();
        text += &format!(
            "define internal {v} @{f}.{n}({parameters}<{n} x i1> %qk) #1 \
             {{\nqa:\n  \
             %qb = bitcast <{n} x i1> %qk to i{n}\n  \
             %qz = icmp eq i{n} %qb, 0\n  \
             br i1 %qz, label %qe, label %ql\nql:\n  \
             %qi = phi i32 [ 0, %qa ], [ %qj, %ql ]\n  \
             %qv = phi {v} [ %qx0, %qa ], [ %qw, %ql ]\n{lanes}  \
             %qt = call preserve_mostcc float @{f}({})\n  \
             %qw = insertelement {v} %qv, float %qt, i32 %qi\n  \
             %qj = add i32 %qi, 1\n  \
             %qd = icmp eq i32 %qj, {n}\n  \
             br i1 %qd, label %qe, label %ql\nqe:\n  \
             %qr = phi {v} [ %qx0, %qa ], [ %qw, %ql ]\n  \
             ret {v} %qr\n}}\n",
            arguments.join(", ")
        );
    }
    text
}

/// Answers the lines that take `2^E`, `E = y · log2(|x|)`, of the binary32
/// values `x` and `y` into `%pz`, and `E` into `%pEn`: the significand `m` of
/// `|x|` in binary64 from `sqrt(1/2)` below `sqrt(2)` and its exponent `e`,
/// negative infinity for zero and, where `special` holds, infinity for
/// infinity, `log2(|x|) = e + t · LOGARITHM(t)`, `t = m - 1`, `E` of NaN as
/// zero, where `special` holds clamped to the bounds of `POWERS`, `E = k + f`
/// with `k` whole, and `2^E = 2^k + f · 2^k · POWER(f)`, rounded once to
/// binary32.
fn exponent(x: &str, y: &str, special: bool) -> String {
    let [shift, _, low, high] = POWERS.map(self::hex);
    let (half, one) = (FRAC_1_SQRT_2.to_bits(), 1.0_f64.to_bits());
    let (logarithm, q) = self::estrin("pq", "%pt", &LOGARITHM);
    let (power, p) = self::estrin("pp", "%pg", &POWER);
    let (e, infinity, bounds) = match special {
        true => (
            "%pei",
            "  %pi = fcmp oeq float %pa, 0x7FF0000000000000\n  \
             %pei = select i1 %pi, double 0x7FF0000000000000, double %pe0\n"
                .to_string(),
            format!(
                "  %pEl = call double @llvm.maxnum.f64(double %pEn, \
                 double {low})\n  \
                 %pE = call double @llvm.minnum.f64(double %pEl, \
                 double {high})\n"
            ),
        ),
        false => ("%pe0", String::new(), String::new()),
    };
    let exponent = if special { "%pE" } else { "%pEn" };
    format!(
        "  %pa = call float @llvm.fabs.f32(float {x})\n  \
         %pd = fpext float %pa to double\n  \
         %pb = bitcast double %pd to i64\n  \
         %ps = sub i64 %pb, {half}\n  \
         %pk = ashr i64 %ps, 52\n  \
         %ph = shl i64 %pk, 52\n  \
         %pmb = sub i64 %pb, %ph\n  \
         %pm = bitcast i64 %pmb to double\n  \
         %pt = fadd double %pm, -1.0\n{logarithm}  \
         %pkf = sitofp i64 %pk to double\n  \
         %p0 = fcmp oeq float %pa, 0.0\n  \
         %pe0 = select i1 %p0, double 0xFFF0000000000000, \
         double %pkf\n{infinity}  \
         %pl2 = call double @llvm.fma.f64(double %pt, double {q}, \
         double {e})\n  \
         %py = fpext float {y} to double\n  \
         %pE0 = fmul double %py, %pl2\n  \
         %pEo = fcmp ord double %pE0, 0.0\n  \
         %pEn = select i1 %pEo, double %pE0, double 0.0\n{bounds}  \
         %pn0 = fadd double {exponent}, {shift}\n  \
         %pn = fsub double %pn0, {shift}\n  \
         %pg = fsub double {exponent}, %pn\n{power}  \
         %pnb = bitcast double %pn0 to i64\n  \
         %pns = shl i64 %pnb, 52\n  \
         %pnc = add i64 %pns, {one}\n  \
         %psc = bitcast i64 %pnc to double\n  \
         %pgs = fmul double %pg, %psc\n  \
         %pzd = call double @llvm.fma.f64(double {p}, double %pgs, \
         double %psc)\n  \
         %pz = fptrunc double %pzd to float\n"
    )
}

/// Answers the lines that sum the binary64 `series` at `x` from its lowest
/// power on by the scheme of Estrin, each pair of terms first, then each pair
/// of pairs over the square of `x` and upward, every value named after
/// `name`, and the name of the sum.
fn estrin(name: &str, x: &str, series: &[f64]) -> (String, String) {
    let mut terms: Vec<_> = series.iter().copied().map(self::hex).collect();
    let (mut text, mut power, mut level) = (String::new(), x.to_string(), 0);
    while terms.len() > 1 {
        let mut sums = Vec::new();
        for (i, pair) in terms.chunks(2).enumerate() {
            let [low, high] = pair else {
                sums.push(pair[0].clone());
                continue;
            };
            let sum = format!("%{name}{level}.{i}");
            text += &format!(
                "  {sum} = call double @llvm.fma.f64(double {high}, \
                 double {power}, double {low})\n"
            );
            sums.push(sum);
        }
        if sums.len() > 1 {
            let square = format!("%{name}{level}.s");
            text += &format!("  {square} = fmul double {power}, {power}\n");
            power = square;
        }
        (terms, level) = (sums, level + 1);
    }
    (text, terms.swap_remove(0))
}

/// Answers the function of the special arguments of the binary32 power,
/// `@p`: [`self::exponent`] with infinity and the bounds of `E`, the sign of
/// the answer flipped for a base whose sign bit stands and a whole odd
/// exponent, and NaN for a finite base below zero and an exponent with a
/// fraction, and for a NaN argument but an exponent of zero and a base of
/// one, with the variants [`self::variants`] writes into `used`; the
/// function keeps the general registers of its callers.
fn special(used: &mut BTreeSet<String>) -> String {
    let nan = self::hex(f32::NAN);
    format!(
        "define internal preserve_mostcc float @p(float %x, float %y) #3 \
         {{\n{}  \
         %tw = call float @llvm.trunc.f32(float %y)\n  \
         %ty = fmul float %y, 0.5\n  \
         %th = call float @llvm.trunc.f32(float %ty)\n  \
         %whole = fcmp oeq float %tw, %y\n  \
         %half = fcmp one float %th, %ty\n  \
         %odd = and i1 %whole, %half\n  \
         %xb = bitcast float %x to i32\n  \
         %sign = icmp slt i32 %xb, 0\n  \
         %flip = and i1 %sign, %odd\n  \
         %zn = fneg float %pz\n  \
         %z1 = select i1 %flip, float %zn, float %pz\n  \
         %below = fcmp olt float %x, 0.0\n  \
         %finite = fcmp ogt float %x, 0xFFF0000000000000\n  \
         %part = fcmp une float %tw, %y\n  \
         %g1 = and i1 %below, %finite\n  \
         %g2 = and i1 %g1, %part\n  \
         %g3 = fcmp uno float %x, %y\n  \
         %g4 = fcmp une float %y, 0.0\n  \
         %g5 = fcmp une float %x, 1.0\n  \
         %g6 = and i1 %g3, %g4\n  \
         %g7 = and i1 %g6, %g5\n  \
         %g8 = or i1 %g2, %g7\n  \
         %z = select i1 %g8, float {nan}, float %z1\n  \
         ret float %z\n}}\n{}",
        self::exponent("%x", "%y", true),
        self::variants("p", 2, used),
    )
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

/// Answers the element type of the product `name` of the matrix set, which
/// the native spelling writes as vector code.
const fn product(name: matrix::Name) -> Option<Type> {
    match name {
        matrix::Name::GemmI32 => Some(Type::I32),
        matrix::Name::GemmI64 => Some(Type::I64),
        matrix::Name::GemmF32 => Some(Type::F32),
        matrix::Name::GemmF64 => Some(Type::F64),
        matrix::Name::DotI32
        | matrix::Name::AxpyI32
        | matrix::Name::SumI32
        | matrix::Name::DotI64
        | matrix::Name::AxpyI64
        | matrix::Name::SumI64
        | matrix::Name::DotF32
        | matrix::Name::AxpyF32
        | matrix::Name::SumF32
        | matrix::Name::DotF64
        | matrix::Name::AxpyF64
        | matrix::Name::SumF64 => None,
    }
}

/// Answers the element type and the count of slices of the dot product or the
/// sum `name` of the matrix set, which the native spelling writes as vector
/// code.
const fn sums(name: matrix::Name) -> Option<(Type, usize)> {
    match name {
        matrix::Name::DotI32 => Some((Type::I32, 2)),
        matrix::Name::SumI32 => Some((Type::I32, 1)),
        matrix::Name::DotI64 => Some((Type::I64, 2)),
        matrix::Name::SumI64 => Some((Type::I64, 1)),
        matrix::Name::DotF32 => Some((Type::F32, 2)),
        matrix::Name::SumF32 => Some((Type::F32, 1)),
        matrix::Name::DotF64 => Some((Type::F64, 2)),
        matrix::Name::SumF64 => Some((Type::F64, 1)),
        matrix::Name::AxpyI32
        | matrix::Name::GemmI32
        | matrix::Name::AxpyI64
        | matrix::Name::GemmI64
        | matrix::Name::AxpyF32
        | matrix::Name::GemmF32
        | matrix::Name::AxpyF64
        | matrix::Name::GemmF64 => None,
    }
}

/// Answers the path of a product of the matrix set over `c` columns whose
/// rows of `b` follow each other in one run, over vectors of `lanes`
/// elements: each vector holds `lanes / c` rows of `b` and beside each the
/// element of the row of `a` that takes it, four sums apart over the depth,
/// then one vector at a time over the rows of `b` left, the last one masked
/// to the rows left, the lanes of each column folded into its cell of `c` at
/// the end; over half the elements of a line, a run of `b` that fits the
/// frame of the panels turns into it first for `PACKED` rows or more, each
/// vector holding the two rows of each column side by side, so every step
/// broadcasts its two elements of `a` in one load, two rows of `a` at once
/// over the same loads of the frame and the last odd row alone; a product
/// that [`self::turned`] takes runs its path.
fn folded(
    c: u64,
    lanes: u64,
    (e, suffix, size, float): (&str, &str, u64, bool),
    [rows, depth, across, to, pa, pb, pc]: [&str; 7],
) -> String {
    let g = lanes / c;
    let (v, h) = (format!("<{lanes} x {e}>"), format!("<{g} x {e}>"));
    let list = |n: u64, ty: &str, at: &dyn Fn(u64) -> u64| {
        let each: Vec<_> = (0..n).map(|i| format!("{ty} {}", at(i))).collect();
        each.join(", ")
    };
    let sum = ["add", "fadd"][usize::from(float)];
    let fused = |u: &str, acc: &str| match float {
        true => format!(
            "  %f{c}s{u} = call {v} @llvm.fma.v{lanes}{suffix}({v} \
             %f{c}av{u}, {v} %f{c}b{u}, {v} {acc})\n"
        ),
        false => format!(
            "  %f{c}p{u} = mul {v} %f{c}av{u}, %f{c}b{u}\n  \
             %f{c}s{u} = add {v} {acc}, %f{c}p{u}\n"
        ),
    };
    let path = |woven: bool, start: &str| {
        let spread = match woven {
            true => list(lanes, "i32", &|i| i % g),
            false => list(lanes, "i32", &|i| i / c),
        };
        let base = [pb, "%zpanel"][usize::from(woven)];
        let load = |u: &str, k: &str, masked: bool| {
            let [b, a] = [(v.as_str(), lanes, "mb"), (h.as_str(), g, "ma")]
                .map(|(ty, n, m)| {
                    let p = ["ap", "bp"][usize::from(n == lanes)];
                    match masked && !(woven && n == lanes) {
                        true => format!(
                            "call {ty} @llvm.masked.load.v{n}{suffix}.p0(ptr \
                             align 1 %f{c}{p}{u}, <{n} x i1> %f{c}{m}, {ty} \
                             zeroinitializer)"
                        ),
                        false => format!("load {ty}, ptr %f{c}{p}{u}, align 1"),
                    }
                });
            format!(
                "  %f{c}bo{u} = mul i64 {k}, {}\n  \
                 %f{c}bp{u} = getelementptr i8, ptr {base}, i64 %f{c}bo{u}\n  \
                 %f{c}b{u} = {b}, !tbaa !5\n  \
                 %f{c}ai{u} = add i64 %f{c}ra, {k}\n  \
                 %f{c}ab{u} = mul i64 %f{c}ai{u}, {size}\n  \
                 %f{c}ap{u} = getelementptr i8, ptr {pa}, i64 %f{c}ab{u}\n  \
                 %f{c}a{u} = {a}, !tbaa !5\n  \
                 %f{c}av{u} = shufflevector {h} %f{c}a{u}, {h} poison, \
                 <{lanes} x i32> <{spread}>\n",
                c * size
            )
        };
        let [mut phis, mut steps] = [const { String::new() }; 2];
        for u in 0..4 {
            let (n, acc) = (u.to_string(), format!("%f{c}acc{u}"));
            phis += &format!(
                "  {acc} = phi {v} [ zeroinitializer, %f{c}line ], \
                 [ %f{c}s{u}, %f{c}sum ]\n"
            );
            steps += &format!("  %f{c}k{u} = add i64 %f{c}i, {}\n", u * g);
            steps +=
                &(load(&n, &format!("%f{c}k{u}"), false) + &fused(&n, &acc));
        }
        let mut total = format!(
            "  %f{c}t1 = {sum} {v} %f{c}y, %f{c}acc1\n  \
             %f{c}t2 = {sum} {v} %f{c}t1, %f{c}acc2\n  \
             %f{c}t3 = {sum} {v} %f{c}t2, %f{c}acc3\n"
        );
        let (mut w, mut last) = (lanes, format!("%f{c}t3"));
        while w > c {
            let (half, ty, k) = (w / 2, format!("<{w} x {e}>"), w / c / 2);
            let [lo, hi] = [0, half].map(|at| match woven {
                true => list(half, "i32", &|i| i / k * 2 * k + i % k + at / c),
                false => list(half, "i32", &|i| i + at),
            });
            total += &format!(
                "  %f{c}lo{w} = shufflevector {ty} {last}, {ty} poison, \
                 <{half} x i32> <{lo}>\n  \
                 %f{c}hi{w} = shufflevector {ty} {last}, {ty} poison, \
                 <{half} x i32> <{hi}>\n  \
                 %f{c}w{w} = {sum} <{half} x {e}> %f{c}lo{w}, %f{c}hi{w}\n"
            );
            (w, last) = (half, format!("%f{c}w{w}"));
        }
        let masks = [("mb", lanes, "%f{c}nb"), ("ma", g, "%f{c}left")].map(
            |(m, n, count)| {
                let count = count.replace("{c}", &c.to_string());
                let order = list(n, "i64", &|i| i);
                format!(
                    "  %f{c}{m}i = insertelement <{n} x i64> poison, i64 \
                     {count}, i64 0\n  \
                     %f{c}{m}s = shufflevector <{n} x i64> %f{c}{m}i, <{n} x \
                     i64> poison, <{n} x i32> zeroinitializer\n  \
                     %f{c}{m} = icmp ult <{n} x i64> <{order}>, %f{c}{m}s\n"
                )
            },
        );
        let [mb, ma] = masks;
        format!(
            "f{c}row:\n  \
             %f{c}r = phi i64 [ {start} ], [ %f{c}r1, %f{c}put ]\n  \
             %f{c}rend = icmp uge i64 %f{c}r, {rows}\n  \
             br i1 %f{c}rend, label %fdone, label %f{c}line\nf{c}line:\n  \
             %f{c}ra = mul i64 %f{c}r, {across}\n  br label %f{c}k\nf{c}k:\n  \
             %f{c}i = phi i64 [ 0, %f{c}line ], [ %f{c}i1, %f{c}sum ]\n{phis}  \
             %f{c}i1 = add i64 %f{c}i, {}\n  \
             %f{c}more = icmp ule i64 %f{c}i1, {depth}\n  \
             br i1 %f{c}more, label %f{c}sum, label %f{c}rest\nf{c}sum:\n\
             {steps}  br label %f{c}k, !llvm.loop !10\nf{c}rest:\n  \
             %f{c}j = phi i64 [ %f{c}i, %f{c}k ], [ %f{c}j1, %f{c}one ]\n  \
             %f{c}x = phi {v} [ %f{c}acc0, %f{c}k ], [ %f{c}so, %f{c}one ]\n  \
             %f{c}j1 = add i64 %f{c}j, {g}\n  \
             %f{c}whole = icmp ule i64 %f{c}j1, {depth}\n  \
             br i1 %f{c}whole, label %f{c}one, label %f{c}last\n\
             f{c}one:\n{}{}  \
             br label %f{c}rest, !llvm.loop !10\nf{c}last:\n  \
             %f{c}left = sub i64 {depth}, %f{c}j\n  \
             %f{c}none = icmp eq i64 %f{c}left, 0\n  \
             br i1 %f{c}none, label %f{c}put, label %f{c}step\nf{c}step:\n  \
             %f{c}nb = mul i64 %f{c}left, {c}\n{mb}{ma}{}{}  \
             br label %f{c}put\nf{c}put:\n  \
             %f{c}y = phi {v} [ %f{c}x, %f{c}last ], [ %f{c}st, %f{c}step ]\n\
             {total}  \
             %f{c}co = mul i64 %f{c}r, {to}\n  \
             %f{c}cb = mul i64 %f{c}co, {size}\n  \
             %f{c}cp = getelementptr i8, ptr {pc}, i64 %f{c}cb\n  \
             store <{c} x {e}> {last}, ptr %f{c}cp, align 1, !tbaa !5\n  \
             %f{c}r1 = add i64 %f{c}r, 1\n  br label %f{c}row\n",
            4 * g,
            load("o", &format!("%f{c}j"), false),
            fused("o", &format!("%f{c}x")),
            load("t", &format!("%f{c}j"), true),
            fused("t", &format!("%f{c}x")),
        )
    };
    let pair = || {
        let spread = list(lanes, "i32", &|i| i % g);
        let step = |n: &str, k: &str, masked: bool, acc: &str| {
            let mut text = format!(
                "  %u{c}bo{n} = mul i64 {k}, {}\n  \
                 %u{c}bp{n} = getelementptr i8, ptr %zpanel, i64 %u{c}bo{n}\n  \
                 %u{c}b{n} = load {v}, ptr %u{c}bp{n}, align 1, !tbaa !5\n",
                c * size
            );
            for q in 0..2 {
                let a = format!("%u{c}a{q}{n}");
                let acc = acc.replace('Q', &q.to_string());
                let load = match masked {
                    true => format!(
                        "call {h} @llvm.masked.load.v{g}{suffix}.p0(ptr align 1 \
                         %u{c}ap{q}{n}, <{g} x i1> %u{c}ma, {h} zeroinitializer)"
                    ),
                    false => format!("load {h}, ptr %u{c}ap{q}{n}, align 1"),
                };
                text += &format!(
                    "  %u{c}ai{q}{n} = add i64 %u{c}ra{q}, {k}\n  \
                     %u{c}ab{q}{n} = mul i64 %u{c}ai{q}{n}, {size}\n  \
                     %u{c}ap{q}{n} = getelementptr i8, ptr {pa}, \
                     i64 %u{c}ab{q}{n}\n  {a} = {load}, !tbaa !5\n  \
                     %u{c}av{q}{n} = shufflevector {h} {a}, {h} poison, \
                     <{lanes} x i32> <{spread}>\n"
                );
                text += &match float {
                    true => format!(
                        "  %u{c}s{q}{n} = call {v} @llvm.fma.v{lanes}{suffix}(\
                         {v} %u{c}av{q}{n}, {v} %u{c}b{n}, {v} {acc})\n"
                    ),
                    false => format!(
                        "  %u{c}p{q}{n} = mul {v} %u{c}av{q}{n}, %u{c}b{n}\n  \
                         %u{c}s{q}{n} = add {v} {acc}, %u{c}p{q}{n}\n"
                    ),
                };
            }
            text
        };
        let [mut phis, mut steps, mut ys, mut puts] =
            [const { String::new() }; 4];
        for u in 0..4 {
            for q in 0..2 {
                phis += &format!(
                    "  %u{c}acc{q}{u} = phi {v} [ zeroinitializer, %u{c}line ], \
                     [ %u{c}s{q}{u}, %u{c}sum ]\n"
                );
            }
            steps += &format!("  %u{c}k{u} = add i64 %u{c}i, {}\n", u * g);
            let acc = format!("%u{c}accQ{u}");
            steps += &step(&u.to_string(), &format!("%u{c}k{u}"), false, &acc);
        }
        for q in 0..2 {
            ys += &format!(
                "  %u{c}y{q} = phi {v} [ %u{c}x{q}, %u{c}last ], \
                 [ %u{c}s{q}t, %u{c}step ]\n"
            );
            puts += &format!(
                "  %u{c}t{q}1 = {sum} {v} %u{c}y{q}, %u{c}acc{q}1\n  \
                 %u{c}t{q}2 = {sum} {v} %u{c}t{q}1, %u{c}acc{q}2\n  \
                 %u{c}t{q}3 = {sum} {v} %u{c}t{q}2, %u{c}acc{q}3\n"
            );
            let (mut w, mut last) = (lanes, format!("%u{c}t{q}3"));
            while w > c {
                let (half, ty, k) = (w / 2, format!("<{w} x {e}>"), w / c / 2);
                let [lo, hi] = [0, half].map(|at| {
                    list(half, "i32", &|i| i / k * 2 * k + i % k + at / c)
                });
                puts += &format!(
                    "  %u{c}l{q}w{w} = shufflevector {ty} {last}, {ty} poison, \
                     <{half} x i32> <{lo}>\n  \
                     %u{c}h{q}w{w} = shufflevector {ty} {last}, {ty} poison, \
                     <{half} x i32> <{hi}>\n  \
                     %u{c}f{q}w{w} = {sum} <{half} x {e}> %u{c}l{q}w{w}, \
                     %u{c}h{q}w{w}\n"
                );
                (w, last) = (half, format!("%u{c}f{q}w{w}"));
            }
            puts += &format!(
                "  %u{c}co{q} = add i64 %u{c}r, {q}\n  \
                 %u{c}cm{q} = mul i64 %u{c}co{q}, {to}\n  \
                 %u{c}cb{q} = mul i64 %u{c}cm{q}, {size}\n  \
                 %u{c}cp{q} = getelementptr i8, ptr {pc}, i64 %u{c}cb{q}\n  \
                 store <{c} x {e}> {last}, ptr %u{c}cp{q}, align 1, !tbaa !5\n"
            );
        }
        let order = list(g, "i64", &|i| i);
        format!(
            "u{c}row:\n  \
             %u{c}r = phi i64 [ 0, %f{c}mp ], [ %u{c}r2, %u{c}put ]\n  \
             %u{c}r2 = add i64 %u{c}r, 2\n  \
             %u{c}fit = icmp ule i64 %u{c}r2, {rows}\n  \
             br i1 %u{c}fit, label %u{c}line, label %i{c}row\nu{c}line:\n  \
             %u{c}ra0 = mul i64 %u{c}r, {across}\n  \
             %u{c}ra1 = add i64 %u{c}ra0, {across}\n  \
             br label %u{c}k\nu{c}k:\n  \
             %u{c}i = phi i64 [ 0, %u{c}line ], [ %u{c}i1, %u{c}sum ]\n{phis}  \
             %u{c}i1 = add i64 %u{c}i, {}\n  \
             %u{c}more = icmp ule i64 %u{c}i1, {depth}\n  \
             br i1 %u{c}more, label %u{c}sum, label %u{c}rest\nu{c}sum:\n\
             {steps}  br label %u{c}k, !llvm.loop !10\nu{c}rest:\n  \
             %u{c}j = phi i64 [ %u{c}i, %u{c}k ], [ %u{c}j1, %u{c}one ]\n  \
             %u{c}x0 = phi {v} [ %u{c}acc00, %u{c}k ], [ %u{c}s0o, %u{c}one ]\n  \
             %u{c}x1 = phi {v} [ %u{c}acc10, %u{c}k ], [ %u{c}s1o, %u{c}one ]\n  \
             %u{c}j1 = add i64 %u{c}j, {g}\n  \
             %u{c}whole = icmp ule i64 %u{c}j1, {depth}\n  \
             br i1 %u{c}whole, label %u{c}one, label %u{c}last\nu{c}one:\n{}  \
             br label %u{c}rest, !llvm.loop !10\nu{c}last:\n  \
             %u{c}left = sub i64 {depth}, %u{c}j\n  \
             %u{c}none = icmp eq i64 %u{c}left, 0\n  \
             br i1 %u{c}none, label %u{c}put, label %u{c}step\nu{c}step:\n  \
             %u{c}mai = insertelement <{g} x i64> poison, i64 %u{c}left, \
             i64 0\n  \
             %u{c}mas = shufflevector <{g} x i64> %u{c}mai, <{g} x i64> \
             poison, <{g} x i32> zeroinitializer\n  \
             %u{c}ma = icmp ult <{g} x i64> <{order}>, %u{c}mas\n{}  \
             br label %u{c}put\nu{c}put:\n{ys}{puts}  br label %u{c}row\n",
            4 * g,
            step("o", &format!("%u{c}j"), false, &format!("%u{c}xQ")),
            step("t", &format!("%u{c}j"), true, &format!("%u{c}xQ")),
        )
    };
    let (entry, start) = match 2 * c == lanes {
        true => {
            let woven =
                format!("\n{}", path(true, &format!("%u{c}r, %u{c}row")))
                    .replace(&format!("%f{c}"), &format!("%i{c}"))
                    .replace(&format!("\nf{c}"), &format!("\ni{c}"));
            let order = list(lanes, "i64", &|i| i);
            let weave = list(lanes, "i32", &|i| i % g * c + i / g);
            let entry = format!(
                "  %f{c}many = icmp ugt i64 {rows}, {}\n  \
                 br i1 %f{c}many, label %f{c}pack, label %fno\nf{c}pack:\n  \
                 %f{c}run = mul i64 {depth}, {}\n  \
                 %f{c}fits = icmp ule i64 %f{c}run, {}\n  \
                 %f{c}reuse = icmp uge i64 {rows}, {PACKED}\n  \
                 %f{c}copy = and i1 %f{c}fits, %f{c}reuse\n  \
                 br i1 %f{c}copy, label %f{c}mp, label %f{c}row\nf{c}mp:\n  \
                 %f{c}mq = phi i64 [ 0, %f{c}pack ], [ %f{c}mq1, %f{c}mput ]\n  \
                 %f{c}mk = mul i64 %f{c}mq, {g}\n  \
                 %f{c}mend = icmp uge i64 %f{c}mk, {depth}\n  \
                 br i1 %f{c}mend, label %u{c}row, label %f{c}mput\nf{c}mput:\n  \
                 %f{c}ml0 = sub i64 {depth}, %f{c}mk\n  \
                 %f{c}ml = call i64 @llvm.umin.i64(i64 %f{c}ml0, i64 {g})\n  \
                 %f{c}mn = mul i64 %f{c}ml, {c}\n  \
                 %f{c}mmi = insertelement <{lanes} x i64> poison, \
                 i64 %f{c}mn, i64 0\n  \
                 %f{c}mms = shufflevector <{lanes} x i64> %f{c}mmi, \
                 <{lanes} x i64> poison, <{lanes} x i32> zeroinitializer\n  \
                 %f{c}mm = icmp ult <{lanes} x i64> <{order}>, %f{c}mms\n  \
                 %f{c}mo = mul i64 %f{c}mk, {}\n  \
                 %f{c}mf = getelementptr i8, ptr {pb}, i64 %f{c}mo\n  \
                 %f{c}mv = call {v} @llvm.masked.load.v{lanes}{suffix}.p0(ptr \
                 align 1 %f{c}mf, <{lanes} x i1> %f{c}mm, {v} \
                 zeroinitializer), !tbaa !5\n  \
                 %f{c}mw = shufflevector {v} %f{c}mv, {v} poison, \
                 <{lanes} x i32> <{weave}>\n  \
                 %f{c}md = getelementptr {v}, ptr %zpanel, i64 %f{c}mq\n  \
                 store {v} %f{c}mw, ptr %f{c}md, align 64\n  \
                 %f{c}mq1 = add i64 %f{c}mq, 1\n  br label %f{c}mp\n{}",
                ROWS[0],
                c * size,
                PANEL * BLOCK,
                c * size,
                pair() + &woven[1..]
            );
            (entry, format!("0, %f{c}pack"))
        }
        false => (format!("  br label %f{c}row\n"), format!("0, %f{c}plain")),
    };
    let turn = format!(
        "  %h{c}many = icmp uge i64 {rows}, {}\n  \
         %h{c}deep = icmp uge i64 {depth}, {TURNED}\n  \
         %h{c}fits = icmp ule i64 {depth}, {}\n  \
         %h{c}both = and i1 %h{c}many, %h{c}deep\n  \
         %h{c}go = and i1 %h{c}both, %h{c}fits\n  \
         br i1 %h{c}go, label %h{c}, label %f{c}plain\nf{c}plain:\n",
        ROWS[0],
        PANEL * BLOCK / size / c
    );
    let shape = [rows, depth, across, to, pa, pb, pc];
    let turned = self::turned(c, lanes, (e, suffix, size, float), shape);
    format!("f{c}:\n{turn}{entry}{}", path(false, &start)) + &turned
}

/// Answers the path of a product of the matrix set over `c` folded columns of
/// `ROWS[0]` rows or more and a depth of `TURNED` or more whose `b` turned fits
/// the frame of the panels: `b` turns into the frame, each column one run
/// over the depth, `lanes` rows of `b` at once and the rows past them one at
/// a time, then each two rows of `a`, the last row twice where the rows stay
/// odd, sum their `c` cells as dot products over vectors of `lanes` elements,
/// the last elements under a mask, and the lanes of each row sum once into
/// its `c` cells.
fn turned(
    c: u64,
    lanes: u64,
    (e, suffix, size, float): (&str, &str, u64, bool),
    [rows, depth, across, to, pa, pb, pc]: [&str; 7],
) -> String {
    let (v, h) = (format!("<{lanes} x {e}>"), format!("%h{c}"));
    let (masked, whole) = (format!("v{lanes}{suffix}.p0"), c * lanes);
    let list = |n: u64, at: &dyn Fn(u64) -> u64| {
        let each: Vec<_> = (0..n).map(|i| format!("i32 {}", at(i))).collect();
        each.join(", ")
    };
    let sum = ["add", "fadd"][usize::from(float)];
    let fused = |to: &str, [x, y, acc]: [&str; 3]| match float {
        true => format!(
            "  {to} = call {v} @llvm.fma.v{lanes}{suffix}({v} {x}, {v} {y}, \
             {v} {acc})\n"
        ),
        false => format!(
            "  {to}p = mul {v} {x}, {y}\n  {to} = add {v} {acc}, {to}p\n"
        ),
    };
    let reduce = |w: usize| {
        let mut parts: Vec<_> = (0..c).map(|j| format!("{h}f{w}{j}")).collect();
        let (mut text, mut width, mut seg) = (String::new(), lanes, lanes);
        while seg > 1 {
            let (half, g, ty) =
                (seg / 2, width / seg, format!("<{width} x {e}>"));
            let n = if parts.len() > 1 { width } else { width / 2 };
            let pick = |off: u64| {
                list(n, &|k| {
                    k / half / g * width + k / half % g * seg + off + k % half
                })
            };
            let mut next = Vec::new();
            for (i, pair) in parts.chunks(2).enumerate() {
                let (x, y) =
                    (&pair[0], pair.get(1).map_or("poison", String::as_str));
                let z = format!("{h}g{w}s{seg}w{width}i{i}");
                text += &format!(
                    "  {z}l = shufflevector {ty} {x}, {ty} {y}, <{n} x i32> \
                     <{}>\n  \
                     {z}h = shufflevector {ty} {x}, {ty} {y}, <{n} x i32> \
                     <{}>\n  {z} = {sum} <{n} x {e}> {z}l, {z}h\n",
                    pick(0),
                    pick(half)
                );
                next.push(z);
            }
            (parts, seg, width) = (next, half, n);
        }
        (text, parts.swap_remove(0))
    };
    let [mut offsets, mut loads, mut moves, mut rests] =
        [const { String::new() }; 4];
    let [mut lines, mut phis, mut reads, mut sums] =
        [const { String::new() }; 4];
    let [mut heads, mut tails, mut puts] = [const { String::new() }; 3];
    for i in 0..c {
        loads += &format!(
            "  {h}l{i}p = getelementptr {e}, ptr {h}qp, i64 {}\n  \
             {h}l{i}x0 = load {v}, ptr {h}l{i}p, align 1, !tbaa !5\n",
            i * lanes
        );
    }
    let (mut width, mut level) = (lanes, 0);
    while width < whole {
        let ty = format!("<{width} x {e}>");
        for i in 0..whole / width / 2 {
            loads += &format!(
                "  {h}l{i}x{} = shufflevector {ty} {h}l{}x{level}, {ty} \
                 {h}l{}x{level}, <{} x i32> <{}>\n",
                level + 1,
                2 * i,
                2 * i + 1,
                2 * width,
                list(2 * width, &|k| k)
            );
        }
        (width, level) = (2 * width, level + 1);
    }
    for (w, row) in [format!("{h}r"), format!("{h}r1")].iter().enumerate() {
        lines += &format!(
            "  {h}ar{w} = mul i64 {row}, {across}\n  \
             {h}ab{w} = mul i64 {h}ar{w}, {size}\n  \
             {h}a{w} = getelementptr i8, ptr {pa}, i64 {h}ab{w}\n"
        );
        reads += &format!(
            "  {h}ap{w} = getelementptr {e}, ptr {h}a{w}, i64 {h}i\n  \
             {h}av{w} = load {v}, ptr {h}ap{w}, align 1, !tbaa !5\n"
        );
        heads += &format!(
            "  {h}tp{w} = getelementptr {e}, ptr {h}a{w}, i64 {h}i\n  \
             {h}ta{w} = call {v} @llvm.masked.load.{masked}(ptr align 1 \
             {h}tp{w}, <{lanes} x i1> {h}m, {v} zeroinitializer), !tbaa !5\n"
        );
        let (text, last) = reduce(w);
        puts += &format!(
            "{text}  {h}co{w} = mul i64 {row}, {to}\n  \
             {h}cb{w} = mul i64 {h}co{w}, {size}\n  \
             {h}cp{w} = getelementptr i8, ptr {pc}, i64 {h}cb{w}\n  \
             store <{c} x {e}> {last}, ptr {h}cp{w}, align 1, !tbaa !5\n"
        );
    }
    for j in 0..c {
        offsets += &format!("  {h}o{j} = mul i64 {depth}, {j}\n");
        moves += &format!(
            "  {h}v{j} = shufflevector <{whole} x {e}> {h}l0x{level}, \
             <{whole} x {e}> poison, <{lanes} x i32> <{}>\n  \
             {h}qo{j} = add i64 {h}o{j}, {h}qk\n  \
             {h}qd{j} = getelementptr {e}, ptr %zpanel, i64 {h}qo{j}\n  \
             store {v} {h}v{j}, ptr {h}qd{j}, align 1\n",
            list(lanes, &|m| j + c * m)
        );
        rests += &format!(
            "  {h}zi{j} = add i64 {h}zb, {j}\n  \
             {h}zq{j} = getelementptr {e}, ptr {pb}, i64 {h}zi{j}\n  \
             {h}zx{j} = load {e}, ptr {h}zq{j}, align 1, !tbaa !5\n  \
             {h}zo{j} = add i64 {h}o{j}, {h}zk\n  \
             {h}zd{j} = getelementptr {e}, ptr %zpanel, i64 {h}zo{j}\n  \
             store {e} {h}zx{j}, ptr {h}zd{j}, align 1\n"
        );
        sums += &format!(
            "  {h}bi{j} = add i64 {h}o{j}, {h}i\n  \
             {h}bp{j} = getelementptr {e}, ptr %zpanel, i64 {h}bi{j}\n  \
             {h}bv{j} = load {v}, ptr {h}bp{j}, align 1\n"
        );
        tails += &format!(
            "  {h}ti{j} = add i64 {h}o{j}, {h}i\n  \
             {h}tq{j} = getelementptr {e}, ptr %zpanel, i64 {h}ti{j}\n  \
             {h}tb{j} = call {v} @llvm.masked.load.{masked}(ptr align 1 \
             {h}tq{j}, <{lanes} x i1> {h}m, {v} zeroinitializer)\n"
        );
        for w in 0..2 {
            let (acc, a) = (format!("{h}acc{w}{j}"), format!("{h}av{w}"));
            phis += &format!(
                "  {acc} = phi {v} [ zeroinitializer, {h}line ], \
                 [ {h}n{w}{j}, {h}s ]\n"
            );
            let b = format!("{h}bv{j}");
            sums += &fused(&format!("{h}n{w}{j}"), [&a, &b, &acc]);
            let (a, b) = (format!("{h}ta{w}"), format!("{h}tb{j}"));
            tails += &fused(&format!("{h}f{w}{j}"), [&a, &b, &acc]);
        }
    }
    format!(
        "h{c}:\n{offsets}  br label {h}q\nh{c}q:\n  \
         {h}qk = phi i64 [ 0, {h} ], [ {h}qk1, {h}qs ]\n  \
         {h}qk1 = add i64 {h}qk, {lanes}\n  \
         {h}qo = icmp ugt i64 {h}qk1, {depth}\n  \
         br i1 {h}qo, label {h}z, label {h}qs\nh{c}qs:\n  \
         {h}qb = mul i64 {h}qk, {}\n  \
         {h}qp = getelementptr i8, ptr {pb}, i64 {h}qb\n{loads}{moves}  \
         br label {h}q\nh{c}z:\n  \
         {h}zk = phi i64 [ {h}qk, {h}q ], [ {h}zk1, {h}zs ]\n  \
         {h}zend = icmp uge i64 {h}zk, {depth}\n  \
         br i1 {h}zend, label {h}d, label {h}zs\nh{c}zs:\n  \
         {h}zb = mul i64 {h}zk, {c}\n{rests}  \
         {h}zk1 = add i64 {h}zk, 1\n  br label {h}z\nh{c}d:\n  \
         {h}r = phi i64 [ 0, {h}z ], [ {h}r2, {h}t ]\n  \
         {h}rend = icmp uge i64 {h}r, {rows}\n  \
         br i1 {h}rend, label %fdone, label {h}line\nh{c}line:\n  \
         {h}r2 = add i64 {h}r, 2\n  {h}rn = add i64 {h}r, 1\n  \
         {h}rl = sub i64 {rows}, 1\n  \
         {h}r1 = call i64 @llvm.umin.i64(i64 {h}rn, i64 {h}rl)\n{lines}  \
         br label {h}k\nh{c}k:\n  \
         {h}i = phi i64 [ 0, {h}line ], [ {h}i1, {h}s ]\n{phis}  \
         {h}i1 = add i64 {h}i, {lanes}\n  \
         {h}over = icmp ugt i64 {h}i1, {depth}\n  \
         br i1 {h}over, label {h}t, label {h}s\nh{c}s:\n{reads}{sums}  \
         br label {h}k, !llvm.loop !10\nh{c}t:\n  \
         {h}left = sub i64 {depth}, {h}i\n  \
         {h}mh = shl i64 -1, {h}left\n  {h}ml = xor i64 {h}mh, -1\n  \
         {h}mt = trunc i64 {h}ml to i{lanes}\n  \
         {h}m = bitcast i{lanes} {h}mt to <{lanes} x i1>\n\
         {heads}{tails}{puts}  br label {h}d\n",
        c * size
    )
}

/// Answers the function `@tiles.<suffix>` of the products of floats of the
/// matrix set over the tiles of `TILE`, of vectors of `lanes` elements, the
/// narrow tile for fewer columns than two runs of the wide one, the wide tile
/// else: each band of rows walks its whole tiles, which read `b` and
/// write `c` by plain vector loads and stores, then one tile of the vectors
/// that cover the columns left, the last under a mask, and the rows past the
/// last whole band run in bands of half as many rows down to one, first in
/// one band of one row more than half a band where the rows left fill bands
/// of half a band and one row, the last whole band leaving its rows to them
/// where they number one row more than a band, so a band of one row runs
/// past fewer rows; each cell sums its products in order from zero, one
/// fused multiply-add each. Over `FETCHED` bytes of `b` or more the wide
/// tiles fetch the lines of `b` `AHEAD` rows ahead of their loads and sum
/// one step of the depth a pass, and every tile four steps a pass under them.
/// A product past one vector of columns whose columns past its last whole
/// vector fill a quarter of a vector at most over `GROUP` times four rows or
/// more, or half of one over `GROUP` times two rows or more, sums its whole
/// vectors here and hands its last columns to the function [`self::tail`]
/// answers for four or two rows a vector.
fn tiled(lanes: u64, (e, suffix, size): (&str, &str, u64)) -> String {
    let v = format!("<{lanes} x {e}>");
    let (op, mask) = (format!("v{lanes}{suffix}"), format!("<{lanes} x i1>"));
    let tile = |t: &str, g: &str, count: u64, runs: u64, masked: bool, far| {
        let [mut head, mut phis, mut sums, mut puts] =
            [const { String::new() }; 4];
        for u in 0..runs {
            head += &format!(
                "  %{t}j{u} = add i64 %{g}j, {}\n  \
                 %{t}o{u} = mul i64 %{t}j{u}, {size}\n  \
                 %{t}p{u} = getelementptr i8, ptr %pb, i64 %{t}o{u}\n",
                u * lanes
            );
            sums += &format!(
                "  %{t}q{u} = getelementptr i8, ptr %{t}p{u}, i64 %{t}bo\n"
            );
            sums += &match masked && u + 1 == runs {
                true => format!(
                    "  %{t}b{u} = call {v} @llvm.masked.load.{op}.p0(ptr \
                     align 1 %{t}q{u}, {mask} %{t}m, {v} zeroinitializer), \
                     !tbaa !5\n"
                ),
                false => format!(
                    "  %{t}b{u} = load {v}, ptr %{t}q{u}, align 1, !tbaa !5\n"
                ),
            };
        }
        if masked {
            head += &format!(
                "  %{t}left = sub i64 %columns, %{t}j{}\n  \
                 %{t}h = shl i64 -1, %{t}left\n  %{t}l = xor i64 %{t}h, -1\n  \
                 %{t}w = trunc i64 %{t}l to i{lanes}\n  \
                 %{t}m = bitcast i{lanes} %{t}w to {mask}\n",
                runs - 1
            );
        }
        for q in 0..count {
            phis += &format!(
                "  %{t}a{q} = phi ptr [ %{g}a{q}, %{t} ], [ %{t}n{q}, %{t}k ]\n"
            );
            sums += &format!(
                "  %{t}x{q} = load {e}, ptr %{t}a{q}, align 1, !tbaa !5\n  \
                 %{t}n{q} = getelementptr {e}, ptr %{t}a{q}, i64 1\n  \
                 %{t}y{q} = insertelement {v} poison, {e} %{t}x{q}, i64 0\n  \
                 %{t}z{q} = shufflevector {v} %{t}y{q}, {v} poison, \
                 <{lanes} x i32> zeroinitializer\n"
            );
            for u in 0..runs {
                let s = format!("%{t}s{q}u{u}");
                phis += &format!(
                    "  {s} = phi {v} [ zeroinitializer, %{t} ], [ {s}n, %{t}k ]\n"
                );
                sums += &format!(
                    "  {s}n = call {v} @llvm.fma.{op}({v} %{t}z{q}, \
                     {v} %{t}b{u}, {v} {s})\n"
                );
                puts += &format!(
                    "  %{t}c{q}u{u} = getelementptr {e}, ptr %{g}c{q}, \
                     i64 %{t}j{u}\n"
                );
                puts += &match masked && u + 1 == runs {
                    true => format!(
                        "  call void @llvm.masked.store.{op}.p0({v} {s}n, \
                         ptr align 1 %{t}c{q}u{u}, {mask} %{t}m), !tbaa !5\n"
                    ),
                    false => format!(
                        "  store {v} {s}n, ptr %{t}c{q}u{u}, align 1, \
                         !tbaa !5\n"
                    ),
                };
            }
        }
        for u in (0..runs).filter(|u| far && !(masked && u + 1 == runs)) {
            sums += &format!(
                "  %{t}f{u} = getelementptr i8, ptr %{t}q{u}, i64 %ahead\n  \
                 call void @llvm.prefetch.p0(ptr %{t}f{u}, i32 0, i32 3, \
                 i32 1)\n"
            );
        }
        let next = match masked {
            true => format!("br label %{g}next"),
            false => format!(
                "%{g}j1 = add i64 %{g}j, {}\n  br label %{g}col",
                runs * lanes
            ),
        };
        format!(
            "{t}:\n{head}  br label %{t}k\n{t}k:\n  \
             %{t}i = phi i64 [ 0, %{t} ], [ %{t}i1, %{t}k ]\n{phis}  \
             %{t}bo = mul i64 %{t}i, %bstep\n{sums}  \
             %{t}i1 = add i64 %{t}i, 1\n  \
             %{t}end = icmp eq i64 %{t}i1, %depth\n  \
             br i1 %{t}end, label %{t}put, label %{t}k, !llvm.loop !{}\n\
             {t}put:\n{puts}  {next}\n",
            [8, 10][usize::from(far)]
        )
    };
    let nest = |(p, far, wide), count, ends: [&str; 3], k| {
        let [start, entry, done] = ends;
        let (g, mut rows) = (format!("{p}{count}"), String::new());
        let (one, stop) = match k {
            0 => (
                format!(
                    "  %{g}rleft = sub i64 %rows, %{g}r\n  \
                     %{g}rone = icmp eq i64 %{g}rleft, {}\n  \
                     %{g}rstop = or i1 %{g}rend, %{g}rone\n",
                    count + 1
                ),
                format!("%{g}rstop"),
            ),
            1 => (
                format!(
                    "  %{g}rleft = sub i64 %rows, %{g}r\n  \
                     %{g}rbit = and i64 %{g}rleft, {}\n  \
                     %{g}rone = icmp ne i64 %{g}rbit, 1\n  \
                     %{g}rstop = or i1 %{g}rend, %{g}rone\n",
                    count - 2
                ),
                format!("%{g}rstop"),
            ),
            _ => (String::new(), format!("%{g}rend")),
        };
        for q in 0..count {
            rows += &format!(
                "  %{g}i{q} = add i64 %{g}r, {q}\n  \
                 %{g}x{q} = mul i64 %{g}i{q}, %across\n  \
                 %{g}xb{q} = mul i64 %{g}x{q}, {size}\n  \
                 %{g}a{q} = getelementptr i8, ptr %pa, i64 %{g}xb{q}\n  \
                 %{g}y{q} = mul i64 %{g}i{q}, %to\n  \
                 %{g}yb{q} = mul i64 %{g}y{q}, {size}\n  \
                 %{g}c{q} = getelementptr i8, ptr %pc, i64 %{g}yb{q}\n"
            );
        }
        let cases: String = (1..=wide)
            .map(|u| format!("i64 {u}, label %{g}t{u} "))
            .collect();
        let tails: String = (1..=wide)
            .map(|u| tile(&format!("{g}t{u}"), &g, count, u, true, far))
            .collect();
        format!(
            "{g}row:\n  \
             %{g}r = phi i64 [ {start}, %{entry} ], [ %{g}r1, %{g}next ]\n  \
             %{g}re = add i64 %{g}r, {count}\n  \
             %{g}rend = icmp ugt i64 %{g}re, %rows\n{one}  \
             br i1 {stop}, label %{done}, label %{g}body\n\
             {g}body:\n{rows}  br label %{g}col\n{g}col:\n  \
             %{g}j = phi i64 [ 0, %{g}body ], [ %{g}j1, %{g}wput ]\n  \
             %{g}je = add i64 %{g}j, {0}\n  \
             %{g}jend = icmp ugt i64 %{g}je, %columns\n  \
             br i1 %{g}jend, label %{g}tail, label %{g}w\n{1}\
             {g}tail:\n  %{g}left = sub i64 %columns, %{g}j\n  \
             %{g}lv0 = add i64 %{g}left, {2}\n  \
             %{g}lv = udiv i64 %{g}lv0, {lanes}\n  \
             switch i64 %{g}lv, label %{g}next [ {cases}]\n{tails}\
             {g}next:\n  %{g}r1 = add i64 %{g}r, {count}\n  \
             br label %{g}row\n",
            wide * lanes,
            tile(&format!("{g}w"), &g, count, wide, false, far),
            lanes - 1
        )
    };
    let [narrow @ [thin, _], broad @ [band, wide]] = TILE;
    let mut bands = String::new();
    for (p, far, [top, runs]) in [
        ("n", false, narrow),
        ("g", false, broad),
        ("f", true, broad),
    ] {
        let counts = successors(Some(top), |it| (*it > 1).then_some(it / 2));
        let mut counts: Vec<u64> = counts.collect();
        counts.insert(1, top / 2 + 1);
        for (k, count) in counts.iter().enumerate() {
            let (start, entry) = match k.checked_sub(1).map(|it| counts[it]) {
                Some(last) => (format!("%{p}{last}r"), format!("{p}{last}row")),
                None => (
                    String::from("0"),
                    String::from(["near", "start"][usize::from(far)]),
                ),
            };
            let done = counts.get(k + 1).map(|it| format!("{p}{it}row"));
            let done = done.unwrap_or_else(|| String::from("done"));
            let ends: [&str; 3] = [&start, &entry, &done];
            bands += &nest((p, far, runs), *count, ends, k);
        }
    }
    let shape = "i64 %rows, i64 %pcut, i64 %depth, i64 %across, i64 %down";
    let splits: String = [4, 2]
        .map(|q| {
            format!(
                "q{q}:\n  %p{q}few = icmp ule i64 %prem, {}\n  \
                 %p{q}many = icmp uge i64 %rows, {}\n  \
                 %p{q}go = and i1 %p{q}few, %p{q}many\n  \
                 br i1 %p{q}go, label %p{q}, label %{}\np{q}:\n  \
                 call void @tiles.{suffix}(ptr %pa, ptr %pb, ptr %pc, {shape}, \
                 i64 %to)\n  \
                 call void @tail{q}.{suffix}(ptr %pa, ptr %ppb, ptr %ppc, \
                 i64 %rows, i64 %prem, i64 %depth, i64 %across, i64 %down, \
                 i64 %to)\n  ret void\n",
                lanes / q,
                q * GROUP,
                ["start", "q2"][usize::from(q == 4)]
            )
        })
        .concat();
    format!(
        "define internal void @tiles.{suffix}(ptr %pa, ptr %pb, ptr %pc, \
         i64 %rows, i64 %columns, i64 %depth, i64 %across, i64 %down, \
         i64 %to) #0 {{\nsplit:\n  %prem = urem i64 %columns, {lanes}\n  \
         %pcut = sub i64 %columns, %prem\n  %pnz = icmp ne i64 %prem, 0\n  \
         %pwide = icmp uge i64 %pcut, {lanes}\n  \
         %pgo = and i1 %pnz, %pwide\n  %pcb = mul i64 %pcut, {size}\n  \
         %ppb = getelementptr i8, ptr %pb, i64 %pcb\n  \
         %ppc = getelementptr i8, ptr %pc, i64 %pcb\n  \
         br i1 %pgo, label %q4, label %start\n{splits}start:\n  \
         %bstep = mul i64 %down, {size}\n  \
         %ahead = mul i64 %bstep, {AHEAD}\n  \
         %span = mul i64 %depth, %columns\n  \
         %far = icmp uge i64 %span, {}\n  \
         br i1 %far, label %f{band}row, label %near\nnear:\n  \
         %narrow = icmp ult i64 %columns, {}\n  \
         br i1 %narrow, label %n{thin}row, label %g{band}row\n{bands}done:\n  \
         ret void\n}}\n{}{}",
        FETCHED / size,
        2 * wide * lanes,
        self::tail(lanes, 4, (e, suffix, size)),
        self::tail(lanes, 2, (e, suffix, size))
    )
}

/// Answers the function `@tail<q>.<suffix>` of the last columns of a product
/// of floats of the matrix set, `lanes / q` columns at most, that the
/// function `@tiles.<suffix>` hands over past its whole vectors of columns:
/// each vector of `lanes` elements holds `q` rows of `c` side by side,
/// `GROUP` vectors at once, the rows past the last row of `a` in the last
/// group read from it and written nowhere; each step of `lanes / q` rows of
/// the depth loads the elements of `a` of the `q` rows as one block and
/// spreads them by one shuffle a row of the depth, each row of `b` broadcast
/// over the `q` rows, the rows of the depth past the last whole step one at a
/// time; each cell sums its products in order from zero, one fused
/// multiply-add each.
fn tail(lanes: u64, q: u64, (e, suffix, size): (&str, &str, u64)) -> String {
    let (m, v) = (lanes / q, format!("<{lanes} x {e}>"));
    let (w, h) = (format!("<{m} x {e}>"), format!("<{m} x i1>"));
    let list = |n: u64, at: &dyn Fn(u64) -> u64| {
        let each: Vec<_> = (0..n).map(|i| format!("i32 {}", at(i))).collect();
        each.join(", ")
    };
    let broad = list(lanes, &|i| i % m);
    let group = |t: &str, n: u64| {
        let [mut rows, mut phis, mut steps] = [const { String::new() }; 3];
        let [mut tails, mut ones, mut puts] = [const { String::new() }; 3];
        for s in 0..q * n {
            rows += &format!(
                "  %{t}y{s} = add i64 %g, {s}\n  \
                 %{t}r{s} = call i64 @llvm.umin.i64(i64 %{t}y{s}, \
                 i64 %last)\n  \
                 %{t}x{s} = mul i64 %{t}r{s}, %across\n"
            );
        }
        for d in 0..m {
            steps += &format!(
                "  %{t}bk{d} = add i64 %{t}k, {d}\n  \
                 %{t}bo{d} = mul i64 %{t}bk{d}, %bstep\n  \
                 %{t}bp{d} = getelementptr i8, ptr %pb, i64 %{t}bo{d}\n  \
                 %{t}bw{d} = call {w} @llvm.masked.load.v{m}{suffix}.p0(ptr \
                 align 1 %{t}bp{d}, {h} %cm, {w} zeroinitializer), \
                 !tbaa !5\n  \
                 %{t}b{d} = shufflevector {w} %{t}bw{d}, {w} poison, \
                 <{lanes} x i32> <{broad}>\n"
            );
        }
        for u in 0..n {
            phis += &format!(
                "  %{t}s{u} = phi {v} [ zeroinitializer, %{t} ], \
                 [ %{t}s{u}k{m}, %{t}step ]\n"
            );
            tails += &format!(
                "  %{t}q{u} = phi {v} [ %{t}s{u}, %{t}kb ], \
                 [ %{t}q{u}n, %{t}go ]\n"
            );
            let (mut level, mut few) = (Vec::new(), String::from("poison"));
            for p in 0..q {
                let s = q * u + p;
                steps += &format!(
                    "  %{t}ai{s} = add i64 %{t}x{s}, %{t}k\n  \
                     %{t}ap{s} = getelementptr {e}, ptr %pa, i64 %{t}ai{s}\n  \
                     %{t}a{s} = load {w}, ptr %{t}ap{s}, align 1, !tbaa !5\n"
                );
                level.push(format!("%{t}a{s}"));
                let next = format!("%{t}f{u}p{p}");
                ones += &format!(
                    "  %{t}oi{s} = add i64 %{t}x{s}, %{t}j\n  \
                     %{t}op{s} = getelementptr {e}, ptr %pa, i64 %{t}oi{s}\n  \
                     %{t}o{s} = load {e}, ptr %{t}op{s}, align 1, !tbaa !5\n  \
                     {next} = insertelement <{q} x {e}> {few}, {e} %{t}o{s}, \
                     i64 {p}\n"
                );
                few = next;
                puts += &format!(
                    "  %{t}c{s} = shufflevector {v} %{t}q{u}, {v} poison, \
                     <{m} x i32> <{}>\n  \
                     %{t}ok{s} = icmp ult i64 %{t}y{s}, %rows\n  \
                     %{t}cm{s} = select i1 %{t}ok{s}, {h} %cm, {h} \
                     zeroinitializer\n  \
                     %{t}cy{s} = mul i64 %{t}y{s}, %to\n  \
                     %{t}cp{s} = getelementptr {e}, ptr %pc, i64 %{t}cy{s}\n  \
                     call void @llvm.masked.store.v{m}{suffix}.p0({w} \
                     %{t}c{s}, ptr align 1 %{t}cp{s}, {h} %{t}cm{s}), \
                     !tbaa !5\n",
                    list(m, &|i| p * m + i)
                );
            }
            let mut width = m;
            while level.len() > 1 {
                let both = list(2 * width, &|i| i);
                let next: Vec<_> = (0..level.len() / 2)
                    .map(|i| format!("%{t}h{u}w{width}i{i}"))
                    .collect();
                for (i, pair) in level.chunks(2).enumerate() {
                    steps += &format!(
                        "  {} = shufflevector <{width} x {e}> {}, <{width} x \
                         {e}> {}, <{} x i32> <{both}>\n",
                        next[i],
                        pair[0],
                        pair[1],
                        2 * width
                    );
                }
                (level, width) = (next, 2 * width);
            }
            for d in 0..m {
                let sum = match d {
                    0 => format!("%{t}s{u}"),
                    _ => format!("%{t}s{u}k{d}"),
                };
                steps += &format!(
                    "  %{t}v{u}k{d} = shufflevector {v} {}, {v} poison, \
                     <{lanes} x i32> <{}>\n  \
                     %{t}s{u}k{} = call {v} @llvm.fma.v{lanes}{suffix}({v} \
                     %{t}v{u}k{d}, {v} %{t}b{d}, {v} {sum})\n",
                    level[0],
                    list(lanes, &|i| i / m * m + d),
                    d + 1
                );
            }
            ones += &format!(
                "  %{t}n{u} = shufflevector <{q} x {e}> {few}, <{q} x {e}> \
                 poison, <{lanes} x i32> <{}>\n  \
                 %{t}q{u}n = call {v} @llvm.fma.v{lanes}{suffix}({v} \
                 %{t}n{u}, {v} %{t}ob, {v} %{t}q{u})\n",
                list(lanes, &|i| i / m)
            );
        }
        format!(
            "{t}:\n{rows}  br label %{t}kb\n{t}kb:\n  \
             %{t}k = phi i64 [ 0, %{t} ], [ %{t}k1, %{t}step ]\n{phis}  \
             %{t}more = icmp ult i64 %{t}k, %kwhole\n  \
             br i1 %{t}more, label %{t}step, label %{t}one\n\
             {t}step:\n{steps}  %{t}k1 = add i64 %{t}k, {m}\n  \
             br label %{t}kb, !llvm.loop !10\n{t}one:\n  \
             %{t}j = phi i64 [ %{t}k, %{t}kb ], [ %{t}j1, %{t}go ]\n{tails}  \
             %{t}jend = icmp uge i64 %{t}j, %depth\n  \
             br i1 %{t}jend, label %{t}put, label %{t}go\n{t}go:\n  \
             %{t}ob0 = mul i64 %{t}j, %bstep\n  \
             %{t}obp = getelementptr i8, ptr %pb, i64 %{t}ob0\n  \
             %{t}obw = call {w} @llvm.masked.load.v{m}{suffix}.p0(ptr align 1 \
             %{t}obp, {h} %cm, {w} zeroinitializer), !tbaa !5\n  \
             %{t}ob = shufflevector {w} %{t}obw, {w} poison, \
             <{lanes} x i32> <{broad}>\n{ones}  %{t}j1 = add i64 %{t}j, 1\n  \
             br label %{t}one, !llvm.loop !10\n{t}put:\n{puts}  \
             %{t}g1 = add i64 %g, {}\n  br label %grow\n",
            q * n
        )
    };
    let order: Vec<_> = (0..m).map(|i| format!("i64 {i}")).collect();
    format!(
        "define internal void @tail{q}.{suffix}(ptr %pa, ptr %pb, ptr %pc, \
         i64 %rows, i64 %cols, i64 %depth, i64 %across, i64 %down, \
         i64 %to) #0 {{\nstart:\n  %bstep = mul i64 %down, {size}\n  \
         %kwhole = and i64 %depth, -{m}\n  %last = sub i64 %rows, 1\n  \
         %cmi = insertelement <{m} x i64> poison, i64 %cols, i64 0\n  \
         %cms = shufflevector <{m} x i64> %cmi, <{m} x i64> poison, \
         <{m} x i32> zeroinitializer\n  \
         %cm = icmp ult <{m} x i64> <{}>, %cms\n  br label %grow\ngrow:\n  \
         %g = phi i64 [ 0, %start ], [ %wg1, %wput ]\n  \
         %gnone = icmp uge i64 %g, %rows\n  \
         br i1 %gnone, label %done, label %w\n{}done:\n  ret void\n}}\n",
        order.join(", "),
        group("w", GROUP)
    )
}

/// Answers the function `@stream.<suffix>` of the products of floats of the
/// matrix set over `STREAMED` bytes of `b` or more of fewer than `SHORT` rows
/// or of rows that share cells of `c`: each row of `c` in order sums
/// `PASS[0]` rows of `b` a pass, the rows past the last whole pass one a pass,
/// into `PASS[1]` vectors of `lanes` elements a step, held in registers over
/// the rows of the pass and read back from `c` after the first pass, by plain
/// vector loads and stores, then the vectors that cover the columns left
/// under masks; each cell sums its products in order from zero, one fused
/// multiply-add each.
fn streamed(lanes: u64, (e, suffix, size): (&str, &str, u64)) -> String {
    let v = format!("<{lanes} x {e}>");
    let (op, mask) = (format!("v{lanes}{suffix}"), format!("<{lanes} x i1>"));
    let [deep, runs] = PASS;
    let step = |p: &str, t: &str, count: u64, masked: bool| {
        let load = |at: &str, u: u64| match masked {
            true => format!(
                "call {v} @llvm.masked.load.{op}.p0(ptr align 1 {at}, \
                 {mask} %{t}m{u}, {v} zeroinitializer), !tbaa !5"
            ),
            false => format!("load {v}, ptr {at}, align 1, !tbaa !5"),
        };
        let [mut head, mut sums, mut puts] = [const { String::new() }; 3];
        for u in 0..runs {
            head += &format!(
                "  %{t}j{u} = add i64 %{p}j, {}\n  \
                 %{t}o{u} = mul i64 %{t}j{u}, {size}\n  \
                 %{t}c{u} = getelementptr i8, ptr %cr, i64 %{t}o{u}\n",
                u * lanes
            );
            if masked {
                head += &format!(
                    "  %{t}l{u} = call i64 @llvm.usub.sat.i64(i64 %columns, \
                     i64 %{t}j{u})\n  \
                     %{t}n{u} = call i64 @llvm.umin.i64(i64 %{t}l{u}, \
                     i64 {lanes})\n  \
                     %{t}h{u} = shl i64 -1, %{t}n{u}\n  \
                     %{t}w{u} = xor i64 %{t}h{u}, -1\n  \
                     %{t}t{u} = trunc i64 %{t}w{u} to i{lanes}\n  \
                     %{t}m{u} = bitcast i{lanes} %{t}t{u} to {mask}\n"
                );
            }
            head += &format!(
                "  %{t}d{u} = {}\n  \
                 %{t}s{u}r0 = select i1 %first, {v} zeroinitializer, \
                 {v} %{t}d{u}\n",
                load(&format!("%{t}c{u}"), u)
            );
            let s = format!("%{t}s{u}r{count}");
            puts += &match masked {
                true => format!(
                    "  call void @llvm.masked.store.{op}.p0({v} {s}, ptr \
                     align 1 %{t}c{u}, {mask} %{t}m{u}), !tbaa !5\n"
                ),
                false => format!(
                    "  store {v} {s}, ptr %{t}c{u}, align 1, !tbaa !5\n"
                ),
            };
        }
        for q in 0..count {
            sums += &format!(
                "  %{t}a{q} = getelementptr {e}, ptr %ka, i64 {q}\n  \
                 %{t}x{q} = load {e}, ptr %{t}a{q}, align 1, !tbaa !5\n  \
                 %{t}y{q} = insertelement {v} poison, {e} %{t}x{q}, i64 0\n  \
                 %{t}z{q} = shufflevector {v} %{t}y{q}, {v} poison, \
                 <{lanes} x i32> zeroinitializer\n"
            );
            for u in 0..runs {
                let b = format!("%{t}b{q}u{u}");
                sums += &format!(
                    "  %{t}q{q}u{u} = getelementptr i8, ptr %b{q}, \
                     i64 %{t}o{u}\n  {b} = {}\n  \
                     %{t}s{u}r{} = call {v} @llvm.fma.{op}({v} %{t}z{q}, \
                     {v} {b}, {v} %{t}s{u}r{q})\n",
                    load(&format!("%{t}q{q}u{u}"), u),
                    q + 1
                );
            }
        }
        head + &sums + &puts
    };
    let pass = |p: &str, count: u64| {
        format!(
            "{p}:\n  br label %{p}col\n{p}col:\n  \
             %{p}j = phi i64 [ 0, %{p} ], [ %{p}j1, %{p}f ]\n  \
             %{p}full = icmp ult i64 %{p}j, %jwhole\n  \
             br i1 %{p}full, label %{p}f, label %{p}last\n{p}f:\n{}  \
             %{p}j1 = add i64 %{p}j, {}\n  \
             br label %{p}col, !llvm.loop !10\n{p}last:\n  \
             %{p}more = icmp ult i64 %{p}j, %columns\n  \
             br i1 %{p}more, label %{p}m, label %kb\n{p}m:\n{}  \
             br label %kb\n",
            step(p, &format!("{p}f"), count, false),
            runs * lanes,
            step(p, &format!("{p}m"), count, true)
        )
    };
    let rows: String = (1..deep)
        .map(|q| {
            format!("  %b{q} = getelementptr i8, ptr %b{}, i64 %bstep\n", q - 1)
        })
        .collect();
    format!(
        "define internal void @stream.{suffix}(ptr %pa, ptr %pb, ptr %pc, \
         i64 %rows, i64 %columns, i64 %depth, i64 %across, i64 %down, \
         i64 %to) #0 {{\nstart:\n  %bstep = mul i64 %down, {size}\n  \
         %kwhole = and i64 %depth, -{deep}\n  \
         %jwhole = and i64 %columns, -{}\n  br label %row\nrow:\n  \
         %r = phi i64 [ 0, %start ], [ %r1, %rnext ]\n  \
         %rend = icmp uge i64 %r, %rows\n  \
         br i1 %rend, label %done, label %rbody\nrbody:\n  \
         %ax = mul i64 %r, %across\n  %axb = mul i64 %ax, {size}\n  \
         %ar = getelementptr i8, ptr %pa, i64 %axb\n  \
         %cy = mul i64 %r, %to\n  %cyb = mul i64 %cy, {size}\n  \
         %cr = getelementptr i8, ptr %pc, i64 %cyb\n  br label %kb\nkb:\n  \
         %k = phi i64 [ 0, %rbody ], [ %k1, %wlast ], [ %k1, %wm ], \
         [ %k1, %olast ], [ %k1, %om ]\n  \
         %kend = icmp uge i64 %k, %depth\n  \
         br i1 %kend, label %rnext, label %kgo\nkgo:\n  \
         %kfew = icmp uge i64 %k, %kwhole\n  \
         %kstep = select i1 %kfew, i64 1, i64 {deep}\n  \
         %k1 = add i64 %k, %kstep\n  %first = icmp eq i64 %k, 0\n  \
         %kbo = mul i64 %k, %bstep\n  \
         %b0 = getelementptr i8, ptr %pb, i64 %kbo\n{rows}  \
         %ka = getelementptr {e}, ptr %ar, i64 %k\n  \
         br i1 %kfew, label %o, label %w\n{}{}rnext:\n  \
         %r1 = add i64 %r, 1\n  br label %row\ndone:\n  ret void\n}}\n",
        runs * lanes,
        pass("w", deep),
        pass("o", 1)
    )
}

/// Answers the path of a product of the matrix set of `count` rows whose
/// columns fill one vector of `lanes` lanes at most, under the mask `%lmask`
/// of its columns: each row of `c` sums its products over the rows of `b` in
/// as many chains as `ROWS[0]` rows take, `STRANDS` at most, each from zero
/// over its rows of `b` in order, the rows of `b` past the last whole step in
/// the first chain, the chains summed in order at the end, and is written
/// once: every lane for `lanes` columns or more, the first lane or the first
/// half of the lanes in one plain store for one column or half of `lanes`,
/// whose cells a load right after the product reads forwarded from that
/// store, and the lanes of the mask else.
fn rowed(
    count: u64,
    lanes: u64,
    (e, suffix, size, float): (&str, &str, u64, bool),
    [depth, across, down, to, pa, pb, pc]: [&str; 7],
) -> String {
    let (v, q) = (format!("<{lanes} x {e}>"), count);
    let masked = format!("v{lanes}{suffix}.p0");
    let (chains, add) = ((ROWS[0] / count).clamp(1, STRANDS), ["add", "fadd"]);
    let add = add[usize::from(float)];
    let [mut heads, mut phis, mut sums, mut puts] =
        [const { String::new() }; 4];
    let [mut rests, mut ones] = [const { String::new() }; 2];
    let mut cells = Vec::new();
    let row = |t: &str, k: &str| {
        format!(
            "  %l{q}bo0{t} = mul i64 {k}, {down}\n  \
             %l{q}bo{t} = mul i64 %l{q}bo0{t}, {size}\n  \
             %l{q}bp{t} = getelementptr i8, ptr {pb}, i64 %l{q}bo{t}\n  \
             %l{q}b{t} = call {v} @llvm.masked.load.{masked}(ptr align 1 \
             %l{q}bp{t}, <{lanes} x i1> %lmask, {v} zeroinitializer), \
             !tbaa !5\n"
        )
    };
    let step = |r: u64, t: &str, k: &str, acc: &str| {
        let at = format!("{r}{t}");
        format!(
            "  %l{q}ap{at} = getelementptr {e}, ptr %l{q}rp{r}, i64 {k}\n  \
             %l{q}aa{at} = load {e}, ptr %l{q}ap{at}, align 1, !tbaa !5\n  \
             %l{q}as{at} = insertelement {v} poison, {e} %l{q}aa{at}, i64 0\n  \
             %l{q}av{at} = shufflevector {v} %l{q}as{at}, {v} poison, \
             <{lanes} x i32> zeroinitializer\n"
        ) + &match float {
            true => format!(
                "  %l{q}s{at} = call {v} @llvm.fma.v{lanes}{suffix}({v} \
                 %l{q}av{at}, {v} %l{q}b{t}, {v} {acc})\n"
            ),
            false => format!(
                "  %l{q}p{at} = mul {v} %l{q}av{at}, %l{q}b{t}\n  \
                 %l{q}s{at} = add {v} {acc}, %l{q}p{at}\n"
            ),
        }
    };
    for t in 0..chains {
        sums += &format!("  %l{q}k{t} = add i64 %l{q}i, {t}\n");
        sums += &row(&format!("t{t}"), &format!("%l{q}k{t}"));
    }
    ones += &row("r", &format!("%l{q}j"));
    for r in 0..count {
        heads += &format!(
            "  %l{q}ra{r} = mul i64 {across}, {r}\n  \
             %l{q}rp{r} = getelementptr {e}, ptr {pa}, i64 %l{q}ra{r}\n"
        );
        let mut total = format!("%l{q}x{r}");
        for t in 0..chains {
            let acc = format!("%l{q}acc{r}t{t}");
            phis += &format!(
                "  {acc} = phi {v} [ zeroinitializer, %l{q} ], \
                 [ %l{q}s{r}t{t}, %l{q}sum ]\n"
            );
            sums += &step(r, &format!("t{t}"), &format!("%l{q}k{t}"), &acc);
            if t > 0 {
                let sum = format!("%l{q}y{r}t{t}");
                puts += &format!("  {sum} = {add} {v} {total}, {acc}\n");
                total = sum;
            }
        }
        rests += &format!(
            "  %l{q}x{r} = phi {v} [ %l{q}acc{r}t0, %l{q}k ], \
             [ %l{q}s{r}r, %l{q}one ]\n"
        );
        ones += &step(r, "r", &format!("%l{q}j"), &format!("%l{q}x{r}"));
        puts += &format!(
            "  %l{q}co{r} = mul i64 {to}, {r}\n  \
             %l{q}cb{r} = mul i64 %l{q}co{r}, {size}\n  \
             %l{q}cp{r} = getelementptr i8, ptr {pc}, i64 %l{q}cb{r}\n"
        );
        cells.push((total, format!("%l{q}cp{r}")));
    }
    let widths = [1, lanes / 2];
    let cases: String = widths
        .iter()
        .map(|w| format!("i64 {w}, label %l{q}w{w} "))
        .collect();
    puts += &format!(
        "  %l{q}all = icmp uge i64 %columns, {lanes}\n  \
         br i1 %l{q}all, label %l{q}full, label %l{q}part\nl{q}part:\n  \
         switch i64 %columns, label %l{q}masked [ {cases}]\nl{q}full:\n"
    );
    for (total, at) in &cells {
        puts += &format!("  store {v} {total}, ptr {at}, align 1, !tbaa !5\n");
    }
    puts += &format!("  ret void\nl{q}masked:\n");
    for (total, at) in &cells {
        puts += &format!(
            "  call void @llvm.masked.store.{masked}({v} {total}, ptr align 1 \
             {at}, <{lanes} x i1> %lmask), !tbaa !5\n"
        );
    }
    for w in widths {
        let order: Vec<_> = (0..w).map(|i| format!("i32 {i}")).collect();
        let order = order.join(", ");
        puts += &format!("  ret void\nl{q}w{w}:\n");
        for (r, (total, at)) in cells.iter().enumerate() {
            puts += &format!(
                "  %l{q}w{w}r{r} = shufflevector {v} {total}, {v} poison, \
                 <{w} x i32> <{order}>\n  \
                 store <{w} x {e}> %l{q}w{w}r{r}, ptr {at}, align 1, \
                 !tbaa !5\n"
            );
        }
    }
    format!(
        "l{q}:\n{heads}  br label %l{q}k\nl{q}k:\n  \
         %l{q}i = phi i64 [ 0, %l{q} ], [ %l{q}i1, %l{q}sum ]\n{phis}  \
         %l{q}i1 = add i64 %l{q}i, {chains}\n  \
         %l{q}more = icmp ule i64 %l{q}i1, {depth}\n  \
         br i1 %l{q}more, label %l{q}sum, label %l{q}rest\nl{q}sum:\n\
         {sums}  br label %l{q}k, !llvm.loop !10\nl{q}rest:\n  \
         %l{q}j = phi i64 [ %l{q}i, %l{q}k ], [ %l{q}j1, %l{q}one ]\n{rests}  \
         %l{q}end = icmp eq i64 %l{q}j, {depth}\n  \
         br i1 %l{q}end, label %l{q}put, label %l{q}one\nl{q}one:\n{ones}  \
         %l{q}j1 = add i64 %l{q}j, 1\n  \
         br label %l{q}rest, !llvm.loop !10\nl{q}put:\n{puts}  ret void\n"
    )
}

/// Answers the function `@m<suffix>` of the products of the matrix set of
/// one column over elements of `ty` whose rows of `b` follow each other: each
/// cell of the rows `%mr` sums its products over the depth `%md` as a dot
/// product, in one chain of vectors of `BLOCK` bytes, the last elements under
/// a mask, its lanes summed once, the rows of `a` `%mx` elements apart and
/// the cells of `c` `%mt` elements apart.
fn dots(ty: Type) -> String {
    let (e, suffix, float) = (self::name(ty), self::suffix(ty), ty.float());
    let (size, lanes) =
        (u64::from(width(ty) / 8), BLOCK / u64::from(width(ty) / 8));
    let (v, mask) = (format!("<{lanes} x {e}>"), format!("<{lanes} x i1>"));
    let masked = format!("v{lanes}{suffix}.p0");
    let add = |to: &str, [x, y]: [&str; 2]| match float {
        true => format!(
            "  {to} = call {v} @llvm.fma.v{lanes}{suffix}({v} {x}, {v} {y}, \
             {v} %macc)\n"
        ),
        false => format!(
            "  {to}p = mul {v} {x}, {y}\n  {to} = add {v} %macc, {to}p\n"
        ),
    };
    let sum = match float {
        true => format!(
            "call reassoc {e} @llvm.vector.reduce.fadd.v{lanes}{suffix}({e} \
             -0.0, {v} %macc2)"
        ),
        false => format!(
            "call {e} @llvm.vector.reduce.add.v{lanes}{suffix}({v} %macc2)"
        ),
    };
    format!(
        "define internal void @m{suffix}(ptr %ma, ptr %mb, ptr %mc, i64 %mr, \
         i64 %md, i64 %mx, i64 %mt) #0 {{\nmstart:\n  br label %mrow\nmrow:\n  \
         %mi = phi i64 [ 0, %mstart ], [ %mi1, %mtail ]\n  \
         %mend = icmp uge i64 %mi, %mr\n  \
         br i1 %mend, label %mdone, label %mline\nmline:\n  \
         %mra = mul i64 %mi, %mx\n  \
         %mrb = mul i64 %mra, {size}\n  \
         %mpa = getelementptr i8, ptr %ma, i64 %mrb\n  \
         br label %mk\nmk:\n  \
         %mj = phi i64 [ 0, %mline ], [ %mj1, %msum ]\n  \
         %macc = phi {v} [ zeroinitializer, %mline ], [ %macc1, %msum ]\n  \
         %mj1 = add i64 %mj, {lanes}\n  \
         %mover = icmp ugt i64 %mj1, %md\n  \
         br i1 %mover, label %mtail, label %msum\nmsum:\n  \
         %mqa = getelementptr {e}, ptr %mpa, i64 %mj\n  \
         %mxa = load {v}, ptr %mqa, align 1, !tbaa !5\n  \
         %mqb = getelementptr {e}, ptr %mb, i64 %mj\n  \
         %mxb = load {v}, ptr %mqb, align 1, !tbaa !5\n{}  \
         br label %mk, !llvm.loop !10\nmtail:\n  \
         %mleft = sub i64 %md, %mj\n  \
         %mh = shl i64 -1, %mleft\n  \
         %ml = xor i64 %mh, -1\n  \
         %mt0 = trunc i64 %ml to i{lanes}\n  \
         %mm = bitcast i{lanes} %mt0 to {mask}\n  \
         %mpta = getelementptr {e}, ptr %mpa, i64 %mj\n  \
         %mta = call {v} @llvm.masked.load.{masked}(ptr align 1 %mpta, \
         {mask} %mm, {v} zeroinitializer), !tbaa !5\n  \
         %mptb = getelementptr {e}, ptr %mb, i64 %mj\n  \
         %mtb = call {v} @llvm.masked.load.{masked}(ptr align 1 %mptb, \
         {mask} %mm, {v} zeroinitializer), !tbaa !5\n{}  \
         %ms = {sum}\n  \
         %mco = mul i64 %mi, %mt\n  \
         %mcb = mul i64 %mco, {size}\n  \
         %mpc = getelementptr i8, ptr %mc, i64 %mcb\n  \
         store {e} %ms, ptr %mpc, align 1, !tbaa !5\n  \
         %mi1 = add i64 %mi, 1\n  br label %mrow\nmdone:\n  ret void\n}}\n",
        add("%macc1", ["%mxa", "%mxb"]),
        add("%macc2", ["%mta", "%mtb"]),
    )
}

/// Answers the native spelling of the CRC-32 of the cipher set: the function
/// `crc32` steps the state `%c` over the `%n` bytes at `%p`, the runs of 16
/// bytes first through the function `crc32.fold`, which folds them
/// carry-less into 128 bits by the factors of `FOLDS` and reduces those to
/// the state, then each byte left by one step over the table `crc32.table`,
/// which takes the entry of the low byte of the state and the entry of the
/// byte apart, as the table of a CRC answers the exclusive disjunction of two
/// indices with the exclusive disjunction of their entries, so the entry of
/// the byte stands off the chain of the states.
fn crc32() -> String {
    let table =
        cipher::consts::CRC32.map(|it| format!("i32 {}", it.cast_signed()));
    let [low, high, narrow, quotient, polynomial] = FOLDS;
    let clmul = |to: &str, x: &str, k: u64| {
        format!("  {to} = call i128 @llvm.clmul.i128(i128 {x}, i128 {k})\n")
    };
    format!(
        "@{CIPHER}.crc32.table = internal unnamed_addr constant [256 x i32] \
         [{}]\ndefine internal i32 @{CIPHER}.crc32(i32 %c, ptr %p, i64 %n) \
         #1 {{\nstart:\n  %k = and i64 %n, -16\n  %some = icmp ne i64 %k, 0\n  \
         br i1 %some, label %runs, label %bytes\nruns:\n  \
         %folded = call i32 @{CIPHER}.crc32.fold(i32 %c, ptr %p, i64 %k)\n  \
         br label %bytes\nbytes:\n  \
         %s0 = phi i32 [ %c, %start ], [ %folded, %runs ]\n  \
         %none = icmp eq i64 %k, %n\n  \
         br i1 %none, label %done, label %step\nstep:\n  \
         %i = phi i64 [ %k, %bytes ], [ %i1, %step ]\n  \
         %s = phi i32 [ %s0, %bytes ], [ %s1, %step ]\n  \
         %pb = getelementptr i8, ptr %p, i64 %i\n  \
         %b = load i8, ptr %pb, align 1, !tbaa !5\n  \
         %bi = zext i8 %b to i64\n  \
         %pt = getelementptr i32, ptr @{CIPHER}.crc32.table, i64 %bi\n  \
         %t = load i32, ptr %pt\n  %low = and i32 %s, 255\n  \
         %li = zext i32 %low to i64\n  \
         %pl = getelementptr i32, ptr @{CIPHER}.crc32.table, i64 %li\n  \
         %l = load i32, ptr %pl\n  %high = lshr i32 %s, 8\n  \
         %x = xor i32 %high, %t\n  %s1 = xor i32 %l, %x\n  \
         %i1 = add i64 %i, 1\n  %end = icmp eq i64 %i1, %n\n  \
         br i1 %end, label %done, label %step, !llvm.loop !10\ndone:\n  \
         %r = phi i32 [ %s0, %bytes ], [ %s1, %step ]\n  ret i32 %r\n}}\n\
         define internal i32 @{CIPHER}.crc32.fold(i32 %c, ptr %p, i64 %k) \
         #0 {{\nstart:\n  %d0 = load i128, ptr %p, align 1, !tbaa !5\n  \
         %c0 = zext i32 %c to i128\n  %x0 = xor i128 %d0, %c0\n  \
         br label %head\nhead:\n  \
         %x = phi i128 [ %x0, %start ], [ %y, %fold ]\n  \
         %i = phi i64 [ 16, %start ], [ %i1, %fold ]\n  \
         %more = icmp ult i64 %i, %k\n  \
         br i1 %more, label %fold, label %last\nfold:\n  \
         %lo = trunc i128 %x to i64\n  %hi0 = lshr i128 %x, 64\n  \
         %hi = trunc i128 %hi0 to i64\n  %a = zext i64 %lo to i128\n  \
         %b = zext i64 %hi to i128\n{}{}  \
         %at = getelementptr i8, ptr %p, i64 %i\n  \
         %d = load i128, ptr %at, align 1, !tbaa !5\n  \
         %e = xor i128 %pa, %pb\n  %y = xor i128 %e, %d\n  \
         %i1 = add i64 %i, 16\n  br label %head\nlast:\n  \
         %l1 = trunc i128 %x to i64\n  %a1 = zext i64 %l1 to i128\n  \
         %h1 = lshr i128 %x, 64\n{}  %x1 = xor i128 %h1, %q1\n  \
         %l2 = trunc i128 %x1 to i32\n  %a2 = zext i32 %l2 to i128\n  \
         %h2 = lshr i128 %x1, 32\n{}  %x2 = xor i128 %q2, %h2\n  \
         %l3 = trunc i128 %x2 to i32\n  %a3 = zext i32 %l3 to i128\n{}  \
         %l4 = trunc i128 %q3 to i32\n  %a4 = zext i32 %l4 to i128\n{}  \
         %x4 = xor i128 %x2, %q4\n  %h4 = lshr i128 %x4, 32\n  \
         %r = trunc i128 %h4 to i32\n  ret i32 %r\n}}\n",
        table.join(", "),
        clmul("%pa", "%a", low),
        clmul("%pb", "%b", high),
        clmul("%q1", "%a1", high),
        clmul("%q2", "%a2", narrow),
        clmul("%q3", "%a3", quotient),
        clmul("%q4", "%a4", polynomial),
    )
}

/// Answers the `reduce_f64` of the vector set by addition over the `zip_f64`
/// by multiplication of the `n` binary64 elements, one or more, from `%a` on
/// and from `%b` on, folded into `%s` in order: one product and one sum an
/// element in order, the loop unrolled by four.
fn zipped() -> String {
    format!(
        "define internal double @{VECTOR}.reduce_f64.zip_f64(double %s, ptr \
         %a, ptr %b, i64 %n) #1 {{\nstart:\n  br label %step\nstep:\n  \
         %i = phi i64 [ 0, %start ], [ %i1, %step ]\n  \
         %c = phi double [ %s, %start ], [ %c1, %step ]\n  \
         %pa = getelementptr double, ptr %a, i64 %i\n  \
         %x = load double, ptr %pa, align 1, !tbaa !5\n  \
         %pb = getelementptr double, ptr %b, i64 %i\n  \
         %y = load double, ptr %pb, align 1, !tbaa !5\n  \
         %p = fmul double %x, %y\n  %c1 = fadd double %c, %p\n  \
         %i1 = add nuw i64 %i, 1\n  %more = icmp ult i64 %i1, %n\n  \
         br i1 %more, label %step, label %done, !llvm.loop !8\ndone:\n  \
         ret double %c1\n}}\n"
    )
}

/// Answers the code of block `ja{k}` on of the `sum_i32` of the matrix set
/// over the `gather_u32` of the vector set, folded into `s`, of the 32-bit
/// indices from the 32-bit address `p` on to `e`, four bytes apart, over the
/// elements from the 32-bit address `b` on, each read `offsets` past its
/// address in the memory `%m`: where the indices and the `l` elements stand
/// below the end of 32-bit addresses, the loop walks both through 64-bit
/// pointers, one index a pass for fewer than `INDICES` indices, and one a pass
/// up to a multiple of `INDICES` left and `INDICES` a pass past it for more,
/// and otherwise it runs over 32-bit addresses as the record runs it; the
/// sum lands in `%j{k}r` of the open block `jd{k}`, and an index of `l` or
/// more branches to the block `jx{k}`.
fn gathered(
    k: u32,
    [s, p, e, b, l]: [&String; 5],
    [oi, ov]: [u64; 2],
) -> String {
    let wide = 1_u64 << 32;
    let mut lanes = String::new();
    for i in 0..INDICES {
        let (sum, from) = (format!("%j{k}bc{}", i + 1), format!("%j{k}bc{i}"));
        lanes += &format!(
            "  %j{k}i{i}p = add i64 %j{k}bk, {i}\n  \
             %j{k}i{i}a = getelementptr i32, ptr %j{k}pi, i64 %j{k}i{i}p\n  \
             %j{k}i{i} = load i32, ptr %j{k}i{i}a, align 1, !tbaa !5\n  \
             %j{k}i{i}in = icmp ult i32 %j{k}i{i}, {l}\n  \
             br i1 %j{k}i{i}in, label %jb{k}l{i}, label %jx{k}\n\
             jb{k}l{i}:\n  %j{k}v{i}z = zext i32 %j{k}i{i} to i64\n  \
             %j{k}v{i}a = getelementptr i32, ptr %j{k}pv, i64 %j{k}v{i}z\n  \
             %j{k}v{i} = load i32, ptr %j{k}v{i}a, align 1, !tbaa !5\n  \
             {sum} = add i32 %j{k}v{i}, {from}\n"
        );
    }
    let last = format!("jb{k}l{}", INDICES - 1);
    format!(
        "ja{k}:\n  %j{k}span = sub i32 {e}, {p}\n  \
         %j{k}odd = and i32 %j{k}span, 3\n  \
         %j{k}some = icmp ne i32 %j{k}span, 0\n  \
         %j{k}even = icmp eq i32 %j{k}odd, 0\n  \
         %j{k}pz = zext i32 {p} to i64\n  \
         %j{k}sz = zext i32 %j{k}span to i64\n  \
         %j{k}top = add i64 %j{k}pz, %j{k}sz\n  \
         %j{k}low = icmp ule i64 %j{k}top, {wide}\n  \
         %j{k}bz = zext i32 {b} to i64\n  %j{k}lz = zext i32 {l} to i64\n  \
         %j{k}lb = shl i64 %j{k}lz, 2\n  \
         %j{k}vtop = add i64 %j{k}bz, %j{k}lb\n  \
         %j{k}vlow = icmp ule i64 %j{k}vtop, {wide}\n  \
         %j{k}f0 = and i1 %j{k}some, %j{k}even\n  \
         %j{k}f1 = and i1 %j{k}f0, %j{k}low\n  \
         %j{k}flat = and i1 %j{k}f1, %j{k}vlow\n  \
         br i1 %j{k}flat, label %jf{k}, label %jw{k}\njf{k}:\n  \
         %j{k}ia = add i64 %j{k}pz, {oi}\n  \
         %j{k}pi = getelementptr i8, ptr %m, i64 %j{k}ia\n  \
         %j{k}va = add i64 %j{k}bz, {ov}\n  \
         %j{k}pv = getelementptr i8, ptr %m, i64 %j{k}va\n  \
         %j{k}n = lshr i64 %j{k}sz, 2\n  \
         %j{k}h = and i64 %j{k}n, {}\n  \
         %j{k}few = icmp ult i64 %j{k}n, {INDICES}\n  \
         %j{k}fewx = call i1 @llvm.expect.i1(i1 %j{k}few, i1 true)\n  \
         br i1 %j{k}fewx, label %jq{k}, label %jh{k}\njq{k}:\n  \
         %j{k}qk = phi i64 [ 0, %jf{k} ], [ %j{k}qk1, %jr{k} ]\n  \
         %j{k}qc = phi i32 [ {s}, %jf{k} ], [ %j{k}qc1, %jr{k} ]\n  \
         %j{k}qia = getelementptr i32, ptr %j{k}pi, i64 %j{k}qk\n  \
         %j{k}qi = load i32, ptr %j{k}qia, align 1, !tbaa !5\n  \
         %j{k}qin = icmp ult i32 %j{k}qi, {l}\n  \
         br i1 %j{k}qin, label %jr{k}, label %jx{k}\njr{k}:\n  \
         %j{k}qiz = zext i32 %j{k}qi to i64\n  \
         %j{k}qva = getelementptr i32, ptr %j{k}pv, i64 %j{k}qiz\n  \
         %j{k}qv = load i32, ptr %j{k}qva, align 1, !tbaa !5\n  \
         %j{k}qc1 = add i32 %j{k}qv, %j{k}qc\n  \
         %j{k}qk1 = add nuw i64 %j{k}qk, 1\n  \
         %j{k}qmore = icmp ult i64 %j{k}qk1, %j{k}n\n  \
         br i1 %j{k}qmore, label %jq{k}, label %jd{k}\njh{k}:\n  \
         %j{k}none = icmp eq i64 %j{k}h, 0\n  \
         br i1 %j{k}none, label %jt{k}, label %js{k}\njs{k}:\n  \
         %j{k}k = phi i64 [ 0, %jh{k} ], [ %j{k}k1, %jn{k} ]\n  \
         %j{k}c = phi i32 [ {s}, %jh{k} ], [ %j{k}c1, %jn{k} ]\n  \
         %j{k}fia = getelementptr i32, ptr %j{k}pi, i64 %j{k}k\n  \
         %j{k}fi = load i32, ptr %j{k}fia, align 1, !tbaa !5\n  \
         %j{k}fin = icmp ult i32 %j{k}fi, {l}\n  \
         br i1 %j{k}fin, label %jn{k}, label %jx{k}\njn{k}:\n  \
         %j{k}fiz = zext i32 %j{k}fi to i64\n  \
         %j{k}fva = getelementptr i32, ptr %j{k}pv, i64 %j{k}fiz\n  \
         %j{k}fv = load i32, ptr %j{k}fva, align 1, !tbaa !5\n  \
         %j{k}c1 = add i32 %j{k}fv, %j{k}c\n  \
         %j{k}k1 = add nuw i64 %j{k}k, 1\n  \
         %j{k}more = icmp ult i64 %j{k}k1, %j{k}h\n  \
         br i1 %j{k}more, label %js{k}, label %jt{k}\njt{k}:\n  \
         %j{k}t = phi i64 [ 0, %jh{k} ], [ %j{k}h, %jn{k} ]\n  \
         %j{k}tc = phi i32 [ {s}, %jh{k} ], [ %j{k}c1, %jn{k} ]\n  \
         br label %jb{k}\njb{k}:\n  \
         %j{k}bk = phi i64 [ %j{k}t, %jt{k} ], [ %j{k}bk1, %{last} ]\n  \
         %j{k}bc0 = phi i32 [ %j{k}tc, %jt{k} ], \
         [ %j{k}bc{INDICES}, %{last} ]\n{lanes}  \
         %j{k}bk1 = add nuw i64 %j{k}bk, {INDICES}\n  \
         %j{k}bmore = icmp ult i64 %j{k}bk1, %j{k}n\n  \
         br i1 %j{k}bmore, label %jb{k}, label %jd{k}\njw{k}:\n  \
         %j{k}q = phi i32 [ {p}, %ja{k} ], [ %j{k}q1, %jv{k} ]\n  \
         %j{k}d = phi i32 [ {s}, %ja{k} ], [ %j{k}d1, %jv{k} ]\n  \
         %j{k}wqz = zext i32 %j{k}q to i64\n  \
         %j{k}wia = add i64 %j{k}wqz, {oi}\n  \
         %j{k}wpi = getelementptr i8, ptr %m, i64 %j{k}wia\n  \
         %j{k}wi = load i32, ptr %j{k}wpi, align 1, !tbaa !5\n  \
         %j{k}win = icmp ult i32 %j{k}wi, {l}\n  \
         br i1 %j{k}win, label %jv{k}, label %jx{k}\njv{k}:\n  \
         %j{k}wsh = shl i32 %j{k}wi, 2\n  \
         %j{k}wad = add i32 {b}, %j{k}wsh\n  \
         %j{k}waz = zext i32 %j{k}wad to i64\n  \
         %j{k}wva = add i64 %j{k}waz, {ov}\n  \
         %j{k}wpv = getelementptr i8, ptr %m, i64 %j{k}wva\n  \
         %j{k}wv = load i32, ptr %j{k}wpv, align 1, !tbaa !5\n  \
         %j{k}d1 = add i32 %j{k}wv, %j{k}d\n  \
         %j{k}q1 = add i32 %j{k}q, 4\n  \
         %j{k}wend = icmp eq i32 %j{k}q1, {e}\n  \
         br i1 %j{k}wend, label %jd{k}, label %jw{k}\njd{k}:\n  \
         %j{k}r = phi i32 [ %j{k}qc1, %jr{k} ], \
         [ %j{k}bc{INDICES}, %{last} ], [ %j{k}d1, %jv{k} ]\n",
        INDICES - 1,
    )
}

/// Answers the paths of a product of the matrix set in `text` as a second
/// copy beside the first: every value and block of a path renamed apart, the
/// frame of the panels shared.
fn apart(text: &str) -> String {
    let mut text = text.to_string();
    for (from, to) in
        [('n', 'N'), ('s', 'S'), ('x', 'X'), ('y', 'Y'), ('z', 'Z')]
    {
        text = text.replace(&format!("%{from}"), &format!("%{to}"));
        text = text.replace(&format!("\n{from}"), &format!("\n{to}"));
    }
    text.replace("%Zpanel", "%zpanel")
}

/// Answers the operation of LLVM, an intrinsic after `@`, that the function
/// `name` of the vector set applies to each lane, and the count of vectors
/// it takes.
const fn lanewise(name: vector::Name) -> Option<(&'static str, usize)> {
    use vector::Name::*;
    Some(match name {
        I8x16Add | I16x8Add | I32x4Add | I64x2Add => ("add", 2),
        V128And => ("and", 2),
        V128Or => ("or", 2),
        V128Xor => ("xor", 2),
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
        F32x4Ne | F64x2Ne => "fcmp une",
        F32x4Lt | F64x2Lt => "fcmp olt",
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
