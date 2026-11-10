//! The shader Machine, whose target is a graphics device reached through a
//! compute shader in the WGSL of WebGPU.
//!
//! The machine writes each record as one WGSL function over typed virtual
//! registers: a 32-bit integer as a `u32`, a 64-bit integer as a `vec2<u32>`
//! of its low and high words, and a 32-bit float as an `f32`. The labels of
//! a record open the cases of one `switch` inside a `loop`, and each transfer
//! names the case it reaches. `Vec::<u8>::from(&machine)` answers the module
//! of every record it closes: their functions, a function that traps for each
//! record outside the machine a call reaches, a dispatch of `CallIndirect`
//! for each signature, and the entry `polytime` one invocation runs.
//!
//! The module binds one storage array `state`: linear memory from word 0, the
//! globals from word `GLOBALS` (two words each in ordinal order), and the
//! exchange area from word `EXCHANGE` (the stop word, the ordinal of the
//! record the entry enters, then two words for each value a call passes or a
//! return answers). A trap raises the stop flag and leaves every function on
//! the way back to the entry, which writes the flag into the stop word.
//! Integer division traps on a zero divisor and on the quotient of the least
//! value by -1, a trapping truncation traps outside its range, an atomic
//! access traps off its alignment, and linear memory keeps its size. One
//! invocation runs a record, so each atomic access reads and writes in turn
//! and each fence orders the accesses as they stand. Each bulk move of linear
//! memory writes the instructions of its default body. WGSL spells floats of 32
//! bits alone and keeps the calls of a module acyclic, so a record that names
//! a 64-bit float or reaches itself through calls stops its compilation with
//! `Unsupported`, as a call of an import does.
//!
//! `Environment::enter` runs the module once through `wgpu` on the first
//! graphics adapter the host offers, over linear memory and the globals of
//! the machine, and stops with `Interrupted` where the run traps. The shader
//! reaches linear memory with zero bound guards and holds the device until
//! its loops end, so the machine demands `BOUNDED_MEMORY` and `BOUNDED_LOOPS`
//! of every record it takes.
//!
//! `String::try_from(&machine)` answers the render module of the entry of
//! the program: the vertex stage `polyasm_vertex` covers the target with one
//! triangle, and the fragment stage `polyasm_fragment` runs the entry for
//! each pixel over a private state, the 16 bytes of the color as linear memory
//! and the globals from zero. The float parameters of the entry take the
//! horizontal and then the vertical coordinate of the pixel, from 0 to 1, and
//! its integer parameters the address 0 of the color. The entry answers one
//! float, painted as a gray of opacity 1, or writes the red, green, blue and
//! alpha floats of the color at its address. A pixel whose run traps keeps
//! the clear color of the target.

#![no_std]

extern crate alloc;

mod consts;
mod emit;

use ::alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::Arc,
    vec,
    vec::Vec,
};
use ::core::{
    iter::once,
    mem::take,
    sync::atomic::{AtomicBool, Ordering},
};

use ::pollster::block_on;
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{Architecture, Families, Program, Record, Register, Type, Value},
    machine::{Capabilities, Emitter, Environment, Machine},
};
use ::polytime_machine_polyasm::PolyasmMachine;
use ::wasm_direct_core::{
    error::{Error, bail, error},
    primitive::{ShortPrimitive, SplitPrimitive},
};
use ::wgpu::{
    BindGroupDescriptor, BindGroupEntry, BufferDescriptor, BufferUsages,
    CommandEncoderDescriptor, ComputePassDescriptor, ComputePipelineDescriptor,
    DeviceDescriptor, ErrorFilter, Instance, MapMode,
    PipelineCompilationOptions, PollType, RequestAdapterOptions,
    ShaderModuleDescriptor, ShaderSource,
    util::{BufferInitDescriptor, DeviceExt},
};

use self::consts::{DEMANDS, PRELUDE, SPELLS, STORAGE, VERTEX};

/// The tags of the parameters and of the results of a function.
type Signature = (Vec<Tag>, Vec<Tag>);

/// The Machine of WGSL; `Vec::<u8>::from(&machine)` answers the module it
/// writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShaderMachine {
    /// The PolyASM Machine, which names the fresh registers and labels of the
    /// open record.
    names: PolyasmMachine,
    /// The program the machine opens.
    program: Program,
    /// The function of each record the machine closes, by ordinal.
    laid: BTreeMap<u32, Function>,
    /// The ordinal of the open record.
    open: Option<u32>,
    /// The function the machine writes.
    text: Function,
    /// Linear memory.
    memory: Vec<u8>,
    /// The globals.
    globals: Vec<Value>,
}

/// The WGSL function of one record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Function {
    /// The tags of the parameters and of the results.
    signature: Signature,
    /// The register of each parameter.
    parameters: Vec<String>,
    /// The registers the body names, each by its tag and number.
    registers: BTreeSet<(Tag, u32)>,
    /// The label of the first case.
    entry: u32,
    /// The statements of the cases, the head of the first case aside.
    body: String,
    /// The signature of each record the body calls, by ordinal.
    calls: BTreeMap<u32, Signature>,
    /// The signatures the body calls through a register.
    indirect: BTreeSet<Signature>,
}

/// The WGSL type of a value, which the names of the module spell as one
/// letter.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tag {
    /// An `f32`, spelled `f`.
    F32,
    /// A `u32`, spelled `i`.
    I32,
    /// A `vec2<u32>` of the low and high words, spelled `l`.
    I64,
}

impl Tag {
    /// Answers the letter that spells the tag.
    const fn letter(self) -> char {
        match self {
            Self::F32 => 'f',
            Self::I32 => 'i',
            Self::I64 => 'l',
        }
    }
}

/// Answers the WGSL module of every function the machine closes.
impl From<&ShaderMachine> for Vec<u8> {
    fn from(machine: &ShaderMachine) -> Self {
        machine.module(machine.offsets().0, STORAGE).into_bytes()
    }
}

/// Answers the render module of the entry of the program: the module over a
/// private state of each pixel, the vertex stage, and the fragment stage that
/// passes the coordinates of the pixel and the address of its color to the
/// entry and paints the float it answers or the color it writes.
impl TryFrom<&ShaderMachine> for String {
    type Error = Error;

    fn try_from(machine: &ShaderMachine) -> Result<Self> {
        let laid = machine.program.entry.and_then(|record| {
            Some((record, &machine.laid.get(&record)?.signature))
        });
        let Some((record, (parameters, results))) = laid else {
            bail!(Unsupported, "the entry lies outside this module")
        };
        let mut coordinates = ["p.uv.x", "p.uv.y"].into_iter();
        let passed: Vec<_> = parameters
            .iter()
            .map(|tag| match tag {
                Tag::F32 => coordinates.next().unwrap_or("0.0"),
                Tag::I32 => "0u",
                Tag::I64 => "vec2(0u)",
            })
            .collect();
        let call = format!("r{record}({})", passed.join(", "));
        let (call, color) = match results.as_slice() {
            [Tag::F32] => (format!("let t = {call};"), "vec4(vec3(t.v0), 1.0)"),
            [] => (
                format!("{call};"),
                "bitcast<vec4<f32>>(vec4(state[0], state[1], state[2], state[3]))",
            ),
            _ => bail!(Unsupported, "the entry paints one float or a color"),
        };
        let signatures = machine.laid.values().map(|each| &each.signature);
        let widest = signatures
            .map(|(passed, answered)| passed.len().max(answered.len()));
        let globals = 2 * machine.globals.len();
        let words = 6 + globals + 2 * widest.max().unwrap_or(0);
        let state = format!("var<private> state: array<u32, {words}>;\n");
        Ok(machine.module(4, &state)
            + VERTEX
            + &format!(
                "@fragment\nfn polyasm_fragment(p: Pixel) -> @location(0) vec4<f32> {{\n  {call}\n  if stopped {{ discard; }}\n  return {color};\n}}\n"
            ))
    }
}

/// The guest state of the shader: linear memory, the globals, and a run of
/// the module on the graphics device.
impl Environment for ShaderMachine {
    fn memory(&mut self) -> &mut [u8] {
        &mut self.memory
    }

    fn globals(&mut self) -> &mut [Value] {
        &mut self.globals
    }

    fn enter(
        &mut self,
        record: u32,
        arguments: &[Value],
        results: &mut [Value],
    ) -> Result<()> {
        let source = self.program.records.get(record.to_usize());
        let Some(source) = source.filter(|_| self.laid.contains_key(&record))
        else {
            bail!(Unsupported, "record {record} lies outside this environment")
        };
        let types = source.results.clone();
        let signatures = self.laid.values().map(|each| &each.signature);
        let widest = signatures
            .map(|(passed, answered)| passed.len().max(answered.len()));
        let mut values = vec![0; widest.max().unwrap_or(0)];
        for (value, &argument) in values.iter_mut().zip(arguments) {
            *value = self::bits(argument);
        }
        // the state of the run: linear memory, the globals, the stop word
        // with the ordinal of the record, and the values
        let (globals, _) = self.offsets();
        let mut state = self.memory.clone();
        state.resize(4 * globals, 0);
        let words = self.globals.iter().map(|&each| self::bits(each));
        let words = words.chain(once(u64::from(record) << 32)).chain(values);
        for word in words {
            state.extend(word.to_le_bytes());
        }
        let state = self::launch(&self.module(globals, STORAGE), &state)?;
        let memory = self.memory.len();
        self.memory.copy_from_slice(&state[..memory]);
        let (words, _) = state[4 * globals..].as_chunks::<8>();
        let mut words = words.iter().map(|&word| u64::from_le_bytes(word));
        for global in &mut self.globals {
            *global = self::value(global.ty(), words.next().unwrap_or(0));
        }
        if words.next().unwrap_or(0).low_half() != 0 {
            bail!(Interrupted, "record {record} traps")
        }
        for (result, (&ty, word)) in
            results.iter_mut().zip(types.iter().zip(words))
        {
            *result = self::value(ty, word);
        }
        Ok(())
    }
}

/// The WGSL target, which spells every family apart from imports and
/// demands bounded memory and bounded loops.
impl Machine for ShaderMachine {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            spells: SPELLS,
            accelerates: Families::empty(),
            demands: DEMANDS,
            architecture: Architecture::Gpu,
            extensions: &[],
        }
    }

    fn open(&mut self, program: &Program, record: u32) -> Result<()> {
        self.names.open(program, record)?;
        if self.program.records.is_empty() {
            self.program.clone_from(program);
        }
        // an empty guest state takes the state of the program
        if self.memory.is_empty() && self.globals.is_empty() {
            self.lay(program)?;
        }
        let source = &program.records[record.to_usize()];
        self.text = Function {
            signature: self::signature(source)?,
            entry: self.names.label().0,
            ..Function::default()
        };
        let parameters = source.parameters.iter();
        self.text.parameters = parameters
            .map(|&each| self.reg(each))
            .collect::<Result<_>>()?;
        self.open = Some(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open.take() else {
            bail!(InvalidInput, "a close arrives with zero records open")
        };
        self.names.close()?;
        // past the end of its body the record answers zeros
        let zeros = self::zeros(&self.text.signature.1);
        self.text.body += &format!("        return{zeros};\n");
        let bytes = self::function(record, &self.text).len();
        self.laid.insert(record, take(&mut self.text));
        if self.cyclic(record) {
            self.laid.remove(&record);
            bail!(Unsupported, "record {record} reaches itself through calls")
        }
        Ok(bytes)
    }
}

impl ShaderMachine {
    /// Lays linear memory, its data and the globals of `program`.
    fn lay(&mut self, program: &Program) -> Result<()> {
        let pages = program.pages;
        let bytes = pages
            .checked_mul(PAGE)
            .and_then(|n| usize::try_from(n).ok());
        let mut memory = Vec::new();
        let reserved = |&n: &usize| memory.try_reserve_exact(n).is_ok();
        let Some(bytes) = bytes.filter(reserved) else {
            bail!(OutOfMemory, "{pages} pages pass the memory of the host")
        };
        memory.resize(bytes, 0);
        for data in &program.data {
            let start = usize::try_from(data.at).ok();
            let span = |at: usize| Some(at..at.checked_add(data.bytes.len())?);
            let place = start.and_then(span).and_then(|at| memory.get_mut(at));
            let Some(place) = place else {
                bail!(InvalidInput, "the data at {} lies past memory", data.at)
            };
            place.copy_from_slice(&data.bytes);
        }
        (self.memory, self.globals) = (memory, program.globals.clone());
        Ok(())
    }

    /// Answers the WGSL name of `register`, a register of the open function.
    fn reg(&mut self, register: Register) -> Result<String> {
        let tag = self::tag(register.ty)?;
        self.text.registers.insert((tag, register.index));
        Ok(format!("v{}{}", tag.letter(), register.index))
    }

    /// Answers the words of the state where the globals and the exchange
    /// area start.
    fn offsets(&self) -> (usize, usize) {
        let globals = self.memory.len().div_ceil(4);
        (globals, globals + 2 * self.globals.len())
    }

    /// Answers `true` where the calls of the closed records lead from
    /// `record` back into it.
    fn cyclic(&self, record: u32) -> bool {
        let (mut seen, mut next) = (BTreeSet::new(), vec![record]);
        while let Some(caller) = next.pop() {
            let Some(function) = self.laid.get(&caller) else {
                continue;
            };
            let indirect = self.laid.iter().filter(|(_, each)| {
                function.indirect.contains(&each.signature)
            });
            let direct = function.calls.keys().copied();
            for callee in direct.chain(indirect.map(|(&callee, _)| callee)) {
                if callee == record {
                    return true;
                }
                if seen.insert(callee) {
                    next.push(callee);
                }
            }
        }
        false
    }

    /// Answers the module over `state`, the declaration of a state whose
    /// globals start at word `globals`: the offsets, the head, the function of
    /// each record the machine closes, a function that traps for each record
    /// outside the machine a call reaches, the dispatch of each signature, the
    /// entry, and the structure of the results of each function.
    fn module(&self, globals: usize, state: &str) -> String {
        let exchange = globals + 2 * self.globals.len();
        let mut text = format!(
            "const GLOBALS = {globals}u;\nconst EXCHANGE = {exchange}u;\n{state}{PRELUDE}"
        );
        let (mut answers, mut stubs, mut indirect) =
            (BTreeSet::new(), BTreeMap::new(), BTreeSet::new());
        for (&record, function) in &self.laid {
            text += &self::function(record, function);
            answers.insert(&function.signature.1);
            let calls = function.calls.iter();
            stubs.extend(calls.filter(|(k, _)| !self.laid.contains_key(k)));
            indirect.extend(&function.indirect);
        }
        for (record, (parameters, results)) in stubs {
            let (head, zeros) =
                (self::head(parameters, results), self::zeros(results));
            text += &format!(
                "fn r{record}{head} {{\n  stopped = true;\n  return{zeros};\n}}\n"
            );
            answers.insert(results);
        }
        for signature in indirect {
            let (parameters, results) = signature;
            let selector: Vec<_> =
                once(Tag::I32).chain(parameters.iter().copied()).collect();
            let head = self::head(&selector, results);
            let (passes, spelled) =
                (self::spell(parameters), self::spell(results));
            text += &format!("fn d{passes}_{spelled}{head} {{\n");
            text += "  switch p0 {\n";
            let passed: Vec<String> =
                (1..=parameters.len()).map(|k| format!("p{k}")).collect();
            let passed = passed.join(", ");
            for (&record, function) in &self.laid {
                if function.signature == *signature {
                    let call = format!("r{record}({passed})");
                    let call = if results.is_empty() {
                        format!("{call};")
                    } else {
                        format!("return {call};")
                    };
                    text += &format!("    case {record}u: {{ {call} }}\n");
                }
            }
            let zeros = self::zeros(results);
            text += &format!(
                "    default: {{ stopped = true; return{zeros}; }}\n  }}\n}}\n"
            );
            answers.insert(results);
        }
        text += "@compute @workgroup_size(1)\nfn polytime() {\n";
        text += "  switch state[EXCHANGE + 1u] {\n";
        for (&record, function) in &self.laid {
            let (parameters, results) = &function.signature;
            let at = |k: usize| format!("EXCHANGE + {}u", 2 + 2 * k);
            let passed: Vec<String> = parameters
                .iter()
                .enumerate()
                .map(|(k, &tag)| self::words(tag, &at(k)))
                .collect();
            let call = format!("r{record}({})", passed.join(", "));
            text += &format!("    case {record}u: {{\n");
            if results.is_empty() {
                text += &format!("      {call};\n");
            } else {
                text += &format!("      let t = {call};\n");
                for (k, &tag) in results.iter().enumerate() {
                    let value = format!("t.v{k}");
                    let line = self::write_words(tag, &at(k), &value);
                    text += &format!("      {line}\n");
                }
            }
            text += "    }\n";
        }
        text += "    default: {\n      stopped = true;\n    }\n  }\n";
        text += "  state[EXCHANGE] = select(0u, 1u, stopped);\n}\n";
        for results in answers.into_iter().filter(|each| !each.is_empty()) {
            let members: Vec<String> = results
                .iter()
                .enumerate()
                .map(|(k, &tag)| format!("v{k}: {}", self::spelled(tag)))
                .collect();
            let (members, results) = (members.join(", "), self::spell(results));
            text += &format!("struct S{results} {{ {members} }}\n");
        }
        text
    }
}

/// Answers the WGSL function of `record`: its registers, the cases of its
/// body inside one `loop`, and a return of zeros past the loop, which closes
/// the body with a return of its type.
fn function(record: u32, function: &Function) -> String {
    let (parameters, results) = &function.signature;
    let head = self::head(parameters, results);
    let mut text = format!("fn r{record}{head} {{\n");
    for &(tag, index) in &function.registers {
        let (letter, ty) = (tag.letter(), self::spelled(tag));
        text += &format!("  var v{letter}{index}: {ty};\n");
    }
    let (entry, body) = (function.entry, &function.body);
    text += &format!("  var b = {entry}u;\n");
    for (k, name) in function.parameters.iter().enumerate() {
        text += &format!("  {name} = p{k};\n");
    }
    let zeros = self::zeros(results);
    text + &format!(
        "  loop {{
    switch b {{
      case {entry}u: {{
{body}      }}
      default: {{
        stopped = true;
        return{zeros};
      }}
    }}
  }}
  return{zeros};
}}
"
    )
}

/// Answers the head of a function after its name: the parameters `p0`,
/// `p1` and on of the tags `parameters`, and the structure of `results`.
fn head(parameters: &[Tag], results: &[Tag]) -> String {
    let parameters: Vec<String> = parameters
        .iter()
        .enumerate()
        .map(|(k, &tag)| format!("p{k}: {}", self::spelled(tag)))
        .collect();
    let parameters = parameters.join(", ");
    if results.is_empty() {
        format!("({parameters})")
    } else {
        format!("({parameters}) -> S{}", self::spell(results))
    }
}

/// Answers the text after `return` where a function answering `results`
/// stops: the zero structure of its results, or the empty text for zero
/// results.
fn zeros(results: &[Tag]) -> String {
    if results.is_empty() {
        String::new()
    } else {
        format!(" S{}()", self::spell(results))
    }
}

/// Answers the tag of `ty`.
fn tag(ty: Type) -> Result<Tag> {
    match ty {
        Type::I32 => Ok(Tag::I32),
        Type::I64 => Ok(Tag::I64),
        Type::F32 => Ok(Tag::F32),
        Type::F64 => bail!(Unsupported, "64-bit floats lie outside WGSL"),
    }
}

/// Answers the tags of `types`.
fn tags(types: impl IntoIterator<Item = Type>) -> Result<Vec<Tag>> {
    types.into_iter().map(self::tag).collect()
}

/// Answers the letters of `tags`, which name the dispatch and the structure
/// of a signature.
fn spell(tags: &[Tag]) -> String {
    tags.iter().map(|tag| tag.letter()).collect()
}

/// Answers the tags of the parameters and of the results of `record`.
fn signature(record: &Record) -> Result<Signature> {
    let parameters = record.parameters.iter().map(|each| each.ty);
    let results = record.results.iter().copied();
    Ok((self::tags(parameters)?, self::tags(results)?))
}

/// Answers the WGSL type of `tag`.
fn spelled(tag: Tag) -> &'static str {
    match tag {
        Tag::F32 => "f32",
        Tag::I32 => "u32",
        Tag::I64 => "vec2<u32>",
    }
}

/// Answers the value of `tag` the words of the state from `at` hold.
fn words(tag: Tag, at: &str) -> String {
    match tag {
        Tag::F32 => format!("bitcast<f32>(state[{at}])"),
        Tag::I32 => format!("state[{at}]"),
        Tag::I64 => format!("vec2(state[{at}], state[{at} + 1u])"),
    }
}

/// Answers the statement writing `value` of `tag` into the words of the
/// state from `at`.
fn write_words(tag: Tag, at: &str, value: &str) -> String {
    match tag {
        Tag::F32 => format!("state[{at}] = bitcast<u32>({value});"),
        Tag::I32 => format!("state[{at}] = {value};"),
        Tag::I64 => {
            format!("state[{at}] = {value}.x; state[{at} + 1u] = {value}.y;")
        }
    }
}

/// Runs `module` once over `state` on the first graphics adapter the host
/// offers, and answers the state the run leaves.
fn launch(module: &str, state: &[u8]) -> Result<Vec<u8>> {
    let instance = Instance::default();
    let adapter =
        block_on(instance.request_adapter(&RequestAdapterOptions::default()));
    let adapter = adapter.map_err(|stop| {
        error!(
            Unsupported,
            "the host offers zero graphics adapters: {stop}"
        )
    })?;
    let device = DeviceDescriptor {
        required_limits: adapter.limits(),
        ..DeviceDescriptor::default()
    };
    let (device, queue) = block_on(adapter.request_device(&device))
        .map_err(|stop| error!(Unsupported, "the adapter stops at {stop}"))?;
    let scope = device.push_error_scope(ErrorFilter::Validation);
    let source = ShaderSource::Wgsl(module.into());
    let module = device.create_shader_module(ShaderModuleDescriptor {
        label: None,
        source,
    });
    let pipeline = device.create_compute_pipeline(&ComputePipelineDescriptor {
        label: None,
        layout: None,
        module: &module,
        entry_point: Some("polytime"),
        compilation_options: PipelineCompilationOptions::default(),
        cache: None,
    });
    let buffer = device.create_buffer_init(&BufferInitDescriptor {
        label: None,
        contents: state,
        usage: BufferUsages::STORAGE | BufferUsages::COPY_SRC,
    });
    let read = device.create_buffer(&BufferDescriptor {
        label: None,
        size: buffer.size(),
        usage: BufferUsages::MAP_READ | BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let entries = [BindGroupEntry {
        binding: 0,
        resource: buffer.as_entire_binding(),
    }];
    let group = device.create_bind_group(&BindGroupDescriptor {
        label: None,
        layout: &pipeline.get_bind_group_layout(0),
        entries: &entries,
    });
    let mut encoder =
        device.create_command_encoder(&CommandEncoderDescriptor::default());
    let mut pass =
        encoder.begin_compute_pass(&ComputePassDescriptor::default());
    pass.set_pipeline(&pipeline);
    pass.set_bind_group(0, &group, &[]);
    pass.dispatch_workgroups(1, 1, 1);
    drop(pass);
    encoder.copy_buffer_to_buffer(&buffer, 0, &read, 0, buffer.size());
    queue.submit([encoder.finish()]);
    if let Some(stop) = block_on(scope.pop()) {
        bail!(InvalidData, "the device stops the module at {stop}")
    }
    let mapped = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&mapped);
    read.map_async(MapMode::Read, .., move |answer| {
        done.store(answer.is_ok(), Ordering::Release);
    });
    device
        .poll(PollType::wait_indefinitely())
        .map_err(|stop| error!(Interrupted, "the device stops at {stop}"))?;
    if !mapped.load(Ordering::Acquire) {
        bail!(Interrupted, "the device answers zero bytes of the run")
    }
    Ok(read.get_mapped_range(..).to_vec())
}

/// Answers the bits of `value`.
fn bits(value: Value) -> u64 {
    match value {
        Value::I32(bits) | Value::F32(bits) => u64::from(bits),
        Value::I64(bits) | Value::F64(bits) => bits,
    }
}

/// Answers the value of `ty` the low bits of `bits` hold.
fn value(ty: Type, bits: u64) -> Value {
    match ty {
        Type::I32 => Value::I32(bits.low_half()),
        Type::I64 => Value::I64(bits),
        Type::F32 => Value::F32(bits.low_half()),
        Type::F64 => Value::F64(bits),
    }
}
