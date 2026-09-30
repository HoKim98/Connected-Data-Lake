//! Polydoom RNGD compiler driver.
//!
//! `compile` turns one polyasm32 image (`polydoom_guest.poly`) into AArch64
//! PE programs, one per NPU-marked entry, plus the initial device linear
//! memory image. The container rewrite and the lowering call sequence start
//! from the rngd-measure design study host
//! (`/mnt/build/polydoom/scratch/rngd_design/host/src/main.rs`).
//!
//! Pipeline:
//! 1. The executable section is decoded (contract header or 29-byte compiler
//!    header) and re-encoded with the contract header the lowering reader
//!    accepts (F2).
//! 2. Entries come from function-header requests naming `Architecture::Npu`
//!    and from call-site requests (F1), or from explicit symbol names; each
//!    maps to its short Rust path segment (`polydoom_frame`, ...).
//! 3. The container header `memory_bytes` becomes the device heap end, so
//!    heap, guest frames and the host area share one linear block (F4).
//! 4. Every entry gets a synthetic root record: `Call entry`, then one
//!    `Xpcadd r16, f` per function whose address sits in static data the
//!    entry closure reaches (vtables, fn tables, `core::fmt` vtables), then
//!    `Ret`. The lowering walk follows `Xpcadd` targets, so every
//!    data-referenced callable lands in the closure and in the CallIndirect
//!    dispatch table (F3).
//! 5. Records that need a host service (`CallIndirectHost`, ePipe, runtime
//!    work) become 28-byte AArch64 trap stubs through
//!    `aarch64_with_replacements`; a stub stores refusal code 0xD0 into guest
//!    R0 and the record number into guest R1 and returns the trapped status.
//! 6. Each root lowers with `Aarch64GuestStack::LinearMemory` (entries in
//!    parallel), then `compact::compact` shrinks the text by about a quarter.

use std::collections::BTreeSet;

pub mod compact;

use polyasm_format::{
    SectionKind,
    container::{Container, encode_container},
    executable::{
        self, DefinedFunction, Function, Image, InstructionRecord, InstructionStream, Linkage,
        Opcode, OperandSite, Relocation, RelocationTarget,
    },
    ir::{Architecture, Request},
};
use polytime_core::portable::{container, link};
pub use polytime_machine_host::raw::{Aarch64GuestStack, Aarch64Image};
use polytime_machine_host::raw::{self, Aarch64Replacement};

/// Default PE-local text budget: 0xE0000 bytes below the task stack.
pub const DEFAULT_TEXT_BUDGET: usize = 0xE0000;
/// Default device linear block: the whole 4 GiB polyasm32 address space,
/// the same extent the CPU runtime lends.
pub const DEFAULT_LINEAR_MEMORY_BYTES: u64 = 1 << 32;
/// Guest register the synthetic root writes function addresses into.
pub const ROOT_SCRATCH_REGISTER: u8 = 16;
/// Refusal code a host-service stub stores into guest R0.
pub const HOST_STUB_REFUSAL: u64 = 0xD0;
/// Native status every lowered entry returns after a trap.
pub const STATUS_TRAPPED: u64 = 1;

#[derive(Clone, Debug)]
pub struct CompileOptions {
    pub linear_memory_bytes: u64,
    /// PE-local text budget per entry; default 0xE0000.
    pub text_budget: usize,
    /// Explicit symbol names (short or full); empty selects every NPU-marked
    /// entry. `@name` adds a creator whose address-taken functions join every
    /// root; `+name` / `+*fragment` adds indirect-call targets to every root.
    pub entries: Vec<String>,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            linear_memory_bytes: DEFAULT_LINEAR_MEMORY_BYTES,
            text_budget: DEFAULT_TEXT_BUDGET,
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DeviceFunction {
    /// Short symbol name (`polydoom_frame`).
    pub name: String,
    /// Device record number of the guest entry (the numbering `image.records` uses).
    pub record: u32,
    /// Lowered image; `entry_offset` enters the synthetic root, which calls the entry.
    pub image: Aarch64Image,
}

#[derive(Clone, Debug)]
pub struct DeviceProgram {
    pub functions: Vec<DeviceFunction>,
    /// Initial linear memory image from offset 0 (linked static data).
    pub data: Vec<u8>,
    /// Device linear block size; every entry's frames and the host area sit below it.
    pub linear_memory_bytes: u64,
    /// Highest guest stack top over all entries (R30 at entry).
    pub guest_stack_top: u64,
    /// (short name, record, guest address): entry functions carry their
    /// function record and linked guest PC; `polyasm::heap-base`,
    /// `polyasm::heap-end` and polydoom statics carry their data ordinal and
    /// linked address.
    pub symbols: Vec<(String, u32, u64)>,
    /// First heap byte (allocator start).
    pub heap_base: u64,
    /// Heap end = container `memory_bytes` = bottom of the guest frame reserve.
    pub heap_end: u64,
    /// Free linear range for backend placements (mailbox, args, WAD).
    pub host_area: (u64, u64),
    pub text_budget: usize,
    pub report: Vec<EntryReport>,
}

impl DeviceProgram {
    /// Returns the lowered entry with this short name.
    pub fn function(&self, name: &str) -> Option<&DeviceFunction> {
        self.functions.iter().find(|function| function.name == name)
    }

    /// Answers whether the named entry's text fits the PE-local budget.
    pub fn fits(&self, name: &str) -> bool {
        self.function(name).is_some_and(|function| function.image.text.len() <= self.text_budget)
    }
}

/// Per-entry lowering facts.
#[derive(Clone, Debug, Default)]
pub struct EntryReport {
    pub name: String,
    pub symbol: String,
    /// Device record number (defined records first, imports last).
    pub record: u32,
    /// Record number in the input image.
    pub original_record: u32,
    pub root_record: u32,
    pub marked: bool,
    /// Functions whose address the root takes because reachable static data holds it.
    pub data_referenced_functions: usize,
    pub lowered_records: usize,
    pub lowered_code_bytes: u64,
    pub text_bytes: usize,
    pub data_bytes: usize,
    pub register_file_bytes: usize,
    pub native_stack_bytes: Option<usize>,
    pub guest_stack_top: u64,
    pub guest_frame_reserve: u64,
    pub indirect_entries: usize,
    pub indirect_index_offset: usize,
    pub call_indirect_sites: usize,
    pub trap_sites: usize,
    pub br_table_sites: usize,
    pub memory_copy_sites: usize,
    /// Host-service records reached by the entry, lowered as trap stubs:
    /// (record, symbol, host operations).
    pub host_stubs: Vec<(u32, String, Vec<String>)>,
    pub fits_text_budget: bool,
    pub lowering_rounds: usize,
    /// Text size straight out of the lowering, before compaction.
    pub lowered_text_bytes: usize,
    /// Bytes compaction removed.
    pub compacted_bytes: usize,
}

/// Host-service opcodes; each needs the CPU host.
fn host_opcode(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::CallIndirectHost
            | Opcode::EpipeRunHost
            | Opcode::RuntimeWorkRead
            | Opcode::RuntimeWorkAbort
            | Opcode::RuntimeWorkWake
            | Opcode::RuntimeWorkWakeCurrent
    )
}

fn call_opcode(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::Call | Opcode::Call1 | Opcode::Call2 | Opcode::Call3 | Opcode::Call4)
}

/// Short symbol: the last identifier of a Rust v0 path, or the name itself.
pub fn short_name(name: &str) -> String {
    if !name.starts_with("_R") {
        return name.to_string();
    }
    let bytes = name.as_bytes();
    let mut best: Option<&str> = None;
    for start in (1..bytes.len()).rev() {
        let ident = &name[start..];
        let mut digits_start = start;
        while digits_start > 0 && bytes[digits_start - 1].is_ascii_digit() {
            digits_start -= 1;
        }
        if digits_start == start {
            continue;
        }
        if let Ok(length) = name[digits_start..start].parse::<usize>() {
            if length == ident.len() && !ident.is_empty() {
                best = Some(ident.strip_prefix('_').unwrap_or(ident));
                break;
            }
        }
        let _ = ident;
    }
    best.map(str::to_string).unwrap_or_else(|| name.to_string())
}

/// One framed instruction with its virtual PC and wire offset.
struct Frame {
    pc: u32,
    wire: usize,
    opcode: Opcode,
    advance: u16,
    operand_offset: u16,
    operands: Vec<u8>,
    requested_npu: bool,
    requested: Option<Request>,
}

fn frames(function: &Function) -> Vec<Frame> {
    let mut out = Vec::new();
    let mut pc = 0_u32;
    let mut wire = 0_usize;
    for instruction in function.instructions() {
        out.push(Frame {
            pc,
            wire,
            opcode: instruction.opcode(),
            advance: instruction.advance(),
            operand_offset: instruction.operand_offset(),
            operands: instruction.operands().to_vec(),
            requested_npu: instruction.requested().architecture() == Some(Architecture::Npu),
            requested: (!instruction.requested().is_none()).then(|| instruction.requested()),
        });
        pc = pc.wrapping_add(u32::from(instruction.advance()));
        wire += 10 + instruction.operands().len();
    }
    out
}

/// Operand byte a relocation writes, relative to the frame's operand start.
fn relocation_operand(frame: &Frame, relocation: &Relocation) -> Option<usize> {
    let start = frame.wire + 10;
    let at = relocation.offset as usize;
    (at >= start && at < start + frame.operands.len()).then(|| at - start)
}

#[derive(Clone)]
struct Template {
    record: InstructionRecord,
    operand: usize,
    relocation: Relocation,
}

struct Templates {
    call: Template,
    xpcadd: Template,
    ret: InstructionRecord,
}

fn templates(image: &Image) -> Result<Templates, String> {
    let mut call = None;
    let mut xpcadd = None;
    let mut ret = None;
    for function in image.functions() {
        if call.is_some() && xpcadd.is_some() && ret.is_some() {
            break;
        }
        let framed = frames(function);
        for frame in &framed {
            let record = InstructionRecord {
                advance: frame.advance,
                opcode: frame.opcode,
                operand_offset: frame.operand_offset,
                operands: frame.operands.clone(),
            };
            if frame.opcode == Opcode::Ret && ret.is_none() {
                ret = Some(record);
                continue;
            }
            let wanted = match frame.opcode {
                Opcode::Call if call.is_none() => &mut call,
                Opcode::Xpcadd if xpcadd.is_none() => &mut xpcadd,
                _ => continue,
            };
            for relocation in function.relocations() {
                if relocation.target != RelocationTarget::Function || relocation.target_offset != 0 {
                    continue;
                }
                if let Some(operand) = relocation_operand(frame, relocation) {
                    *wanted = Some(Template { record: record.clone(), operand, relocation: relocation.clone() });
                    break;
                }
            }
        }
    }
    Ok(Templates {
        call: call.ok_or("image needs one plain Call with a function relocation as a template")?,
        xpcadd: xpcadd.ok_or("image needs one Xpcadd with a function relocation as a template")?,
        ret: ret.ok_or("image needs one Ret as a template")?,
    })
}

/// Static reference graph of the executable image.
struct Graph {
    /// Function -> functions it names in code (calls and Xpcadd).
    code_functions: Vec<Vec<u32>>,
    /// Function -> functions whose address its code takes (non-call relocations).
    code_addressed: Vec<Vec<u32>>,
    /// Function -> data records it names in code.
    code_data: Vec<Vec<u32>>,
    /// Data -> functions its bytes hold.
    data_functions: Vec<Vec<u32>>,
    /// Data -> data records its bytes hold.
    data_data: Vec<Vec<u32>>,
    /// Function -> host operations it performs.
    host_ops: Vec<Vec<String>>,
    /// Function -> (opcode histogram of interest).
    counts: Vec<[usize; 4]>,
    /// Callees carrying a call-site Npu request.
    call_site_marked: BTreeSet<u32>,
}

fn graph(image: &Image) -> Graph {
    let functions = image.functions();
    let mut graph = Graph {
        code_functions: vec![Vec::new(); functions.len()],
        code_addressed: vec![Vec::new(); functions.len()],
        code_data: vec![Vec::new(); functions.len()],
        data_functions: vec![Vec::new(); image.data().len()],
        data_data: vec![Vec::new(); image.data().len()],
        host_ops: vec![Vec::new(); functions.len()],
        counts: vec![[0; 4]; functions.len()],
        call_site_marked: BTreeSet::new(),
    };
    for (record, function) in functions.iter().enumerate() {
        let framed = frames(function);
        for frame in &framed {
            let slot = match frame.opcode {
                Opcode::CallIndirect => Some(0),
                Opcode::Trap => Some(1),
                Opcode::BrTable32 => Some(2),
                _ if format!("{:?}", frame.opcode).starts_with("MemoryCopy") => Some(3),
                _ => None,
            };
            if let Some(slot) = slot {
                graph.counts[record][slot] += 1;
            }
            if host_opcode(frame.opcode) {
                let mut label = format!("{:?}", frame.opcode);
                for relocation in function.relocations() {
                    if relocation.target == RelocationTarget::Syscall && relocation_operand(frame, relocation).is_some() {
                        label = format!("{label}:{}", relocation.name);
                    }
                }
                graph.host_ops[record].push(label);
            }
            if frame.requested_npu && call_opcode(frame.opcode) {
                for relocation in function.relocations() {
                    if relocation.target == RelocationTarget::Function && relocation_operand(frame, relocation).is_some() {
                        graph.call_site_marked.insert(relocation.target_index);
                    }
                }
            }
        }
        for relocation in function.relocations() {
            match relocation.target {
                RelocationTarget::Function => {
                    graph.code_functions[record].push(relocation.target_index);
                    let called = framed.iter().any(|frame| {
                        call_opcode(frame.opcode) && relocation_operand(frame, relocation).is_some()
                    });
                    if !called {
                        graph.code_addressed[record].push(relocation.target_index);
                    }
                }
                RelocationTarget::Data => graph.code_data[record].push(relocation.target_index),
                _ => {}
            }
        }
    }
    for (record, data) in image.data().iter().enumerate() {
        for relocation in &data.relocations {
            match relocation.target {
                RelocationTarget::Function | RelocationTarget::FunctionOffset => {
                    graph.data_functions[record].push(relocation.target_index)
                }
                RelocationTarget::Data => graph.data_data[record].push(relocation.target_index),
                _ => {}
            }
        }
    }
    graph
}

/// Functions reachable from `entry` through code and static data, stopping
/// at host-service records. Returns (reachable functions, address-taken
/// functions: named by reachable data or by a non-call code relocation).
fn reach(graph: &Graph, entry: u32) -> (BTreeSet<u32>, BTreeSet<u32>) {
    let (functions, data_named, code_named) = reach_split(graph, entry);
    (functions, data_named.union(&code_named).copied().collect())
}

/// `reach` with the address-taken set split into (data-named, code-named).
fn reach_split(graph: &Graph, entry: u32) -> (BTreeSet<u32>, BTreeSet<u32>, BTreeSet<u32>) {
    let mut code_named = BTreeSet::new();
    let mut functions = BTreeSet::new();
    let mut data = BTreeSet::new();
    let mut data_named = BTreeSet::new();
    let mut function_queue = vec![entry];
    let mut data_queue = Vec::new();
    while !function_queue.is_empty() || !data_queue.is_empty() {
        while let Some(function) = function_queue.pop() {
            if !functions.insert(function) {
                continue;
            }
            let Some(index) = usize::try_from(function).ok().filter(|index| *index < graph.host_ops.len()) else {
                continue;
            };
            if !graph.host_ops[index].is_empty() {
                continue;
            }
            function_queue.extend(graph.code_functions[index].iter().copied());
            code_named.extend(graph.code_addressed[index].iter().copied());
            data_queue.extend(graph.code_data[index].iter().copied());
        }
        while let Some(record) = data_queue.pop() {
            if !data.insert(record) {
                continue;
            }
            let Some(index) = usize::try_from(record).ok().filter(|index| *index < graph.data_data.len()) else {
                continue;
            };
            for &function in &graph.data_functions[index] {
                data_named.insert(function);
                function_queue.push(function);
            }
            data_queue.extend(graph.data_data[index].iter().copied());
        }
        function_queue.extend(code_named.iter().copied().filter(|record| !functions.contains(record)));
    }
    (functions, data_named, code_named)
}

fn root_function(
    image: &Image,
    templates: &Templates,
    ordinal: usize,
    entry: u32,
    extra: &[u32],
) -> Result<Function, String> {
    let functions = image.functions();
    let entry_function = &functions[entry as usize];
    let mut records = Vec::new();
    let mut targets = Vec::new();
    records.push(templates.call.record.clone());
    targets.push((0, templates.call.operand, entry, &templates.call.relocation));
    for &function in extra {
        let mut record = templates.xpcadd.record.clone();
        if templates.xpcadd.operand == 0 {
            return Err("Xpcadd template keeps its relocation at operand byte 0".into());
        }
        record.operands[0] = ROOT_SCRATCH_REGISTER;
        records.push(record);
        targets.push((records.len() - 1, templates.xpcadd.operand, function, &templates.xpcadd.relocation));
    }
    records.push(templates.ret.clone());
    let stream = InstructionStream::try_encoded(&records).map_err(|error| format!("root stream: {error:?}"))?;
    let mut pcs = Vec::with_capacity(records.len());
    let mut pc = 0_u32;
    for record in &records {
        pcs.push(pc);
        pc += u32::from(record.advance);
    }
    let mut relocations = Vec::new();
    for (instruction, operand, target, template) in targets {
        let offset = stream
            .operand_wire_offset(OperandSite { instruction, operand })
            .ok_or("root relocation offset")?;
        relocations.push(Relocation {
            addend: template.addend,
            kind: template.kind,
            name: functions[target as usize].name().to_string(),
            offset,
            place_offset: pcs[instruction] + u32::from(records[instruction].operand_offset) + operand as u32,
            target: RelocationTarget::Function,
            target_index: target,
            target_offset: 0,
        });
    }
    Ok(Function::defined(DefinedFunction {
        alignment: entry_function.alignment(),
        call_conv: entry_function.call_conv(),
        linkage: Linkage::Export,
        // Function names sort strictly ascending; `~a.` sorts after every
        // defined Rust symbol and before the `~~host_import.` names, but the
        // roots follow the imports in record order, which keeps body position
        // equal to record number for every record a root reaches.
        name: format!("~a.polydoom_rngd_root.{ordinal:02}.{}", short_name(entry_function.name())),
        params: entry_function.params().to_vec(),
        relocations,
        returns: entry_function.returns().to_vec(),
        stream,
    }))
}

/// AArch64 trap stub for one host-service record.
fn host_stub(record: u32) -> Vec<u8> {
    let words = [
        0xd280_0009 | ((HOST_STUB_REFUSAL as u32 & 0xffff) << 5), // movz x9, #refusal
        0xd280_000a | ((record & 0xffff) << 5),                   // movz x10, #record lo
        0xf2a0_000a | ((record >> 16) << 5),                      // movk x10, #record hi, lsl 16
        0xf900_0269,                                              // str x9, [x19]
        0xf900_066a,                                              // str x10, [x19, #8]
        0xd280_0000 | ((STATUS_TRAPPED as u32) << 5),             // movz x0, #trapped
        0xd65f_03c0,                                              // ret
    ];
    words.iter().flat_map(|word: &u32| word.to_le_bytes()).collect()
}

/// Entry selection result.
struct Entry {
    name: String,
    record: u32,
    marked: bool,
}

/// Resolved `CompileOptions::entries`.
struct Selection {
    entries: Vec<Entry>,
    /// `@name`: records whose address-taken functions join every root.
    creators: Vec<u32>,
    /// `+name` (short or full symbol) or `+*fragment` (symbol substring):
    /// records every root takes the address of.
    targets: Vec<u32>,
}

fn matches_name(function: &Function, name: &str) -> bool {
    function.is_defined() && (function.name() == name || short_name(function.name()) == name)
}

fn select(image: &Image, graph: &Graph, wanted: &[String]) -> Result<Selection, String> {
    let mut creators = Vec::new();
    let mut targets = Vec::new();
    let mut plain = Vec::new();
    for item in wanted {
        if let Some(name) = item.strip_prefix('@') {
            let before = creators.len();
            creators.extend(image.functions().iter().enumerate()
                .filter(|(_, function)| matches_name(function, name)).map(|(record, _)| record as u32));
            if creators.len() == before {
                return Err(format!("creator {name} must name a defined function"));
            }
        } else if let Some(name) = item.strip_prefix('+') {
            let before = targets.len();
            let fragment = name.strip_prefix('*');
            targets.extend(image.functions().iter().enumerate()
                .filter(|(_, function)| match fragment {
                    Some(fragment) => function.is_defined() && function.name().contains(fragment),
                    None => matches_name(function, name),
                })
                .map(|(record, _)| record as u32));
            if targets.len() == before {
                return Err(format!("target {name} must name a defined function"));
            }
        } else {
            plain.push(item.clone());
        }
    }
    let entries = select_entries(image, graph, &plain)?;
    Ok(Selection { entries, creators, targets })
}

fn select_entries(image: &Image, graph: &Graph, wanted: &[String]) -> Result<Vec<Entry>, String> {
    let functions = image.functions();
    let marked = |record: usize| {
        functions[record].requested().architecture() == Some(Architecture::Npu)
            || graph.call_site_marked.contains(&(record as u32))
    };
    let mut entries = Vec::new();
    if wanted.is_empty() {
        for (record, function) in functions.iter().enumerate() {
            if function.is_defined() && marked(record) {
                entries.push(Entry { name: short_name(function.name()), record: record as u32, marked: true });
            }
        }
        if entries.is_empty() {
            return Err("image carries zero NPU-marked callables; name entries explicitly".into());
        }
        return Ok(entries);
    }
    for name in wanted {
        let mut candidates: Vec<usize> = functions
            .iter()
            .enumerate()
            .filter(|(_, function)| matches_name(function, name))
            .map(|(record, _)| record)
            .collect();
        candidates.sort_by_key(|&record| {
            (
                !marked(record),
                functions[record].linkage() != Linkage::Export,
                !functions[record].name().contains("polydoom_guest"),
                functions[record].name().len(),
            )
        });
        let record = *candidates.first().ok_or_else(|| format!("symbol {name} must name a defined function"))?;
        entries.push(Entry { name: short_name(functions[record].name()), record: record as u32, marked: marked(record) });
    }
    Ok(entries)
}

/// Moves every host-operation import behind every defined function.
///
/// `polytime-backend-jit` `Bodies` holds defined functions only, and the raw
/// lowering reads `Bodies::at(Site { record, .. })` by body position, so a
/// record number equals its body position once every import sorts after the
/// defined records. Imports take names under `~~host_import.`, which sort
/// after every defined name, and every function relocation follows the new
/// numbering. Returns the new image and the old-to-new record map.
fn renumber(image: &Image) -> Result<(Image, Vec<u32>), String> {
    let functions = image.functions();
    let mut order: Vec<usize> = (0..functions.len()).filter(|&record| functions[record].is_defined()).collect();
    let imports: Vec<usize> = (0..functions.len()).filter(|&record| !functions[record].is_defined()).collect();
    order.extend(imports.iter().copied());
    let mut map = vec![0_u32; functions.len()];
    for (new, &old) in order.iter().enumerate() {
        map[old] = new as u32;
    }
    let names: Vec<String> = functions
        .iter()
        .map(|function| {
            if function.is_defined() {
                function.name().to_string()
            } else {
                format!("~~host_import.{}", function.name())
            }
        })
        .collect();
    let remap = |relocation: &Relocation| {
        let mut relocation = relocation.clone();
        if relocation.target == RelocationTarget::Function {
            if let Some(&new) = map.get(relocation.target_index as usize) {
                relocation.name = names[relocation.target_index as usize].clone();
                relocation.target_index = new;
            }
        }
        relocation
    };
    let mut out = Image::empty(image.entry().map(|entry| map[entry as usize]));
    for &old in &order {
        let function = &functions[old];
        let rebuilt = match function.syscall_id() {
            Some(syscall_id) => Function::syscall(executable::SyscallFunction {
                call_conv: function.call_conv(),
                name: names[old].clone(),
                params: function.params().to_vec(),
                returns: function.returns().to_vec(),
                syscall_id,
            }),
            None => {
                let framed = frames(function);
                let records: Vec<InstructionRecord> = framed
                    .iter()
                    .map(|frame| InstructionRecord {
                        advance: frame.advance,
                        opcode: frame.opcode,
                        operand_offset: frame.operand_offset,
                        operands: frame.operands.clone(),
                    })
                    .collect();
                let stream = InstructionStream::try_encoded(&records)
                    .map_err(|error| format!("re-encode record {old}: {error:?}"))?;
                let mut rebuilt = Function::defined(DefinedFunction {
                    alignment: function.alignment(),
                    call_conv: function.call_conv(),
                    linkage: function.linkage(),
                    name: names[old].clone(),
                    params: function.params().to_vec(),
                    relocations: function.relocations().iter().map(&remap).collect(),
                    returns: function.returns().to_vec(),
                    stream,
                });
                rebuilt.request(function.requested());
                if let Some(contract) = function.approximate_dot() {
                    rebuilt = rebuilt.with_approximate_dot(contract);
                }
                for frame in framed.iter().filter(|frame| frame.requested.is_some()) {
                    rebuilt.request_call_site(frame.pc, frame.requested.unwrap_or(Request::NONE));
                }
                rebuilt
            }
        };
        out.push_function(rebuilt);
    }
    for data in image.data() {
        let mut data = data.clone();
        data.relocations = data.relocations.iter().map(&remap).collect();
        out.push_data(data);
    }
    Ok((out, map))
}

fn executable_image(section: &polyasm_format::Section) -> Result<Image, String> {
    executable::decode(section)
        .or_else(|_| executable::decode_compiler_image(section))
        .map_err(|error| format!("executable section: {error:?}"))
}

fn callee_in_error(message: &str) -> Option<u32> {
    for marker in ["device callee ", "device callable "] {
        if let Some(rest) = message.split(marker).nth(1) {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(record) = digits.parse() {
                return Some(record);
            }
        }
    }
    None
}

/// Which address-taken functions every synthetic root takes the address of,
/// so they join each entry's closure and CallIndirect dispatch table.
///
/// A function pointer stored by one entry (boot builds `Box<dyn DoomPlatform>`,
/// the loop interface vtable with `run_tic`, colfunc pointers) and called by
/// another (frame) needs its target in the caller's table; `Union` covers
/// that, plus every `@creator` and `+target` named in `CompileOptions::entries`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DataFunctions {
    /// Address-taken functions (static data or non-call code relocations)
    /// that any selected entry or `@creator` reaches, for every root.
    #[default]
    Union,
    /// Each root takes only what its own entry reaches (smallest text;
    /// pointers built by another entry miss the table and trap).
    Reached,
    /// Each root takes what its own entry reaches plus the functions static
    /// data names inside any selected entry's or creator's reach (vtables and
    /// fn tables); addresses other entries take in code stay out.
    Vtables,
    /// Every function named anywhere in static data, host-service records excepted.
    All,
}

/// Compiler knobs beyond `CompileOptions`.
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    pub data_functions: DataFunctions,
    /// Drops redundant zero `movk` words after lowering (`compact::compact`).
    pub compact: bool,
}

impl Default for Tuning {
    fn default() -> Self {
        Self { data_functions: DataFunctions::Union, compact: true }
    }
}

/// Compiles every selected entry of one polyasm32 image for an RNGD PE.
pub fn compile(poly_bytes: &[u8], options: &CompileOptions) -> Result<DeviceProgram, String> {
    compile_with(poly_bytes, options, &Tuning::default())
}

/// `compile` with explicit tuning.
pub fn compile_with(
    poly_bytes: &[u8],
    options: &CompileOptions,
    tuning: &Tuning,
) -> Result<DeviceProgram, String> {
    let data_functions = tuning.data_functions;
    let opened = container::decode(poly_bytes).map_err(|error| format!("container: {error:?}"))?;
    let section_index = opened
        .sections
        .iter()
        .position(|section| section.standardized_kind() == SectionKind::PolytimeExecutable)
        .ok_or("container needs an executable section")?;
    let original = executable_image(&opened.sections[section_index])?;
    let (image, record_map) = renumber(&original)?;
    let graph = graph(&image);
    let Selection { entries, creators, targets } = select(&image, &graph, &options.entries)?;
    let templates = templates(&image)?;

    // Roots sit between the defined records and the imports.
    let defined_functions = image.functions().iter().take_while(|function| function.is_defined()).count() as u32;

    // Host-service records become trap stubs.
    let stub_records: Vec<u32> = (0..image.functions().len())
        .filter(|&record| !graph.host_ops[record].is_empty())
        .map(|record| record as u32)
        .collect();
    let stub_text: Vec<(u32, Vec<u8>)> = stub_records.iter().map(|&record| (record, host_stub(record))).collect();

    // Synthetic roots, one per entry.
    let shared: BTreeSet<u32> = match data_functions {
        DataFunctions::Union => entries
            .iter()
            .map(|entry| entry.record)
            .chain(creators.iter().copied())
            .flat_map(|record| reach(&graph, record).1)
            .collect(),
        DataFunctions::Reached => creators.iter().flat_map(|&record| reach(&graph, record).1).collect(),
        DataFunctions::Vtables => entries
            .iter()
            .map(|entry| entry.record)
            .chain(creators.iter().copied())
            .flat_map(|record| reach_split(&graph, record).1)
            .collect(),
        DataFunctions::All => graph.data_functions.iter().flatten().copied().collect(),
    };
    let usable = |record: &u32| *record < defined_functions;
    let extras_for = |entry: &Entry| -> Vec<u32> {
        let mut set: BTreeSet<u32> = shared.iter().copied().collect();
        if matches!(data_functions, DataFunctions::Reached | DataFunctions::Vtables) {
            set.extend(reach(&graph, entry.record).1);
        }
        set.extend(targets.iter().copied());
        set.remove(&entry.record);
        set.into_iter().filter(usable).collect()
    };
    let mut extras: Vec<Vec<u32>> = entries.iter().map(extras_for).collect();

    // Memory layout: heap below `heap_end`, guest frames above it, host area on top.
    //
    // The lowering decodes bodies through `Bodies::open`, which links with
    // `polytime_core::geometry::stack_base()` as the heap end, so every
    // `polyasm::heap-end` address in lowered code equals that value (4 GiB
    // minus the 8 MiB CPU stack and one page), whatever the container states.
    // The container `memory_bytes` takes the same value, so the lowering puts
    // the guest frames right above the heap the allocator believes it owns.
    let linear = options.linear_memory_bytes;
    if linear > u64::from(u32::MAX) + 1 || linear < (16 << 20) {
        return Err(format!("linear memory {linear} lies outside 16 MiB..=4 GiB"));
    }
    let heap_end = polytime_core::geometry::stack_base()
        .ok_or("the polyasm32 geometry names a stack base")?;

    let mut rounds_total = Vec::new();
    let mut lowered = Vec::new();
    let mut linked_data = Vec::new();
    let mut linked_functions = Vec::new();
    let mut linked_placements = Vec::new();
    for round in 0..8 {
        let mut working = Image::empty(image.entry());
        for function in &image.functions()[..defined_functions as usize] {
            working.push_function(function.clone());
        }
        for (ordinal, (entry, extra)) in entries.iter().zip(&extras).enumerate() {
            working.push_function(root_function(&image, &templates, ordinal, entry.record, extra)?);
        }
        for function in &image.functions()[defined_functions as usize..] {
            working.push_function(function.clone());
        }
        for data in image.data() {
            working.push_data(data.clone());
        }
        let section = executable::encode(&working).map_err(|error| format!("contract encode: {error:?}"))?;
        // The device container keeps the executable section only; the async
        // work lifecycle table names CPU-side records.
        let sections = vec![section];
        let mut header = opened.header;
        header.source_count = 0;
        header.memory_bytes = heap_end;
        header.function_count = working.functions().len() as u32;
        let container_bytes = encode_container(Container { domain: &[], header, sections: &sections })
            .map_err(|error| format!("container encode: {error:?}"))?;
        let reopened = container::decode(&container_bytes).map_err(|error| format!("rewritten container: {error:?}"))?;
        let linked = link::link(link::Linkable {
            sections: &reopened.sections,
            header: reopened.header,
            heap_end: Some(reopened.header.memory_bytes),
        })
        .map_err(|error| format!("link: {error:?}"))?;
        linked_data = linked.data.clone();
        linked_functions = linked.functions.iter().map(|function| (function.record, function.start)).collect::<Vec<_>>();
        linked_placements = linked
            .data_placements
            .iter()
            .map(|placement| (placement.record.ordinal, placement.start.address, placement.end.address))
            .collect::<Vec<_>>();
        let replacements: Vec<Aarch64Replacement<'_>> = stub_text
            .iter()
            .map(|(record, text)| Aarch64Replacement { record: *record, text, alignment: 4, native_stack_bytes: Some(0) })
            .collect();
        // Entries lower in parallel; each owns its closure and text.
        let outcomes: Vec<Result<Aarch64Image, String>> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..entries.len())
                .map(|index| {
                    let container_bytes = &container_bytes;
                    let replacements = &replacements;
                    scope.spawn(move || {
                        let root = defined_functions + index as u32;
                        raw::aarch64_with_replacements(container_bytes, root, replacements, Aarch64GuestStack::LinearMemory)
                            .map_err(|error| format!("{error:?}"))
                    })
                })
                .collect();
            workers.into_iter().map(|worker| worker.join().unwrap_or_else(|_| Err("lowering thread panicked".into()))).collect()
        });
        lowered.clear();
        rounds_total.clear();
        let mut retry = false;
        for (index, outcome) in outcomes.into_iter().enumerate() {
            match outcome {
                Ok(native) => lowered.push(native),
                Err(message) => match callee_in_error(&message) {
                    Some(callee) if !extras[index].contains(&callee) && round < 7 => {
                        extras[index].push(callee);
                        retry = true;
                    }
                    _ => {
                        return Err(format!("entry {} (record {}): {message}", entries[index].name, entries[index].record));
                    }
                },
            }
            rounds_total.push(round + 1);
        }
        if !retry {
            break;
        }
    }
    if lowered.len() != entries.len() {
        return Err("lowering stopped after 8 rounds".into());
    }

    let guest_stack_top = lowered.iter().map(|native| native.guest_stack_top).max().unwrap_or(heap_end);
    if guest_stack_top > linear {
        return Err(format!("guest frames reach {guest_stack_top:#x} past the linear block {linear:#x}"));
    }
    let host_area = (guest_stack_top.next_multiple_of(1 << 16), linear);
    let heap_base = image
        .data()
        .iter()
        .position(|data| data.name == "polyasm::heap-base")
        .and_then(|ordinal| linked_placements.iter().find(|(record, _, _)| *record as usize == ordinal))
        .map(|(_, start, _)| u64::from(*start))
        .unwrap_or(linked_data.len() as u64);

    let mut symbols = Vec::new();
    let mut functions = Vec::new();
    let mut report = Vec::new();
    for (index, (entry, mut native)) in entries.iter().zip(lowered).enumerate() {
        let lowered_text_bytes = native.text.len();
        let compacted_bytes = if tuning.compact { compact::compact(&mut native) } else { 0 };
        let address = linked_functions
            .iter()
            .find(|(record, _)| *record == entry.record)
            .map(|(_, start)| u64::from(*start))
            .unwrap_or(0);
        symbols.push((entry.name.clone(), entry.record, address));
        let mut item = EntryReport {
            name: entry.name.clone(),
            symbol: image.functions()[entry.record as usize].name().to_string(),
            record: entry.record,
            original_record: record_map.iter().position(|&new| new == entry.record).unwrap_or(0) as u32,
            root_record: defined_functions + index as u32,
            marked: entry.marked,
            data_referenced_functions: extras[index].len(),
            lowered_records: native.records.len(),
            text_bytes: native.text.len(),
            data_bytes: native.data.len(),
            register_file_bytes: native.register_file_bytes,
            native_stack_bytes: native.native_stack_bytes,
            guest_stack_top: native.guest_stack_top,
            guest_frame_reserve: native.guest_stack_top.saturating_sub(heap_end),
            indirect_entries: native.indirect_entries.len(),
            indirect_index_offset: native.indirect_index_offset,
            fits_text_budget: native.text.len() <= options.text_budget,
            lowering_rounds: rounds_total.get(index).copied().unwrap_or(1),
            lowered_text_bytes,
            compacted_bytes,
            ..EntryReport::default()
        };
        for &(record, _) in &native.records {
            let Some(slot) = usize::try_from(record).ok().filter(|slot| *slot < image.functions().len()) else {
                continue;
            };
            if stub_records.contains(&record) {
                item.host_stubs.push((record, image.functions()[slot].name().to_string(), graph.host_ops[slot].clone()));
                continue;
            }
            item.lowered_code_bytes += u64::from(image.functions()[slot].code_size());
            let [indirect, traps, tables, copies] = graph.counts[slot];
            item.call_indirect_sites += indirect;
            item.trap_sites += traps;
            item.br_table_sites += tables;
            item.memory_copy_sites += copies;
        }
        report.push(item);
        functions.push(DeviceFunction { name: entry.name.clone(), record: entry.record, image: native });
    }
    for (ordinal, data) in image.data().iter().enumerate() {
        let wanted = data.name.starts_with("polyasm::heap")
            || data.name.contains("polydoom_guest")
            || data.name.contains("MAILBOX");
        if !wanted {
            continue;
        }
        if let Some((_, start, _)) = linked_placements.iter().find(|(record, _, _)| *record as usize == ordinal) {
            symbols.push((short_name(&data.name), ordinal as u32, u64::from(*start)));
        }
    }
    Ok(DeviceProgram {
        functions,
        data: linked_data,
        linear_memory_bytes: linear,
        guest_stack_top,
        symbols,
        heap_base,
        heap_end,
        host_area,
        text_budget: options.text_budget,
        report,
    })
}
