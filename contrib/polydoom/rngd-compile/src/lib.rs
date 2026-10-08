//! Polydoom RNGD compiler driver.
//!
//! `compile` turns one polyasm32 image (`polydoom_guest.poly`) into AArch64
//! PE programs, one per NPU-marked entry, plus the initial device linear
//! memory image.
//!
//! Pipeline:
//! 1. Entries come from function-header requests naming `Architecture::Npu`
//!    and from call-site requests, or from explicit symbol names; each maps to
//!    its short Rust path segment (`polydoom_frame`, ...).
//! 2. The container header `memory_bytes` becomes the device heap end: the
//!    linear block minus [`DEVICE_TOP_BYTES`], so the heap, the guest frames
//!    and the host area share one linear block.
//! 3. Records that need a host service (`CallIndirectHost`, ePipe, runtime
//!    work) become 28-byte AArch64 trap stubs through
//!    `aarch64_with_replacements`; a stub stores refusal code 0xD0 into guest
//!    R0 and the record number into guest R1 and returns the trapped status.
//! 4. Each entry record lowers with `Aarch64GuestStack::LinearMemory`
//!    (entries in parallel). The lowering's closure holds every callable the
//!    entry reaches and, once the entry calls indirectly, every callable the
//!    image takes the address of, so each entry's CallIndirect table names
//!    every pointer another entry stored.

use std::collections::BTreeSet;

use polyasm_format::{
    SectionKind,
    container::{Container, encode_container},
    executable::{
        self, Function, Image, Linkage, Opcode, Relocation,
        RelocationTarget,
    },
    ir::Architecture,
};
use polytime_core::portable::{container, link};
use polytime_machine_host::raw::{self, Aarch64Replacement};

pub use polytime_machine_host::raw::{Aarch64GuestStack, Aarch64Image};

/// Default PE-local text budget: 0xE0000 bytes below the task stack.
pub const DEFAULT_TEXT_BUDGET: usize = 0xE0000;
/// Default device linear block: the whole 4 GiB polyasm32 address space,
/// the same extent the CPU runtime lends.
pub const DEFAULT_LINEAR_MEMORY_BYTES: u64 = 1 << 32;
/// Linear bytes above the heap: the guest frames of every entry, then the
/// host area (call block, mailbox, arguments, and the WAD when it fits).
pub const DEVICE_TOP_BYTES: u64 = 16 << 20;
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
    /// entry.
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
    /// Device record number of the guest entry (the numbering `image.records`
    /// uses).
    pub record: u32,
    /// Lowered image; `entry_offset` enters the entry record.
    pub image: Aarch64Image,
}

#[derive(Clone, Debug)]
pub struct DeviceProgram {
    pub functions: Vec<DeviceFunction>,
    /// Initial linear memory image from offset 0 (linked static data).
    pub data: Vec<u8>,
    /// Device linear block size; every entry's frames and the host area sit
    /// below it.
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
    /// Heap end = container `memory_bytes` = linear block minus
    /// [`DEVICE_TOP_BYTES`] = bottom of the guest frame reserve.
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
        self.function(name).is_some_and(|function| {
            function.image.text.len() <= self.text_budget
        })
    }
}

/// Per-entry lowering facts.
#[derive(Clone, Debug, Default)]
pub struct EntryReport {
    pub name: String,
    pub symbol: String,
    /// Record number in the image.
    pub record: u32,
    pub marked: bool,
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
    matches!(
        opcode,
        Opcode::Call
            | Opcode::Call1
            | Opcode::Call2
            | Opcode::Call3
            | Opcode::Call4
            | polyasm_format::operator_rows!()
    )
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

/// One framed instruction with its wire offset.
struct Frame {
    wire: usize,
    opcode: Opcode,
    operands: Vec<u8>,
    requested_npu: bool,
}

fn frames(function: &Function) -> Vec<Frame> {
    let mut out = Vec::new();
    let mut wire = 0_usize;
    for instruction in function.instructions() {
        out.push(Frame {
            wire,
            opcode: instruction.opcode(),
            operands: instruction.operands().to_vec(),
            requested_npu: instruction.requested().architecture()
                == Some(Architecture::Npu),
        });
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

/// What the lowering report and the stub set read off each record.
struct Graph {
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
                _ if format!("{:?}", frame.opcode)
                    .starts_with("MemoryCopy") =>
                {
                    Some(3)
                }
                _ => None,
            };
            if let Some(slot) = slot {
                graph.counts[record][slot] += 1;
            }
            if host_opcode(frame.opcode) {
                let mut label = format!("{:?}", frame.opcode);
                for relocation in function.relocations() {
                    if relocation.target == RelocationTarget::Syscall
                        && relocation_operand(frame, relocation).is_some()
                    {
                        label = format!("{label}:{}", relocation.name);
                    }
                }
                graph.host_ops[record].push(label);
            }
            if frame.requested_npu && call_opcode(frame.opcode) {
                for relocation in function.relocations() {
                    if relocation.target == RelocationTarget::Function
                        && relocation_operand(frame, relocation).is_some()
                    {
                        graph.call_site_marked.insert(relocation.target_index);
                    }
                }
            }
        }
    }
    graph
}

/// AArch64 trap stub for one host-service record.
fn host_stub(record: u32) -> Vec<u8> {
    let words = [
        0xd280_0009 | ((HOST_STUB_REFUSAL as u32 & 0xffff) << 5), /* movz x9, #refusal */
        0xd280_000a | ((record & 0xffff) << 5), // movz x10, #record lo
        0xf2a0_000a | ((record >> 16) << 5),    // movk x10, #record hi, lsl 16
        0xf900_0269,                            // str x9, [x19]
        0xf900_066a,                            // str x10, [x19, #8]
        0xd280_0000 | ((STATUS_TRAPPED as u32) << 5), // movz x0, #trapped
        0xd65f_03c0,                            // ret
    ];
    words
        .iter()
        .flat_map(|word: &u32| word.to_le_bytes())
        .collect()
}

/// Entry selection result.
struct Entry {
    name: String,
    record: u32,
    marked: bool,
}

fn matches_name(function: &Function, name: &str) -> bool {
    function.is_defined()
        && (function.name() == name || short_name(function.name()) == name)
}

fn select_entries(
    image: &Image,
    graph: &Graph,
    wanted: &[String],
) -> Result<Vec<Entry>, String> {
    let functions = image.functions();
    let marked = |record: usize| {
        functions[record].requested().architecture() == Some(Architecture::Npu)
            || graph.call_site_marked.contains(&(record as u32))
    };
    let mut entries = Vec::new();
    if wanted.is_empty() {
        for (record, function) in functions.iter().enumerate() {
            if function.is_defined() && marked(record) {
                entries.push(Entry {
                    name: short_name(function.name()),
                    record: record as u32,
                    marked: true,
                });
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
        let record = *candidates.first().ok_or_else(|| {
            format!("symbol {name} must name a defined function")
        })?;
        entries.push(Entry {
            name: short_name(functions[record].name()),
            record: record as u32,
            marked: marked(record),
        });
    }
    Ok(entries)
}

fn executable_image(
    section: &polyasm_format::Section,
) -> Result<Image, String> {
    executable::decode(section)
        .map_err(|error| format!("executable section: {error:?}"))
}

/// Compiles every selected entry of one polyasm32 image for an RNGD PE.
pub fn compile(
    poly_bytes: &[u8],
    options: &CompileOptions,
) -> Result<DeviceProgram, String> {
    let opened = container::decode(poly_bytes)
        .map_err(|error| format!("container: {error:?}"))?;
    let section_index = opened
        .sections
        .iter()
        .position(|section| {
            section.standardized_kind() == SectionKind::PolytimeExecutable
        })
        .ok_or("container needs an executable section")?;
    let image = executable_image(&opened.sections[section_index])?;
    let graph = graph(&image);
    let entries = select_entries(&image, &graph, &options.entries)?;

    // Host-service records become trap stubs.
    let stub_records: Vec<u32> = (0..image.functions().len())
        .filter(|&record| !graph.host_ops[record].is_empty())
        .map(|record| record as u32)
        .collect();
    let stub_text: Vec<(u32, Vec<u8>)> = stub_records
        .iter()
        .map(|&record| (record, host_stub(record)))
        .collect();

    // Memory layout: heap below `heap_end`, guest frames above it, host area
    // on top. The container states the heap end, and the lowering links the
    // data image and every body against it.
    let linear = options.linear_memory_bytes;
    if linear > u64::from(u32::MAX) + 1 || linear < (64 << 20) {
        return Err(format!(
            "linear memory {linear} lies outside 64 MiB..=4 GiB"
        ));
    }
    let heap_end = linear - DEVICE_TOP_BYTES;

    // Every section of the image stays, the work lifecycle table among
    // them; the header changes its memory length alone.
    let mut header = opened.header;
    header.memory_bytes = heap_end;
    let container_bytes = encode_container(Container {
        domain: &[],
        header,
        sections: &opened.sections,
    })
    .map_err(|error| format!("container encode: {error:?}"))?;
    let reopened = container::decode(&container_bytes)
        .map_err(|error| format!("rewritten container: {error:?}"))?;
    let linked = link::link(link::Linkable {
        sections: &reopened.sections,
        header: reopened.header,
        heap_end: Some(reopened.header.memory_bytes),
    })
    .map_err(|error| format!("link: {error:?}"))?;
    let linked_data = linked.data.clone();
    let linked_functions: Vec<(u32, u32)> = linked
        .functions
        .iter()
        .map(|function| (function.record, function.start))
        .collect();
    let linked_placements: Vec<_> = linked
        .data_placements
        .iter()
        .map(|placement| {
            (
                placement.record.ordinal,
                placement.start.address,
                placement.end.address,
            )
        })
        .collect();
    let replacements: Vec<Aarch64Replacement<'_>> = stub_text
        .iter()
        .map(|(record, text)| Aarch64Replacement {
            record: *record,
            text,
            alignment: 4,
            native_stack_bytes: Some(0),
        })
        .collect();
    // Entries lower in parallel; each owns its closure and text.
    let outcomes: Vec<Result<Aarch64Image, String>> =
        std::thread::scope(|scope| {
            let workers: Vec<_> = entries
                .iter()
                .map(|entry| {
                    let container_bytes = &container_bytes;
                    let replacements = &replacements;
                    let record = entry.record;
                    scope.spawn(move || {
                        raw::aarch64_with_replacements(
                            container_bytes,
                            record,
                            replacements,
                            Aarch64GuestStack::LinearMemory,
                        )
                        .map_err(|error| format!("{error:?}"))
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| {
                    worker.join().unwrap_or_else(|_| {
                        Err("lowering thread panicked".into())
                    })
                })
                .collect()
        });
    let mut lowered = Vec::with_capacity(entries.len());
    for (entry, outcome) in entries.iter().zip(outcomes) {
        lowered.push(outcome.map_err(|message| {
            format!("entry {} (record {}): {message}", entry.name, entry.record)
        })?);
    }

    let guest_stack_top = lowered
        .iter()
        .map(|native| native.guest_stack_top)
        .max()
        .unwrap_or(heap_end);
    if guest_stack_top > linear {
        return Err(format!(
            "guest frames reach {guest_stack_top:#x} past the linear block {linear:#x}"
        ));
    }
    let host_area = (guest_stack_top.next_multiple_of(1 << 16), linear);
    let heap_base = image
        .data()
        .iter()
        .position(|data| data.name == "polyasm::heap-base")
        .and_then(|ordinal| {
            linked_placements
                .iter()
                .find(|(record, _, _)| *record as usize == ordinal)
        })
        .map(|(_, start, _)| u64::from(*start))
        .unwrap_or(linked_data.len() as u64);

    let mut symbols = Vec::new();
    let mut functions = Vec::new();
    let mut report = Vec::new();
    for (entry, native) in entries.iter().zip(lowered) {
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
            marked: entry.marked,
            lowered_records: native.records.len(),
            text_bytes: native.text.len(),
            data_bytes: native.data.len(),
            register_file_bytes: native.register_file_bytes,
            native_stack_bytes: native.native_stack_bytes,
            guest_stack_top: native.guest_stack_top,
            guest_frame_reserve: native
                .guest_stack_top
                .saturating_sub(heap_end),
            indirect_entries: native.indirect_entries.len(),
            indirect_index_offset: native.indirect_index_offset,
            fits_text_budget: native.text.len() <= options.text_budget,
            ..EntryReport::default()
        };
        for &(record, _) in &native.records {
            let Some(slot) = usize::try_from(record)
                .ok()
                .filter(|slot| *slot < image.functions().len())
            else {
                continue;
            };
            if stub_records.contains(&record) {
                item.host_stubs.push((
                    record,
                    image.functions()[slot].name().to_string(),
                    graph.host_ops[slot].clone(),
                ));
                continue;
            }
            item.lowered_code_bytes +=
                u64::from(image.functions()[slot].code_size());
            let [indirect, traps, tables, copies] = graph.counts[slot];
            item.call_indirect_sites += indirect;
            item.trap_sites += traps;
            item.br_table_sites += tables;
            item.memory_copy_sites += copies;
        }
        report.push(item);
        functions.push(DeviceFunction {
            name: entry.name.clone(),
            record: entry.record,
            image: native,
        });
    }
    for (ordinal, data) in image.data().iter().enumerate() {
        let wanted = data.name.starts_with("polyasm::heap")
            || data.name.contains("polydoom_guest")
            || data.name.contains("MAILBOX");
        if !wanted {
            continue;
        }
        if let Some((_, start, _)) = linked_placements
            .iter()
            .find(|(record, _, _)| *record as usize == ordinal)
        {
            symbols.push((
                short_name(&data.name),
                ordinal as u32,
                u64::from(*start),
            ));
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
