//! Linear-class device program: the linear callees of one image lowered
//! into one AArch64 text over identity-mapped guest memory, and the resident
//! launcher that enters it.
//!
//! - [`compile`] relinks the image with the CPU lane's heap end, so data
//!   placements, linked function PCs and allocator bounds equal the CPU's,
//!   turns every host-service record into a trap stub, and lowers every root
//!   in one closure ([`raw::aarch64_entries`]): frames grow below the guest
//!   R30 the launcher stores, and every guest store marks its 64 KiB granule
//!   in the page log.
//! - [`launcher`] emits the one resident task program for the target's
//!   firmware cells: cache maintenance over the host uploads, register file
//!   and guest R30, the body call through the write-back alias, the call
//!   block, and the written-granule list the page log compacts into.
//! - [`LinearReference`] is the PolyASM interpreter over a copy of the guest
//!   linear block: the exact semantics a device run is held to, frames and
//!   every store in guest memory as the lowering keeps them.

use polyasm_format::{
    SectionKind,
    container::{Container, encode_container},
    executable::{self, Opcode},
};
use polytime_backend_interpret::{Calling, Capabilities, Environment, Guard, Prepared, Ranged, Reach, VectorFile,
    Vectors};
use polytime_core::portable::container;
use wasm_direct_core::error::{Error, ErrorKind};
use polytime_machine_host::raw::{self, Aarch64Replacement};
use crate::target::FirmwareTable;

use crate::compiler::isa::RngdAssembler;

pub use polytime_machine_host::raw::{PAGE_LOG_BYTES, PAGE_LOG_GRANULE_SHIFT};

/// Refusal code a host-service stub stores into guest R0.
pub const HOST_STUB_REFUSAL: u64 = 0xD0;
/// Native status a lowered body returns after a trap.
pub const STATUS_TRAPPED: u64 = 1;

/// Launch word slots (u64 index) of the [`launcher`].
pub mod word {
    /// Guest linear block VA (write-back alias): X1 of the entry.
    pub const LINEAR: usize = 0;
    /// Text VA (write-back alias); the entry stub sits at byte 0.
    pub const TEXT: usize = 1;
    /// Text offset of the record to enter: X2 of the entry.
    pub const RECORD: usize = 2;
    pub const REGISTER_FILE: usize = 3;
    pub const REGISTER_BYTES: usize = 4;
    pub const STACK_TOP: usize = 5;
    /// Page log VA: [`super::PAGE_LOG_BYTES`] bytes, 0xff where unwritten.
    pub const LOG: usize = 6;
    /// Written-granule list VA: one u32 granule index per written granule.
    pub const LIST: usize = 7;
    /// Call block VA: native status, R0, R1, written granule count.
    pub const CALL_BLOCK: usize = 8;
    pub const FLAGS: usize = 9;
    /// Upload list VA: (start VA, bytes) pairs the launcher discards from
    /// its caches before the body runs.
    pub const UPLOADS: usize = 10;
    pub const UPLOAD_COUNT: usize = 11;
    /// Guest R30 at entry: the caller's guest stack pointer.
    pub const STACK_POINTER: usize = 12;
    pub const ARGC: usize = 13;
    /// R0, R1, ... of the entry.
    pub const ARGS: usize = 14;
}

/// `ic iallu` on entry (a new text).
pub const FLAG_IC_IALLU: u64 = 1;
/// `dc ivac` over the upload list on entry.
pub const FLAG_DISCARD_UPLOADS: u64 = 2;
/// Skip the body.
pub const FLAG_SKIP_BODY: u64 = 4;
/// `dc civac` over every written granule after the body.
pub const FLAG_CLEAN_WRITTEN: u64 = 8;

/// Call block bytes the launcher writes: native status, R0, R1, granule
/// count.
pub const CALL_BLOCK_BYTES: usize = 32;

/// Words of [`launcher`] before its exit; the words at
/// [`LAUNCHER_CALLS`] call the cache-maintenance routine [`LAUNCHER_ROUTINE`].
const LAUNCHER_HEAD: [u32; 105] = [
    0xaa0003f3, 0x910003f4, 0xd51b441f, 0xf9402666, 0x36000086, 0xd508751f,
    0xd5033f9f, 0xd5033fdf, 0x360801e6, 0xf9402a67, 0xf9402e68, 0xb4000168,
    0xa8c10ce2, 0x8b030043, 0x927ae442, 0xeb03005f, 0x54000082, 0xd5087622,
    0x91010042, 0x17fffffc, 0xd1000508, 0x17fffff6, 0xd5033f9f, 0x37100a06,
    0xf9400e60, 0xf9401262, 0xaa0003e3, 0x8b020004, 0xeb04007f, 0x54000062,
    0xf800847f, 0x17fffffd, 0xf940366a, 0x9101c26b, 0xaa0003ec, 0xb40000aa,
    0xf840856d, 0xf800858d, 0xd100054a, 0x17fffffc, 0xf940326d, 0xf900780d,
    0xf9401a77, 0xf9401663, 0x927cec63, 0x9100007f, 0xf9400261, 0xf9400670,
    0xf9400a62, 0xa9bf03f3, 0xd63f0200, 0xa8c157f3, 0x9100029f, 0xf940226a,
    0xf94002ab, 0xf94006ac, 0xf9000140, 0xf900054b, 0xf900094c, 0xf9402666,
    0xf9401a67, 0xf9401e68, 0xf940026f, 0xd2800009, 0xd280000e, 0xd2a00031,
    0xeb1101df, 0x54000322, 0xf86e68e2, 0xb100045f, 0x54000280, 0x910021c4,
    0x386e68e5, 0x350001a5, 0xb829790e, 0x91000529, 0x52801fe5, 0x382e68e5,
    0x36180106, 0xd370bdc2, 0x8b0201e2, 0x91404043, 0xd50b7e22, 0x91010042,
    0xeb03005f, 0x54ffffa3, 0x910005ce, 0xeb0401df, 0x54fffe03, 0x17ffffe9,
    0x910021ce, 0x17ffffe7, 0xf9000d49, 0xd5033f9f, 0xaa0703e2, 0xaa1103e3,
    0x9400000d, 0xaa0803e2, 0xd37ef523, 0x9400000a, 0xaa0a03e2, 0xd2800803,
    0x94000007, 0x9100029f, 0xd2800000,
];

/// Indices in [`LAUNCHER_HEAD`] of the calls to [`LAUNCHER_ROUTINE`].
const LAUNCHER_CALLS: [usize; 3] = [96, 99, 102];

/// `dc civac` over `[x2, x2 + x3)` in 64-byte lines, then `dsb sy`.
const LAUNCHER_ROUTINE: [u32; 10] = [
    0xb4000103, 0x8b030043, 0x927ae442, 0xeb03005f, 0x54000082, 0xd50b7e22,
    0x91010042, 0x17fffffc, 0xd5033f9f, 0xd65f03c0,
];

/// The resident launcher, entered with X0 = launch words ([`word`]):
///
/// ```text
///   mov x19, x0; mov x20, sp; msr fpcr, xzr; ldr x6, [x19, #72]
///   flags bit0: ic iallu; dsb sy; isb
///   flags bit1: for (start, bytes) in uploads: dc ivac over the range; dsb sy
///   flags bit2: leave
///   clear the register file, copy argc args into R0.., store R30 = word 12
///   x23 = page log; sp = stack top & ~15; x1 = linear; x16 = text; x2 = record
///   stp x19, x0, [sp, #-16]!; blr x16; ldp x19, x21, [sp], #16; mov sp, x20
///   call block = (x0, R0, R1)
///   for granule in 0..65536 (8 log bytes per load while all read 0xff):
///     log byte 0 -> list[count++] = granule; log byte = 0xff;
///                   flags bit3: dc civac over the granule
///   call block[3] = count; dsb sy; dc civac over log, list, call block
///   leave: sp = x20; x0 = 0; tail-call through the firmware's yield cell
/// ```
///
/// The launcher for the firmware cells of `firmware`, as little-endian
/// bytes.
pub fn launcher(firmware: &FirmwareTable) -> Result<Vec<u8>, String> {
    let mut a = RngdAssembler::new();
    let routine = a.label();
    for (index, word) in LAUNCHER_HEAD.iter().enumerate() {
        if LAUNCHER_CALLS.contains(&index) {
            a.bl(routine)?;
        } else {
            a.emit_word(*word);
        }
    }
    a.branch_cell(firmware, crate::target::YIELD)?;
    a.bind(routine)?;
    for word in LAUNCHER_ROUTINE {
        a.emit_word(word);
    }
    a.finish()
}

/// One linear callee inside the program text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinearEntry {
    pub record: u32,
    /// Text offset the launcher hands the entry stub in X2.
    pub offset: u64,
}

/// The lowered linear callees of one image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinearProgram {
    pub text: Vec<u8>,
    pub entries: Vec<LinearEntry>,
    pub register_file_bytes: u64,
    /// Native stack the deepest root needs; 0 when a dynamic call chain
    /// leaves it open.
    pub native_stack_bytes: u64,
    /// Guest frame bytes every root claims below its entry R30 at most.
    pub frame_bytes: u64,
    /// Heap end the image links against: the CPU lane's stack base.
    pub heap_end: u64,
    /// Host-service records lowered as trap stubs.
    pub host_stubs: Vec<u32>,
    /// Records a native leaf body serves (`crate::compiler::native_scan`): each call
    /// reads and writes exactly the guest ranges its argument words name.
    pub leaves: Vec<u32>,
}

/// Host-service opcodes; each needs the CPU host.
fn host_opcode(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::CallIndirectHost | Opcode::EpipeRunHost | Opcode::RuntimeWorkRead
        | Opcode::RuntimeWorkAbort | Opcode::RuntimeWorkWake | Opcode::RuntimeWorkWakeCurrent)
}

/// AArch64 trap stub for one host-service record: R0 = refusal, R1 =
/// record, native status trapped.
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

/// Lowers `records` of one polyasm32 image for a PE over identity-mapped
/// guest memory whose heap ends at `heap_end`.
pub fn compile(poly_bytes: &[u8], records: &[u32], heap_end: u64) -> Result<LinearProgram, String> {
    let opened = container::decode(poly_bytes).map_err(|error| format!("container: {error:?}"))?;
    let section = opened.sections.iter()
        .find(|section| section.standardized_kind() == SectionKind::PolytimeExecutable)
        .ok_or("container needs an executable section")?;
    let image = executable::decode(section).map_err(|error| format!("executable section: {error:?}"))?;
    let host_stubs = image.functions().iter().enumerate()
        .filter(|(_, function)| function.instructions().any(|instruction| host_opcode(instruction.opcode())))
        .map(|(record, _)| record as u32)
        .filter(|record| !records.contains(record))
        .collect::<Vec<_>>();
    let stub_text = host_stubs.iter().map(|&record| (record, host_stub(record))).collect::<Vec<_>>();
    let leaves = crate::compiler::native_scan::linear_leaves(poly_bytes, records)?;
    let replacements = stub_text.iter().map(|(record, text)| Aarch64Replacement {
        record: *record, text, alignment: 4, native_stack_bytes: Some(0),
    }).chain(leaves.iter().map(|(record, task)| Aarch64Replacement {
        record: *record, text: &task.bytes, alignment: task.required_load_alignment as usize,
        native_stack_bytes: Some(crate::compiler::native_scan_vector::STACK_BYTES),
    })).collect::<Vec<_>>();
    let mut header = opened.header;
    header.memory_bytes = heap_end;
    let relinked = encode_container(Container { domain: &[], header, sections: &opened.sections })
        .map_err(|error| format!("container encode: {error:?}"))?;
    let lowered = raw::aarch64_entries(&relinked, records, &replacements, true)
        .map_err(|error| format!("linear lowering: {error:?}"))?;
    let entries = records.iter().map(|&record| lowered.records.iter()
        .find(|(held, _)| *held == record).map(|&(_, offset)| LinearEntry { record, offset: offset as u64 })
        .ok_or_else(|| format!("record {record} lies outside the linear lowering")))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(LinearProgram {
        text: lowered.text, entries,
        register_file_bytes: lowered.register_file_bytes as u64,
        native_stack_bytes: lowered.native_stack_bytes.unwrap_or(0) as u64,
        frame_bytes: lowered.guest_frame_bytes, heap_end, host_stubs,
        leaves: leaves.iter().map(|(record, _)| *record).collect(),
    })
}

const MAGIC: &[u8; 8] = b"PTLINLF1";

impl LinearProgram {
    /// Text offset of `record`'s entry.
    pub fn entry(&self, record: u32) -> Option<u64> {
        self.entries.iter().find(|entry| entry.record == record).map(|entry| entry.offset)
    }

    /// The cache form: magic, eight u64 fields, entry, stub and leaf tables,
    /// text.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for value in [self.register_file_bytes, self.native_stack_bytes, self.frame_bytes, self.heap_end,
            self.entries.len() as u64, self.host_stubs.len() as u64, self.leaves.len() as u64,
            self.text.len() as u64] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        for entry in &self.entries {
            out.extend_from_slice(&u64::from(entry.record).to_le_bytes());
            out.extend_from_slice(&entry.offset.to_le_bytes());
        }
        for &record in self.host_stubs.iter().chain(&self.leaves) {
            out.extend_from_slice(&u64::from(record).to_le_bytes());
        }
        out.extend_from_slice(&self.text);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let body = bytes.strip_prefix(MAGIC.as_slice()).ok_or("linear program magic")?;
        let mut at = 0_usize;
        let next = |at: &mut usize| -> Result<u64, String> {
            let word = body.get(*at..*at + 8).ok_or("linear program ends early")?;
            *at += 8;
            Ok(u64::from_le_bytes(word.try_into().map_err(|_| "linear program word")?))
        };
        let register_file_bytes = next(&mut at)?;
        let native_stack_bytes = next(&mut at)?;
        let frame_bytes = next(&mut at)?;
        let heap_end = next(&mut at)?;
        let (entries, stubs, leaves, text) = (next(&mut at)?, next(&mut at)?, next(&mut at)?, next(&mut at)?);
        let entries = (0..entries).map(|_| Ok(LinearEntry { record: next(&mut at)? as u32, offset: next(&mut at)? }))
            .collect::<Result<Vec<_>, String>>()?;
        let host_stubs = (0..stubs).map(|_| next(&mut at).map(|record| record as u32))
            .collect::<Result<Vec<_>, _>>()?;
        let leaves = (0..leaves).map(|_| next(&mut at).map(|record| record as u32))
            .collect::<Result<Vec<_>, _>>()?;
        let text = body.get(at..).filter(|rest| rest.len() as u64 == text).ok_or("linear program text")?.to_vec();
        Ok(Self { text, entries, register_file_bytes, native_stack_bytes, frame_bytes, heap_end, host_stubs, leaves })
    }
}

/// Steps one reference call may take.
const REFERENCE_STEPS: u64 = 1 << 40;

struct ReferenceSteps;

impl Guard for ReferenceSteps {
    fn name(&self) -> polyasm_format::plugin::Role { polyasm_format::plugin::Role::Fuel }
    fn admits_steps(&self, taken: u64) -> bool { taken < REFERENCE_STEPS }
}

/// The PolyASM interpreter over the image relinked as [`compile`] relinks
/// it.
pub struct LinearReference {
    prepared: Prepared,
}

// The prepared bodies are immutable after construction.
unsafe impl Send for LinearReference {}
unsafe impl Sync for LinearReference {}

/// Guest page bytes of a reference copy.
const REFERENCE_PAGE: u64 = 4096;

/// One reference call's end: R0, the guest pages its stores reached, and
/// the pages it copied from the host before its first access.
pub struct ReferenceCall {
    pub answer: u64,
    /// Sorted page indices (`offset / 4096`) the call wrote.
    pub pages: Vec<u64>,
    copied: Vec<u64>,
}

impl ReferenceCall {
    /// Whether the copy holds page `page`; every other page reads as the
    /// host's.
    pub fn copied(&self, page: u64) -> bool {
        self.copied.get((page / 64) as usize).is_some_and(|word| word >> (page % 64) & 1 == 1)
    }
}

/// The guest block of one reference call: each page comes from the host on
/// its first access.
struct Replica {
    memory: *mut u8,
    host: *const u8,
    bytes: u64,
    copied: Vec<u64>,
    registers: [u64; 64],
    floats: [u64; 64],
    vectors: Vec<u8>,
    pages: std::collections::BTreeSet<u64>,
    capabilities: Capabilities,
    failure: Option<String>,
}

impl Replica {
    /// Copies the host pages of `[at, at + len)` the copy lacks; `None`
    /// past the guest block.
    fn ensure(&mut self, at: u64, len: usize) -> Option<u64> {
        let end = at.checked_add(len as u64).filter(|&end| end <= self.bytes)?;
        for page in at / REFERENCE_PAGE..=(end.max(at + 1) - 1) / REFERENCE_PAGE {
            let (word, bit) = ((page / 64) as usize, page % 64);
            if self.copied[word] >> bit & 1 == 1 { continue; }
            let start = page * REFERENCE_PAGE;
            let length = (self.bytes - start).min(REFERENCE_PAGE) as usize;
            unsafe { core::ptr::copy_nonoverlapping(self.host.add(start as usize), self.memory.add(start as usize),
                length) };
            self.copied[word] |= 1 << bit;
        }
        Some(end)
    }
}

impl Environment for Replica {
    fn capabilities(&self) -> Capabilities { self.capabilities }

    fn linear(&mut self) -> &mut [u8] {
        self.ensure(0, self.bytes as usize);
        unsafe { core::slice::from_raw_parts_mut(self.memory, self.bytes as usize) }
    }

    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        let Ranged { at, len } = ranged;
        self.ensure(at, len)?;
        Some(unsafe { core::slice::from_raw_parts(self.memory.add(at as usize), len) })
    }

    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        let Ranged { at, len } = ranged;
        let end = self.ensure(at, len)?;
        self.pages.extend(at / REFERENCE_PAGE..=(end.max(at + 1) - 1) / REFERENCE_PAGE);
        Some(unsafe { core::slice::from_raw_parts_mut(self.memory.add(at as usize), len) })
    }

    fn registers(&mut self) -> &mut [u64] { &mut self.registers }

    fn floats(&mut self) -> Option<&mut [u64]> { Some(&mut self.floats) }

    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::try_whole_registers(VectorFile { file: &mut self.vectors, width: core::num::NonZeroUsize::new(16)? })
    }

    fn enter(&mut self, record: u32) -> polytime_backend_interpret::Result<u32> {
        self.failure = Some(format!("the reference call enters record {record} as a machine"));
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    fn call(&mut self, calling: Calling<'_>) -> polytime_backend_interpret::Result<usize> {
        self.failure = Some(format!("the reference call reaches host operation {}", calling.ordinal));
        Err(Error::from_kind(ErrorKind::Unsupported))
    }
}

impl LinearReference {
    /// Prepares the interpreter over `poly_bytes` linked with `heap_end`.
    pub fn new(poly_bytes: &[u8], heap_end: u64) -> Result<Self, String> {
        let image = polytime::Runtime::<(), (), (), ()>::default().image(poly_bytes, Some(heap_end))
            .map_err(|error| format!("PolyASM linked image: {error:?}"))?;
        let prepared = polytime_backend_interpret::InterpretBackend::default().prepare(image.program())
            .map_err(|error| format!("PolyASM interpreter: {error:?}"))?;
        Ok(Self { prepared })
    }

    /// Steps `record` with R0.. = `arguments` and R30 = `stack`, every
    /// other register zero, over a copy of the guest block `[host, host +
    /// bytes)` kept in `[memory, memory + bytes)`: each page comes from the
    /// host on its first access.
    ///
    /// # Safety
    /// Both blocks stay mapped for the call; `memory` is writable and
    /// unaliased, `host` stays unwritten.
    pub unsafe fn call(&self, record: u32, memory: *mut u8, host: *const u8, bytes: u64, arguments: &[u64],
        stack: u64) -> Result<ReferenceCall, String>
    {
        let mut capabilities = Capabilities::NATIVE;
        capabilities.windows.linear_bytes = bytes;
        capabilities.windows.stack_base = stack;
        capabilities.windows.stack_bytes = 0;
        capabilities.windows.read_only_bytes = 0;
        let mut replica = Replica {
            memory, host, bytes, copied: vec![0; bytes.div_ceil(REFERENCE_PAGE * 64) as usize],
            registers: [0; 64], floats: [0; 64], vectors: vec![0; 16 * 64],
            pages: std::collections::BTreeSet::new(), capabilities, failure: None,
        };
        for (slot, &value) in replica.registers.iter_mut().zip(arguments) { *slot = value; }
        let ran = self.prepared.perform_under(Reach::Entered(record), &mut replica, &ReferenceSteps);
        if let Some(failure) = replica.failure.take() { return Err(failure); }
        ran.map_err(|error| format!("reference call of record {record}: {error:?}"))?;
        Ok(ReferenceCall { answer: replica.registers[0], pages: replica.pages.into_iter().collect(),
            copied: replica.copied })
    }
}
