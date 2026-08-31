extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::ops::Range;

use cranelift_codegen::{
    Context as ClifContext, FinalizedRelocTarget,
    binemit::Reloc,
    control::ControlPlane,
    isa::{self, OwnedTargetIsa},
    settings::{self, Configurable},
};

use ::polytime_portable::{error::Result, portable::decode::Program};

use object::write::{
    Object, Relocation, StandardSection, Symbol, SymbolSection,
};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SymbolFlags,
    SymbolKind, SymbolScope,
};

use super::native::lower::Lowering;
use super::native::lower::{Shims, clobber_closure};
use super::native::{host_isa_extensions, read_only_enforceable, refused};

const R_X86_64_64: u32 = 1;
const R_X86_64_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;
const R_X86_64_GOTPCREL: u32 = 9;

pub struct AotObject {
    pub object: Vec<u8>,
    pub undefined: Vec<String>,
    pub defined: Vec<String>,
    pub compiled: usize,
    pub slots: usize,
    pub refused: Vec<(u32, u32)>,
}

fn object_isa() -> Result<OwnedTargetIsa> {
    let mut flags = settings::builder();
    for (name, value) in ::polyasm_format::CLIF_SHARED_SETTINGS {
        flags
            .set(name, value)
            .map_err(|_| refused(u32::MAX, u32::MAX))?;
    }
    flags
        .set("is_pic", "true")
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    let mut isa = isa::lookup_by_name("x86_64")
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    for name in host_isa_extensions() {
        isa.enable(name).map_err(|_| refused(u32::MAX, u32::MAX))?;
    }
    isa.finish(settings::Flags::new(flags))
        .map_err(|_| refused(u32::MAX, u32::MAX))
}

fn elf_relocation(kind: Reloc) -> Option<u32> {
    match kind {
        Reloc::Abs8 => Some(R_X86_64_64),
        Reloc::X86PCRel4 => Some(R_X86_64_PC32),
        Reloc::X86CallPCRel4 => Some(R_X86_64_PLT32),
        Reloc::X86CallPLTRel4 => Some(R_X86_64_PLT32),
        Reloc::X86GOTPCRel4 => Some(R_X86_64_GOTPCREL),
        _ => None,
    }
}

fn undefined_symbol(
    object: &mut Object<'_>,
    name: &str,
) -> object::write::SymbolId {
    if let Some(existing) = object.symbol_id(name.as_bytes()) {
        return existing;
    }
    object.add_symbol(Symbol {
        name: name.as_bytes().to_vec(),
        value: 0,
        size: 0,
        kind: SymbolKind::Unknown,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    })
}

#[derive(Copy, Clone, Debug)]
pub enum AotSymbol {
    Library(::cranelift_codegen::ir::LibCall),
    Record(u32),
    Syscall(::polyasm_format::syscall::Id),
}

#[derive(Copy, Clone, Debug)]
pub struct AotReloc {
    pub offset: u32,
    pub symbol: AotSymbol,
    pub kind: ::cranelift_codegen::binemit::Reloc,
    pub addend: i64,
}

pub(crate) fn compile_record_relocatable(
    program: &Program,
    record: u32,
    isa: &OwnedTargetIsa,
    shims: Shims,
) -> Result<(::alloc::vec::Vec<u8>, Vec<u32>, Vec<u32>, Vec<AotReloc>)> {
    let (body, called, addressed) =
        Lowering::new(program, record, shims)?.build(isa)?;
    let mut context = ClifContext::for_function(body);
    let mut control = ControlPlane::default();
    let (code, raw) = {
        let emitted = context
            .compile(&**isa, &mut control)
            .map_err(|_| refused(record, u32::MAX))?;
        let raw: Vec<(
            u32,
            ::cranelift_codegen::binemit::Reloc,
            i64,
            FinalizedRelocTarget,
        )> = emitted
            .buffer
            .relocs()
            .iter()
            .map(|reloc| {
                (reloc.offset, reloc.kind, reloc.addend, reloc.target.clone())
            })
            .collect();
        (emitted.code_buffer().to_vec(), raw)
    };
    let mut relocs = Vec::with_capacity(raw.len());
    {
        let names = context.func.params.user_named_funcs();
        for (offset, kind, addend, target) in raw {
            let symbol = match target {
                FinalizedRelocTarget::ExternalName(
                    ::cranelift_codegen::ir::ExternalName::User(reference),
                ) => {
                    let name = names
                        .get(reference)
                        .ok_or_else(|| refused(record, u32::MAX))?;
                    if name.namespace == 1 {
                        AotSymbol::Record(name.index)
                    } else {
                        AotSymbol::Syscall(
                            ::polyasm_format::syscall::Id::from_byte(
                                name.index as u8,
                            )
                            .ok_or_else(|| refused(record, u32::MAX))?,
                        )
                    }
                }
                FinalizedRelocTarget::ExternalName(
                    ::cranelift_codegen::ir::ExternalName::LibCall(call),
                ) => AotSymbol::Library(call),
                _ => return Err(refused(record, u32::MAX)),
            };
            relocs.push(AotReloc {
                offset,
                symbol,
                kind,
                addend,
            });
        }
    }
    Ok((code, called, addressed, relocs))
}

pub fn compile_object(
    program: &Program,
    read_only: &[Range<usize>],
    addressed: &[u32],
    entries: &[u32],
    exported: &[String],
    data: &[u8],
    pointers: &[(u32, u32)],
) -> Result<AotObject> {
    let isa = object_isa()?;
    let enforced = read_only_enforceable(read_only);
    let hull = if enforced {
        None
    } else {
        ::polytime_portable::portable::memory::read_only_hull(read_only)
    };
    let slots = program.record_count();
    if slots == 0 {
        return Err(refused(u32::MAX, u32::MAX));
    }

    let mut index = ::alloc::vec![0_u64; slots];
    for (slot, record) in program.records().enumerate() {
        let start = program
            .function_by_record(record)
            .ok_or_else(|| refused(record, u32::MAX))?
            .start;
        index[slot] = (u64::from(start) << 32) | slot as u64;
    }
    index.sort_unstable();

    let shims = Shims {
        aot: true,
        entry: false,
        host: 0,
        table: 0,
        metered: false,
        clobbers: ::alloc::sync::Arc::from(clobber_closure(program, addressed)),
    };

    let mut unlowered: Vec<(u32, u32)> = Vec::new();
    let mut bodies: Vec<Option<(Vec<u8>, Vec<AotReloc>)>> =
        ::alloc::vec![None; slots];
    let mut callees: Vec<Vec<u32>> = ::alloc::vec![Vec::new(); slots];
    let mut visited = ::alloc::vec![false; slots];
    let mut pending: Vec<u32> = Vec::new();
    for entry in entries {
        if let Some(record) = program.record_at(*entry) {
            pending.push(record);
        }
    }
    for (_, start) in pointers {
        if let Some(record) = program
            .record_at(*start)
            .or_else(|| program.record_entered_at(*start))
        {
            pending.push(record);
        }
    }
    for start in addressed {
        if let Some(record) = program
            .record_at(*start)
            .or_else(|| program.record_entered_at(*start))
        {
            pending.push(record);
        }
    }
    while let Some(next) = pending.pop() {
        let Some(slot) = program.record_slot(next) else {
            continue;
        };
        if visited[slot] {
            continue;
        }
        visited[slot] = true;
        let mut record_shims = shims.clone();
        record_shims.entry = entries
            .iter()
            .any(|start| program.record_at(*start) == Some(next));
        let (body, called, named, relocs) = match compile_record_relocatable(
            program, next, &isa, record_shims,
        ) {
            Ok(emitted) => emitted,
            Err(error) => {
                let opcode = program
                    .body_of(next)
                    .and_then(|(_, body)| {
                        body.iter()
                            .find(|held| held.pc == error.pc())
                            .map(|held| held.opcode as u32)
                    })
                    .unwrap_or(u32::MAX);
                let kind = error.kind() as u32;
                if !unlowered.iter().any(|(held, seen)| {
                    *held == opcode && *seen == kind
                }) {
                    unlowered.push((opcode, kind));
                }
                continue;
            }
        };
        for callee in &called {
            if let Some(callee) = program.record_slot(*callee)
                && !callees[slot].contains(&(callee as u32))
            {
                callees[slot].push(callee as u32);
            }
        }
        bodies[slot] = Some((body, relocs));
        pending.extend_from_slice(&called);
        pending.extend_from_slice(&named);
    }

    let mut complete: Vec<bool> =
        bodies.iter().map(|body| body.is_some()).collect();
    loop {
        let mut settled = true;
        for slot in 0..slots {
            if !complete[slot] {
                continue;
            }
            if callees[slot]
                .iter()
                .any(|callee| !complete[*callee as usize])
            {
                complete[slot] = false;
                settled = false;
            }
        }
        if settled {
            break;
        }
    }

    let mut object = Object::new(
        BinaryFormat::Elf,
        Architecture::X86_64,
        Endianness::Little,
    );
    let text = object.section_id(StandardSection::Text);

    let mut record_symbols = ::alloc::vec![None; slots];
    for slot in 0..slots {
        if !complete[slot] {
            continue;
        }
        let Some((body, _)) = bodies[slot].as_ref() else {
            continue;
        };
        let symbol = object.add_symbol(Symbol {
            name: format!(".guest.record.{slot}").into_bytes(),
            value: 0,
            size: body.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let offset = object.add_symbol_data(symbol, text, body, 32);
        record_symbols[slot] = Some((symbol, offset));
    }

    let rodata = object.section_id(StandardSection::ReadOnlyData);
    let count_symbol = object.add_symbol(Symbol {
        name: b".guest.record.count".to_vec(),
        value: 0,
        size: 8,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    object.add_symbol_data(
        count_symbol,
        rodata,
        &(slots as u64).to_le_bytes(),
        8,
    );
    let mut index_bytes = Vec::with_capacity(index.len() * 8);
    for packed in &index {
        index_bytes.extend_from_slice(&packed.to_le_bytes());
    }
    let index_symbol = object.add_symbol(Symbol {
        name: b".guest.record.index".to_vec(),
        value: 0,
        size: index_bytes.len() as u64,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    object.add_symbol_data(index_symbol, rodata, &index_bytes, 8);

    let table_section = object.section_id(StandardSection::ReadOnlyDataWithRel);
    let table_symbol = object.add_symbol(Symbol {
        name: b".guest.record.table".to_vec(),
        value: 0,
        size: (slots * 8) as u64,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    let table_offset = object.add_symbol_data(
        table_symbol,
        table_section,
        &::alloc::vec![0_u8; slots * 8],
        8,
    );
    for slot in 0..slots {
        let Some((symbol, _)) = record_symbols[slot] else {
            continue;
        };
        object
            .add_relocation(
                table_section,
                Relocation {
                    offset: table_offset + (slot * 8) as u64,
                    symbol,
                    addend: 0,
                    flags: RelocationFlags::Elf {
                        r_type: R_X86_64_64,
                    },
                },
            )
            .map_err(|_| refused(u32::MAX, u32::MAX))?;
    }

    let mut used: Vec<String> = Vec::new();
    let mut compiled = 0_usize;
    for slot in 0..slots {
        let (Some((_, relocs)), Some((_, offset))) =
            (bodies[slot].as_ref(), record_symbols[slot])
        else {
            continue;
        };
        compiled += 1;
        for reloc in relocs {
            let symbol = match reloc.symbol {
                AotSymbol::Record(slot) => record_symbols
                    .get(slot as usize)
                    .copied()
                    .flatten()
                    .ok_or_else(|| refused(u32::MAX, slot))?
                    .0,
                AotSymbol::Library(call) => {
                    let name = library_name(call)?;
                    if !used.iter().any(|held| held == name) {
                        used.push(String::from(name));
                    }
                    undefined_symbol(&mut object, name)
                }
                AotSymbol::Syscall(id) => {
                    let name = ::polyasm_format::syscall::by_id(id as u8)
                        .ok_or_else(|| refused(u32::MAX, u32::MAX))?
                        .name();
                    if !used.iter().any(|held| held == name) {
                        used.push(String::from(name));
                    }
                    undefined_symbol(&mut object, name)
                }
            };
            let r_type = elf_relocation(reloc.kind)
                .ok_or_else(|| refused(u32::MAX, u32::MAX))?;
            object
                .add_relocation(
                    text,
                    Relocation {
                        offset: offset + u64::from(reloc.offset),
                        symbol,
                        addend: reloc.addend,
                        flags: RelocationFlags::Elf { r_type },
                    },
                )
                .map_err(|_| refused(u32::MAX, u32::MAX))?;
        }
    }

    let guest = object.add_section(
        Vec::new(),
        b".guest".to_vec(),
        ::object::SectionKind::Data,
    );
    let guest_offset =
        object.section_mut(guest).append_data(data, 4096);
    for (site, start) in pointers {
        let slot = program
            .record_at(*start)
            .or_else(|| program.record_entered_at(*start))
            .and_then(|record| program.record_slot(record))
            .ok_or_else(|| refused(u32::MAX, *start))?;
        let (symbol, _) = record_symbols
            .get(slot)
            .copied()
            .flatten()
            .ok_or_else(|| refused(u32::MAX, *start))?;
        object
            .add_relocation(
                guest,
                Relocation {
                    offset: guest_offset + u64::from(*site),
                    symbol,
                    addend: 0,
                    flags: RelocationFlags::Elf { r_type: R_X86_64_64 },
                },
            )
            .map_err(|_| refused(u32::MAX, *site))?;
    }

    let mut defined = Vec::new();
    for (start, exported) in entries.iter().zip(exported) {
        let slot = program
            .record_at(*start)
            .and_then(|record| program.record_slot(record))
            .ok_or_else(|| refused(u32::MAX, *start))?;
        let (_, offset) = record_symbols
            .get(slot)
            .copied()
            .flatten()
            .ok_or_else(|| refused(u32::MAX, *start))?;
        object.add_symbol(Symbol {
            name: exported.clone().into_bytes(),
            value: offset,
            size: 0,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(text),
            flags: SymbolFlags::None,
        });
        defined.push(exported.clone());
    }

    let undefined = used;

    Ok(AotObject {
        object: object.write().map_err(|_| refused(u32::MAX, u32::MAX))?,
        undefined,
        defined,
        compiled,
        slots,
        refused: unlowered,
    })
}

fn library_name(
    call: ::cranelift_codegen::ir::LibCall,
) -> Result<&'static str> {
    use ::cranelift_codegen::ir::LibCall;

    Ok(match call {
        LibCall::CeilF32 => "ceilf",
        LibCall::CeilF64 => "ceil",
        LibCall::FloorF32 => "floorf",
        LibCall::FloorF64 => "floor",
        LibCall::Memcmp => "memcmp",
        LibCall::Memcpy => "memcpy",
        LibCall::Memmove => "memmove",
        LibCall::Memset => "memset",
        LibCall::NearestF32 => "nearbyintf",
        LibCall::NearestF64 => "nearbyint",
        LibCall::TruncF32 => "truncf",
        LibCall::TruncF64 => "trunc",
        _ => return Err(refused(u32::MAX, u32::MAX)),
    })
}
