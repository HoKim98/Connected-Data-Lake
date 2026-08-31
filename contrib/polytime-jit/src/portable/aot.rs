extern crate alloc;

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::ops::Range;

use cranelift_codegen::{
    binemit::Reloc,
    isa::{self, OwnedTargetIsa},
    settings::{self, Configurable},
};

use ::polytime_portable::{
    error::Result, limits::Limits, portable::decode::Program,
};

use object::write::{Object, Relocation, StandardSection, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SymbolFlags,
    SymbolKind, SymbolScope,
};

use super::native::lower::{
    AOT_RECORD_NAMESPACE, AOT_SYMBOLS, Shims, TRANSFER_SHIMS, clobber_closure,
};
use super::native::{
    AotReloc, compile_record_relocatable, host_isa_extensions,
    read_only_enforceable, refused,
};

const R_X86_64_64: u32 = 1;
const R_X86_64_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;
const R_X86_64_GOTPCREL: u32 = 9;

const ENTRY_KINDS: [&str; 5] = ["alloc", "start", "poll", "drop", "dealloc"];

pub struct AotObject {
    pub object: Vec<u8>,
    pub undefined: Vec<String>,
    pub defined: Vec<String>,
    pub compiled: usize,
    pub slots: usize,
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
        isa.enable(name)
            .map_err(|_| refused(u32::MAX, u32::MAX))?;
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

fn undefined_symbol(object: &mut Object<'_>, name: &str) -> object::write::SymbolId {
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

pub fn compile_object(
    program: &Program,
    read_only: &[Range<usize>],
    addressed: &[u32],
    entries: &[u32],
    limits: Limits,
    namespace: &str,
    name: &str,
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
        atomic: 0,
        host: 0,
        metered: limits.metered,
        readonly: 0,
        hull,
        exact: false,
        table: 0,
        index: 0,
        index_len: index.len() as u64,
        clobbers: ::alloc::sync::Arc::from(clobber_closure(
            program, addressed,
        )),
        transfer: [0; TRANSFER_SHIMS],
        aot: true,
    };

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
    for start in addressed {
        if let Some(record) = program.record_at(*start) {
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
        let Ok((body, called, named, relocs)) =
            compile_record_relocatable(program, next, &isa, shims.clone())
        else {
            continue;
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
            if callees[slot].iter().any(|callee| !complete[*callee as usize]) {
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
            name: format!("polytime_aot_record_{slot}").into_bytes(),
            value: 0,
            size: body.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Linkage,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let offset = object.add_symbol_data(symbol, text, body, 32);
        record_symbols[slot] = Some((symbol, offset));
    }

    let mut compiled = 0_usize;
    for slot in 0..slots {
        let (Some((_, relocs)), Some((_, offset))) =
            (bodies[slot].as_ref(), record_symbols[slot])
        else {
            continue;
        };
        compiled += 1;
        for reloc in relocs {
            let symbol = if reloc.namespace == AOT_RECORD_NAMESPACE {
                record_symbols
                    .get(reloc.symbol as usize)
                    .copied()
                    .flatten()
                    .ok_or_else(|| refused(u32::MAX, reloc.symbol))?
                    .0
            } else {
                let target = AOT_SYMBOLS
                    .get(reloc.symbol as usize)
                    .ok_or_else(|| refused(u32::MAX, u32::MAX))?;
                undefined_symbol(&mut object, target)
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

    let mut defined = Vec::new();
    for kind in ENTRY_KINDS {
        let bridge = format!("polytime_aot_bridge_{kind}");
        let target = undefined_symbol(&mut object, &bridge);
        let exported = format!("wasm-direct::guest::{namespace}::{name}::{kind}");
        let thunk = object.add_symbol(Symbol {
            name: exported.clone().into_bytes(),
            value: 0,
            size: 6,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let offset =
            object.add_symbol_data(thunk, text, &[0xff, 0x25, 0, 0, 0, 0], 16);
        object
            .add_relocation(
                text,
                Relocation {
                    offset: offset + 2,
                    symbol: target,
                    addend: -4,
                    flags: RelocationFlags::Elf {
                        r_type: R_X86_64_GOTPCREL,
                    },
                },
            )
            .map_err(|_| refused(u32::MAX, u32::MAX))?;
        defined.push(exported);
    }

    let rodata = object.section_id(StandardSection::ReadOnlyData);
    let count_symbol = object.add_symbol(Symbol {
        name: b"polytime_aot_record_count".to_vec(),
        value: 0,
        size: 8,
        kind: SymbolKind::Data,
        scope: SymbolScope::Dynamic,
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
        name: b"polytime_aot_record_index".to_vec(),
        value: 0,
        size: index_bytes.len() as u64,
        kind: SymbolKind::Data,
        scope: SymbolScope::Dynamic,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    object.add_symbol_data(index_symbol, rodata, &index_bytes, 8);

    let table_section = object.section_id(StandardSection::ReadOnlyDataWithRel);
    let table_symbol = object.add_symbol(Symbol {
        name: b"polytime_aot_entry_table".to_vec(),
        value: 0,
        size: (slots * 8) as u64,
        kind: SymbolKind::Data,
        scope: SymbolScope::Dynamic,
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

    let mut undefined: Vec<String> = AOT_SYMBOLS
        .iter()
        .filter(|symbol| {
            **symbol != "polytime_aot_entry_table"
                && **symbol != "polytime_aot_record_index"
        })
        .map(|symbol| symbol.to_string())
        .collect();
    for kind in ENTRY_KINDS {
        undefined.push(format!("polytime_aot_bridge_{kind}"));
    }

    Ok(AotObject {
        object: object
            .write()
            .map_err(|_| refused(u32::MAX, u32::MAX))?,
        undefined,
        defined,
        compiled,
        slots,
    })
}
