extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::ops::Range;

use cranelift_codegen::{
    Context as ClifContext, FinalizedRelocTarget,
    binemit::Reloc,
    control::ControlPlane,
    isa::{self, OwnedTargetIsa},
    settings::{self, Configurable},
};

use ::polytime_core::plugin::Plugin;
use ::polytime_portable::{error::Result, portable::decode::Program};

use object::write::{
    Object, Relocation, StandardSection, Symbol, SymbolSection,
};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SymbolFlags,
    SymbolKind, SymbolScope,
};

use super::native::lower::Lowering;
use super::native::lower::{
    LoweringOptions, Shims, clobber_closure, open_entries,
};
use super::native::{host_isa_extensions, refused};

use ::polytime_portable::portable::link::{
    GUEST_LAYOUT_ALIGN, GUEST_LAYOUT_BYTES,
};

use crate::consts::{
    INDEX_ALIGNMENT, INDEX_KEY_SHIFT, INDEX_SLOT_MASK, NAMESPACE_INDEX,
    NAMESPACE_INDIRECT, NAMESPACE_JUMP, NAMESPACE_RECORD,
    NAMESPACE_REGISTERS, NAMESPACE_STACK, NAMESPACE_TABLE, R_X86_64_64,
    R_X86_64_GOTPCREL, R_X86_64_PC32, R_X86_64_PLT32, STUB_ALIGNMENT,
    TEXT_ALIGNMENT, TRAMPOLINE_STRIDE,
};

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
    // `CLIF_SHARED_SETTINGS` already names `speed`, which is the level whose
    // egraph rewrites and redundant-load elimination this lowering depends on:
    // every guest register it does not promote is a load and a store Cranelift
    // has to see through. Overriding to `speed_and_size` here traded that away
    // for an object size no one measures.
    flags
        .set("enable_alias_analysis", "true")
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
    Index,
    Indirect,
    Stack,
    Registers,
    Jump,
    Library(::cranelift_codegen::ir::LibCall),
    Table,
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

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "aot_compile_record",
    level = tracing::Level::INFO,
    skip(program, isa, shims, options, plugin),
    err(Display),
))]
pub(crate) fn compile_record_relocatable<G: Plugin<()> + ?Sized>(
    program: &Program,
    record: u32,
    isa: &OwnedTargetIsa,
    shims: Shims,
    options: LoweringOptions,
    plugin: &G,
) -> Result<(::alloc::vec::Vec<u8>, Vec<u32>, Vec<u32>, Vec<AotReloc>)> {
    let (body, called, addressed) =
        Lowering::new(program, record, shims, options, plugin)?.build(isa)?;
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
                    if name.namespace == NAMESPACE_RECORD {
                        AotSymbol::Record(name.index)
                    } else if name.namespace == NAMESPACE_TABLE {
                        AotSymbol::Table
                    } else if name.namespace == NAMESPACE_INDEX {
                        AotSymbol::Index
                    } else if name.namespace == NAMESPACE_INDIRECT {
                        AotSymbol::Indirect
                    } else if name.namespace == 5 {
                        AotSymbol::Stack
                    } else if name.namespace == NAMESPACE_JUMP {
                        AotSymbol::Jump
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

/// Emits the body every record this lane could not lower is reached through.
///
/// A refusal is an answer rather than a link failure: the record keeps its
/// slot and its symbol, and a guest that actually reaches it is trapped at
/// the call instead of the whole image failing to build for a body nothing
/// may ever run.
fn compile_refused(isa: &OwnedTargetIsa) -> Result<Vec<u8>> {
    use cranelift_codegen::ir::{
        AbiParam, Function, InstBuilder, Signature, UserFuncName, types,
    };
    use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};

    let mut signature = Signature::new(isa.default_call_conv());
    signature.params.push(AbiParam::new(types::I64));
    signature.returns.push(AbiParam::new(types::I32));
    let mut function =
        Function::with_name_signature(UserFuncName::default(), signature);
    let mut context = FunctionBuilderContext::new();
    let mut builder = FunctionBuilder::new(&mut function, &mut context);
    let entry = builder.create_block();
    builder.append_block_params_for_function_params(entry);
    builder.switch_to_block(entry);
    builder.seal_block(entry);
    let trapped = builder
        .ins()
        .iconst(types::I32, super::native::lower::STATUS_TRAP);
    builder.ins().return_(&[trapped]);
    builder.finalize();

    let mut clif = ClifContext::for_function(function);
    let mut control = ControlPlane::default();
    let emitted = clif
        .compile(&**isa, &mut control)
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    Ok(emitted.code_buffer().to_vec())
}

fn compile_indirect(isa: &OwnedTargetIsa) -> Result<Vec<u8>> {
    use cranelift_codegen::ir::{
        AbiParam, BlockArg, Function, InstBuilder, MemFlags, Signature,
        UserFuncName, condcodes::IntCC, types,
    };
    use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};

    let mut signature = Signature::new(isa.default_call_conv());
    for _ in 0..3 {
        signature.params.push(AbiParam::new(types::I64));
    }
    signature.returns.push(AbiParam::new(types::I64));
    let mut function =
        Function::with_name_signature(UserFuncName::default(), signature);
    let mut context = FunctionBuilderContext::new();
    let mut builder = FunctionBuilder::new(&mut function, &mut context);

    let entry = builder.create_block();
    builder.append_block_params_for_function_params(entry);
    builder.switch_to_block(entry);
    builder.seal_block(entry);
    let index = builder.block_params(entry)[0];
    let count = builder.block_params(entry)[1];
    let wanted = builder.block_params(entry)[2];

    let search = builder.create_block();
    let probe = builder.create_block();
    let lower = builder.create_block();
    let upper = builder.create_block();
    let narrowing = builder.create_block();
    let missing = builder.create_block();
    let found = builder.create_block();
    builder.append_block_param(search, types::I64);
    builder.append_block_param(search, types::I64);
    builder.append_block_param(found, types::I64);
    let zero = builder.ins().iconst(types::I64, 0);
    builder
        .ins()
        .jump(search, &[BlockArg::Value(zero), BlockArg::Value(count)]);

    builder.switch_to_block(search);
    let lo = builder.block_params(search)[0];
    let hi = builder.block_params(search)[1];
    let live = builder.ins().icmp(IntCC::UnsignedLessThan, lo, hi);
    builder.ins().brif(live, probe, &[], missing, &[]);

    builder.switch_to_block(probe);
    builder.seal_block(probe);
    let span = builder.ins().isub(hi, lo);
    let half = builder.ins().ushr_imm(span, 1);
    let mid = builder.ins().iadd(lo, half);
    let step = builder.ins().imul_imm(mid, 8);
    let at = builder.ins().iadd(index, step);
    let packed = builder.ins().load(types::I64, MemFlags::trusted(), at, 0);
    let key = builder.ins().ushr_imm(packed, INDEX_KEY_SHIFT);
    let hit = builder.ins().icmp(IntCC::Equal, key, wanted);
    let slot = builder.ins().band_imm(packed, INDEX_SLOT_MASK);
    builder
        .ins()
        .brif(hit, found, &[BlockArg::Value(slot)], lower, &[]);

    builder.switch_to_block(lower);
    builder.seal_block(lower);
    let below = builder.ins().icmp(IntCC::UnsignedLessThan, key, wanted);
    builder.ins().brif(below, upper, &[], narrowing, &[]);

    builder.switch_to_block(upper);
    builder.seal_block(upper);
    let next = builder.ins().iadd_imm(mid, 1);
    builder
        .ins()
        .jump(search, &[BlockArg::Value(next), BlockArg::Value(hi)]);

    builder.switch_to_block(narrowing);
    builder.seal_block(narrowing);
    builder
        .ins()
        .jump(search, &[BlockArg::Value(lo), BlockArg::Value(mid)]);
    builder.seal_block(search);

    builder.switch_to_block(missing);
    builder.seal_block(missing);
    let absent = builder.ins().iconst(types::I64, -1);
    builder.ins().jump(found, &[BlockArg::Value(absent)]);

    builder.switch_to_block(found);
    builder.seal_block(found);
    let answer = builder.block_params(found)[0];
    builder.ins().return_(&[answer]);
    builder.finalize();

    let mut clif = ClifContext::for_function(function);
    let mut control = ControlPlane::default();
    let emitted = clif
        .compile(&**isa, &mut control)
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    Ok(emitted.code_buffer().to_vec())
}

#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "aot_compile_object",
    level = tracing::Level::INFO,
    skip(program, _read_only, addressed, entries, exported, pointers, options, plugin),
    err(Display),
))]
pub fn compile_object<G: Plugin<()> + ?Sized>(
    program: &Program,
    _read_only: &[Range<usize>],
    addressed: &[u32],
    entries: &[u32],
    exported: &[String],
    pointers: &[(u32, u32)],
    heap: u32,
    options: LoweringOptions,
    plugin: &G,
) -> Result<AotObject> {
    let isa = object_isa()?;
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
        index[slot] =
            (u64::from(start) << INDEX_KEY_SHIFT) | slot as u64;
    }
    index.sort_unstable();

    let span = program
        .records()
        .filter_map(|record| program.function_by_record(record))
        .map(|function| function.start as usize)
        .max()
        .map_or(0, |highest| highest + 1);
    let jump_bytes_len = span.saturating_mul(TRAMPOLINE_STRIDE);
    let jumping =
        jump_bytes_len > 0 && jump_bytes_len <= options.jump_trampoline_ceiling;

    let (clobbers, indirect_union, called) =
        clobber_closure(program, addressed);
    let shims = Shims {
        aot: true,
        index: 0,
        index_len: slots as u64,
        host: 0,
        table: 0,
        metered: false,
        called: ::alloc::sync::Arc::from(called),
        clobbers: ::alloc::sync::Arc::from(clobbers),
        indirect: indirect_union,
        jump: jumping,
        open: ::alloc::sync::Arc::from(open_entries(program, addressed)),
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
    if let Some(record) = program
        .function_by_record(heap)
        .and_then(|held| program.record_at(held.start))
    {
        pending.push(record);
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
        if let Some(helper) = program
            .function_by_record(next)
            .filter(|function| function.record == next)
            .and_then(|function| function.memory_helper)
        {
            let (body, relocs) = compile_memory_helper(&isa, helper)?;
            bodies[slot] = Some((body, relocs));
            continue;
        }
        let record_shims = shims.clone();
        let (body, called, named, relocs) = match compile_record_relocatable(
            program,
            next,
            &isa,
            record_shims,
            options,
            plugin,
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
                if !unlowered
                    .iter()
                    .any(|(held, seen)| *held == opcode && *seen == kind)
                {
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
        let named = program
            .records()
            .nth(slot)
            .and_then(|record| program.function_by_record(record))
            .map(|function| function.name.as_str())
            .filter(|name| !name.is_empty());
        let label = match named {
            Some(named) => ::alloc::string::String::from(named),
            None => format!(".guest.record.{slot}"),
        };
        let symbol = object.add_symbol(Symbol {
            name: label.into_bytes(),
            value: 0,
            size: body.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let offset =
            object.add_symbol_data(symbol, text, body, TEXT_ALIGNMENT);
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
    object.add_symbol_data(
        index_symbol,
        rodata,
        &index_bytes,
        INDEX_ALIGNMENT,
    );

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

    let jump_symbol = if !jumping {
        None
    } else {
        let jump_section = object.section_id(StandardSection::Text);
        let symbol = object.add_symbol(Symbol {
            name: b".guest.jump".to_vec(),
            value: 0,
            size: jump_bytes_len as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Compilation,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let mut bytes = ::alloc::vec![0xcc_u8; jump_bytes_len];
        let mut sites = Vec::new();
        for slot in 0..slots {
            let Some((record_symbol, _)) = record_symbols[slot] else {
                continue;
            };
            let Some(start) = program
                .records()
                .nth(slot)
                .and_then(|record| program.function_by_record(record))
                .map(|function| function.start as usize)
            else {
                continue;
            };
            let at = start * TRAMPOLINE_STRIDE;
            bytes[at] = 0xe9;
            bytes[at + 1..at + 5].copy_from_slice(&0_i32.to_le_bytes());
            sites.push((at, record_symbol));
        }
        let offset = object.add_symbol_data(
            symbol,
            jump_section,
            &bytes,
            STUB_ALIGNMENT,
        );
        for (at, record_symbol) in sites {
            object
                .add_relocation(
                    jump_section,
                    Relocation {
                        offset: offset + at as u64 + 1,
                        symbol: record_symbol,
                        addend: -4,
                        flags: RelocationFlags::Elf {
                            r_type: R_X86_64_PLT32,
                        },
                    },
                )
                .map_err(|_| refused(u32::MAX, u32::MAX))?;
        }
        Some(symbol)
    };
    let _ = jump_symbol;

    let indirect_code = compile_indirect(&isa)?;
    let indirect_symbol = object.add_symbol(Symbol {
        name: b".guest.shim.indirect".to_vec(),
        value: 0,
        size: indirect_code.len() as u64,
        kind: SymbolKind::Text,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    object.add_symbol_data(
        indirect_symbol,
        text,
        &indirect_code,
        STUB_ALIGNMENT,
    );

    let refused_code = compile_refused(&isa)?;
    let refused_symbol = object.add_symbol(Symbol {
        name: b".guest.shim.refused".to_vec(),
        value: 0,
        size: refused_code.len() as u64,
        kind: SymbolKind::Text,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    object.add_symbol_data(
        refused_symbol,
        text,
        &refused_code,
        STUB_ALIGNMENT,
    );

    let data = object.section_id(StandardSection::Data);
    let stack_symbol = object.add_symbol(Symbol {
        name: b".guest.stack".to_vec(),
        value: 0,
        size: 8,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    object.add_symbol_data(
        stack_symbol,
        data,
        &(::polytime_portable::portable::memory::PORTABLE_STACK_BASE
            + ::polytime_portable::portable::memory::PORTABLE_STACK_BYTES
                as u64)
            .to_le_bytes(),
        8,
    );

    let registers_symbol = object.add_symbol(Symbol {
        name: b".guest.registers".to_vec(),
        value: 0,
        size: super::native::lower::REGISTERS_BYTES as u64,
        kind: SymbolKind::Data,
        scope: SymbolScope::Compilation,
        weak: false,
        section: SymbolSection::Undefined,
        flags: SymbolFlags::None,
    });
    object.add_symbol_data(registers_symbol, data, &registers_image(), 16);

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
                AotSymbol::Table => table_symbol,
                AotSymbol::Index => index_symbol,
                AotSymbol::Indirect => indirect_symbol,
                AotSymbol::Stack => stack_symbol,
                AotSymbol::Registers => registers_symbol,
                AotSymbol::Jump => {
                    jump_symbol.ok_or_else(|| refused(u32::MAX, u32::MAX))?
                }
                AotSymbol::Record(slot) => record_symbols
                    .get(slot as usize)
                    .copied()
                    .flatten()
                    .map_or(refused_symbol, |(symbol, _)| symbol),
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

    let mut defined = Vec::new();
    for (position, (start, exported)) in
        entries.iter().zip(exported).enumerate()
    {
        let slot = program
            .record_at(*start)
            .or_else(|| program.record_entered_at(*start))
            .and_then(|record| program.record_slot(record))
            .ok_or_else(|| refused(u32::MAX, *start))?;
        let role = position % ::polyasm_format::work::Work::roles().len();
        let allocating = if role == 0 {
            program
                .function_by_record(heap)
                .and_then(|held| program.record_at(held.start))
                .and_then(|record| program.record_slot(record))
                .map(|held| held as u32)
        } else {
            None
        };
        let (code, relocs) = compile_entry(
            &isa,
            slot as u32,
            allocating,
            role == 1 || role == 2,
        )?;
        let symbol = object.add_symbol(Symbol {
            name: exported.clone().into_bytes(),
            value: 0,
            size: code.len() as u64,
            kind: SymbolKind::Text,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        });
        let offset = object.add_symbol_data(symbol, text, &code, 16);
        for reloc in relocs {
            let target = match reloc.symbol {
                AotSymbol::Stack => stack_symbol,
                AotSymbol::Registers => registers_symbol,
                AotSymbol::Jump => {
                    jump_symbol.ok_or_else(|| refused(u32::MAX, u32::MAX))?
                }
                AotSymbol::Record(held) => record_symbols
                    .get(held as usize)
                    .copied()
                    .flatten()
                    .map_or(refused_symbol, |(symbol, _)| symbol),
                _ => continue,
            };
            let r_type = elf_relocation(reloc.kind)
                .ok_or_else(|| refused(u32::MAX, u32::MAX))?;
            object
                .add_relocation(
                    text,
                    Relocation {
                        offset: offset + u64::from(reloc.offset),
                        symbol: target,
                        addend: reloc.addend,
                        flags: RelocationFlags::Elf { r_type },
                    },
                )
                .map_err(|_| refused(u32::MAX, u32::MAX))?;
        }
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

fn registers_image() -> Vec<u8> {
    use super::native::lower::{
        INTEGER_OFFSET, LINEAR_BASE_OFFSET, LINEAR_LEN_OFFSET, REGISTERS_BYTES,
        STACK_BASE_OFFSET, STACK_LEN_OFFSET, STACK_POINTER,
    };

    let mut image = ::alloc::vec![0_u8; REGISTERS_BYTES];
    let mut place = |offset: i32, value: u64| {
        let offset = offset as usize;
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    };
    place(LINEAR_BASE_OFFSET, ::polyasm::LINEAR_MEMORY_BASE as u64);
    place(
        LINEAR_LEN_OFFSET,
        ::polytime_portable::portable::memory::GUEST_ADDRESS_BYTES as u64,
    );
    place(
        STACK_BASE_OFFSET,
        ::polyasm::LINEAR_MEMORY_BASE as u64
            + ::polytime_portable::portable::memory::PORTABLE_STACK_BASE,
    );
    place(
        STACK_LEN_OFFSET,
        ::polytime_portable::portable::memory::PORTABLE_STACK_BYTES as u64,
    );
    place(
        INTEGER_OFFSET + i32::from(STACK_POINTER) * 8,
        ::polytime_portable::portable::memory::PORTABLE_STACK_BASE
            + ::polytime_portable::portable::memory::PORTABLE_STACK_BYTES
                as u64,
    );
    image
}

fn compile_memory_helper(
    isa: &OwnedTargetIsa,
    helper: ::polytime_portable::portable::decode::MemoryHelper,
) -> Result<(Vec<u8>, Vec<AotReloc>)> {
    use ::cranelift_codegen::ir::LibCall;
    use cranelift_codegen::ir::{
        AbiParam, ExtFuncData, ExternalName, Function, InstBuilder, MemFlags,
        Signature, UserFuncName, types,
    };
    use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};

    use super::native::lower::INTEGER_OFFSET;
    use ::polytime_portable::portable::decode::MemoryHelper;

    let call_conv = isa.default_call_conv();
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    signature.returns.push(AbiParam::new(types::I32));
    let mut function =
        Function::with_name_signature(UserFuncName::default(), signature);
    let mut context = FunctionBuilderContext::new();
    let mut builder = FunctionBuilder::new(&mut function, &mut context);

    let entry = builder.create_block();
    builder.append_block_params_for_function_params(entry);
    builder.switch_to_block(entry);
    builder.seal_block(entry);
    let frame = builder.block_params(entry)[0];
    let flags = MemFlags::trusted();

    let held: ::alloc::vec::Vec<_> = (0..3)
        .map(|slot| {
            builder.ins().load(
                types::I64,
                flags,
                frame,
                INTEGER_OFFSET + slot * 8,
            )
        })
        .collect();
    let base = builder
        .ins()
        .iconst(types::I64, ::polyasm::LINEAR_MEMORY_BASE as i64);
    let widen = |builder: &mut FunctionBuilder<'_>, value| {
        let narrow = builder.ins().ireduce(types::I32, value);
        let wide = builder.ins().uextend(types::I64, narrow);
        builder.ins().iadd(base, wide)
    };

    let (call, arguments, answers) = match helper {
        MemoryHelper::Copy | MemoryHelper::Move => {
            let destination = widen(&mut builder, held[0]);
            let source = widen(&mut builder, held[1]);
            let count = builder.ins().ireduce(types::I32, held[2]);
            let count = builder.ins().uextend(types::I64, count);
            let call = if helper == MemoryHelper::Copy {
                LibCall::Memcpy
            } else {
                LibCall::Memmove
            };
            (call, ::alloc::vec![destination, source, count], false)
        }
        MemoryHelper::Set => {
            let destination = widen(&mut builder, held[0]);
            let byte = builder.ins().ireduce(types::I32, held[1]);
            let count = builder.ins().ireduce(types::I32, held[2]);
            let count = builder.ins().uextend(types::I64, count);
            (
                LibCall::Memset,
                ::alloc::vec![destination, byte, count],
                false,
            )
        }
        MemoryHelper::Compare => {
            let left = widen(&mut builder, held[0]);
            let right = widen(&mut builder, held[1]);
            let count = builder.ins().ireduce(types::I32, held[2]);
            let count = builder.ins().uextend(types::I64, count);
            (LibCall::Memcmp, ::alloc::vec![left, right, count], true)
        }
    };

    let mut callee = Signature::new(call_conv);
    for argument in &arguments {
        let ty = builder.func.dfg.value_type(*argument);
        callee.params.push(AbiParam::new(ty));
    }
    callee.returns.push(AbiParam::new(if answers {
        types::I32
    } else {
        types::I64
    }));
    let reference = builder.import_signature(callee);
    let reached = builder.func.import_function(ExtFuncData {
        name: ExternalName::LibCall(call),
        signature: reference,
        colocated: false,
        patchable: false,
    });
    let issued = builder.ins().call(reached, &arguments);
    let produced = builder.inst_results(issued)[0];
    let produced = if answers {
        builder.ins().sextend(types::I64, produced)
    } else {
        held[0]
    };
    builder.ins().store(flags, produced, frame, INTEGER_OFFSET);
    let status = builder
        .ins()
        .iconst(types::I32, super::native::lower::STATUS_RETURN);
    builder.ins().return_(&[status]);
    builder.finalize();

    let mut clif = ClifContext::for_function(function);
    let mut control = ControlPlane::default();
    let emitted = clif
        .compile(&**isa, &mut control)
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    let code = emitted.code_buffer().to_vec();
    let mut relocs = Vec::new();
    for reloc in emitted.buffer.relocs() {
        let FinalizedRelocTarget::ExternalName(
            ::cranelift_codegen::ir::ExternalName::LibCall(named),
        ) = reloc.target.clone()
        else {
            return Err(refused(u32::MAX, u32::MAX));
        };
        relocs.push(AotReloc {
            offset: reloc.offset,
            symbol: AotSymbol::Library(named),
            kind: reloc.kind,
            addend: reloc.addend,
        });
    }
    Ok((code, relocs))
}

fn compile_entry(
    isa: &OwnedTargetIsa,
    record: u32,
    heap: Option<u32>,
    polling: bool,
) -> Result<(Vec<u8>, Vec<AotReloc>)> {
    use cranelift_codegen::ir::{
        AbiParam, ExtFuncData, ExternalName, Function, GlobalValueData,
        InstBuilder, MemFlags, Signature, UserExternalName, UserFuncName,
        condcodes::IntCC, types,
    };
    use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext};

    use super::native::lower::{INTEGER_OFFSET, LR_OFFSET};

    let call_conv = isa.default_call_conv();
    let mut signature = Signature::new(call_conv);
    signature.params.push(AbiParam::new(types::I64));
    signature.returns.push(AbiParam::new(types::I64));
    let mut function =
        Function::with_name_signature(UserFuncName::default(), signature);
    let mut context = FunctionBuilderContext::new();
    let mut builder = FunctionBuilder::new(&mut function, &mut context);

    let entry = builder.create_block();
    builder.append_block_params_for_function_params(entry);
    builder.switch_to_block(entry);
    builder.seal_block(entry);
    let argument = builder.block_params(entry)[0];

    let flags = MemFlags::trusted();

    let held = builder
        .func
        .declare_imported_user_function(UserExternalName::new(
            NAMESPACE_REGISTERS,
            0,
        ));
    let file = builder.func.create_global_value(GlobalValueData::Symbol {
        name: ExternalName::user(held),
        offset: 0.into(),
        colocated: true,
        tls: false,
    });
    let frame = builder.ins().global_value(types::I64, file);

    let base = builder
        .ins()
        .iconst(types::I64, ::polyasm::LINEAR_MEMORY_BASE as i64);
    let sentinel = builder.ins().iconst(
        types::I64,
        i64::from(::polytime_portable::portable::abi::LINK_REGISTER_SENTINEL),
    );
    builder.ins().store(flags, sentinel, frame, LR_OFFSET);

    if heap.is_some() {
        let top = builder.ins().iconst(
            types::I64,
            (::polytime_portable::portable::memory::PORTABLE_STACK_BASE
                + ::polytime_portable::portable::memory::PORTABLE_STACK_BYTES
                    as u64) as i64,
        );
        builder.ins().store(
            flags,
            top,
            frame,
            INTEGER_OFFSET + i32::from(super::native::lower::STACK_POINTER) * 8,
        );
    }

    let import = |builder: &mut FunctionBuilder<'_>, slot: u32| {
        let mut callee = Signature::new(call_conv);
        callee.params.push(AbiParam::new(types::I64));
        callee.returns.push(AbiParam::new(types::I32));
        let reference = builder.import_signature(callee);
        let name = builder
            .func
            .declare_imported_user_function(UserExternalName::new(
            NAMESPACE_RECORD,
            slot,
        ));
        builder.func.import_function(ExtFuncData {
            name: ExternalName::user(name),
            signature: reference,
            colocated: true,
            patchable: false,
        })
    };

    let placed = match heap {
        Some(heap) => {
            let bytes = builder
                .ins()
                .iconst(types::I64, GUEST_LAYOUT_BYTES as i64);
            builder.ins().store(flags, bytes, frame, INTEGER_OFFSET);
            let align = builder
                .ins()
                .iconst(types::I64, GUEST_LAYOUT_ALIGN as i64);
            builder.ins().store(flags, align, frame, INTEGER_OFFSET + 8);
            let callee = import(&mut builder, heap);
            builder.ins().call(callee, &[frame]);
            let held =
                builder.ins().load(types::I64, flags, frame, INTEGER_OFFSET);
            builder.ins().store(flags, held, frame, INTEGER_OFFSET);
            Some(held)
        }
        None => {
            let low = builder.ins().ireduce(types::I32, argument);
            let guest = builder.ins().uextend(types::I64, low);
            builder.ins().store(flags, guest, frame, INTEGER_OFFSET);
            None
        }
    };

    let callee = import(&mut builder, record);
    let call = builder.ins().call(callee, &[frame]);
    let status = builder.inst_results(call)[0];
    let answer = builder.ins().load(types::I64, flags, frame, INTEGER_OFFSET);

    let answer = if polling {
        let served = builder.ins().icmp_imm(
            IntCC::Equal,
            status,
            i64::from(super::native::lower::STATUS_OK),
        );
        let ready = builder.ins().icmp_imm(IntCC::NotEqual, answer, 0);
        let ready = builder.ins().uextend(types::I64, ready);
        let trapped = builder.ins().iconst(types::I64, 2);
        builder.ins().select(served, ready, trapped)
    } else {
        answer
    };
    let answer = match placed {
        Some(placed) => {
            let source = builder.ins().iadd(base, placed);
            for step in 0..6 {
                let held =
                    builder.ins().load(types::I32, flags, source, step * 4);
                let wide = builder.ins().uextend(types::I64, held);
                builder.ins().store(flags, wide, argument, step * 8);
            }
            builder.ins().iadd(base, answer)
        }
        None => answer,
    };
    builder.ins().return_(&[answer]);
    builder.finalize();

    let mut clif = ClifContext::for_function(function);
    let mut control = ControlPlane::default();
    let emitted = clif
        .compile(&**isa, &mut control)
        .map_err(|_| refused(u32::MAX, u32::MAX))?;
    let code = emitted.code_buffer().to_vec();
    let raw: Vec<_> = emitted
        .buffer
        .relocs()
        .iter()
        .map(|reloc| {
            (reloc.offset, reloc.kind, reloc.addend, reloc.target.clone())
        })
        .collect();
    let names = clif.func.params.user_named_funcs();
    let mut relocs = Vec::with_capacity(raw.len());
    for (offset, kind, addend, target) in raw {
        let FinalizedRelocTarget::ExternalName(
            ::cranelift_codegen::ir::ExternalName::User(reference),
        ) = target
        else {
            return Err(refused(u32::MAX, u32::MAX));
        };
        let name = names.get(reference).ok_or_else(|| refused(u32::MAX, 0))?;
        let symbol = if name.namespace == NAMESPACE_STACK {
            AotSymbol::Stack
        } else if name.namespace == NAMESPACE_REGISTERS {
            AotSymbol::Registers
        } else if name.namespace == NAMESPACE_JUMP {
            AotSymbol::Jump
        } else {
            AotSymbol::Record(name.index)
        };
        relocs.push(AotReloc {
            offset,
            symbol,
            kind,
            addend,
        });
    }
    Ok((code, relocs))
}
