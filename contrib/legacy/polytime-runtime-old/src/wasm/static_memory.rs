use alloc::vec::Vec;

use polyasm::property::{
    Always as PropertyAlways, StaticMemory, arch as property_arch,
};
use polytime_compiler::{
    capability::{
        AnalysisHints, FunctionAnalyzer, arch as compiler_arch, marker,
    },
    graph,
};

use crate::{
    error::{Error, ErrorKind, Result},
    wasm::{model, protection::WasmProtectionPlan},
};

pub(super) fn derive_static_memory(
    source: &graph::Module,
    module: &mut model::Module,
) -> Result<()> {
    if source.functions.len() != module.functions.len() {
        return Err(invalid_wasm());
    }
    for (source, function) in source.functions.iter().zip(&mut module.functions)
    {
        let report = FunctionAnalyzer
            .analyze_with_memory(
                source,
                AnalysisHints::default(),
                module.memory_pages,
            )
            .map_err(|_| invalid_wasm())?;
        let mut proofs = Vec::new();
        let mut scope = 1_usize;
        for block in &source.blocks {
            for instruction in &block.instructions {
                let emitted_accesses = match instruction {
                    graph::Instruction::Load { order, width, .. }
                    | graph::Instruction::Store { order, width, .. } => {
                        if *order == ::polyasm::ByteOrder::Big {
                            usize::from(width.bytes())
                        } else {
                            1
                        }
                    }
                    _ => 0,
                };
                if emitted_accesses != 0 {
                    let proof = report
                        .verify_scope_for::<
                            marker::StaticMemory,
                            compiler_arch::Wasm32,
                        >(scope)
                        .ok();
                    if let Some(proof) = &proof {
                        let proof = proof.static_memory_proof();
                        require_property_static_memory(&proof);
                    }
                    for _ in 0..emitted_accesses {
                        proofs.push(proof.is_some());
                    }
                }
                scope += 1;
            }
        }
        let mut proof = 0_usize;
        apply_static_memory(&mut function.body, &proofs, &mut proof)?;
        if proof != proofs.len() {
            return Err(invalid_wasm());
        }
    }
    Ok(())
}

fn apply_static_memory(
    instructions: &mut [model::Instruction],
    proofs: &[bool],
    proof: &mut usize,
) -> Result<()> {
    for instruction in instructions {
        match instruction {
            model::Instruction::Load { guard, .. }
            | model::Instruction::Store { guard, .. } => {
                *guard = if *proofs.get(*proof).ok_or_else(invalid_wasm)? {
                    model::MemoryGuard::Elided
                } else {
                    model::MemoryGuard::Guarded
                };
                *proof += 1;
            }
            model::Instruction::Block(body)
            | model::Instruction::Loop(body) => {
                apply_static_memory(body, proofs, proof)?;
            }
            model::Instruction::If {
                when_false,
                when_true,
            } => {
                apply_static_memory(when_true, proofs, proof)?;
                apply_static_memory(when_false, proofs, proof)?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn protection_plan(module: &model::Module) -> WasmProtectionPlan {
    let mut plan = WasmProtectionPlan::default();
    for function in &module.functions {
        collect_protection(&function.body, &mut plan);
    }
    plan
}

fn collect_protection(
    instructions: &[model::Instruction],
    plan: &mut WasmProtectionPlan,
) {
    for instruction in instructions {
        match instruction {
            model::Instruction::Load { guard, .. }
            | model::Instruction::Store { guard, .. } => plan.record(*guard),
            model::Instruction::Block(body)
            | model::Instruction::Loop(body) => collect_protection(body, plan),
            model::Instruction::If {
                when_false,
                when_true,
            } => {
                collect_protection(when_true, plan);
                collect_protection(when_false, plan);
            }
            _ => {}
        }
    }
}

fn require_property_static_memory<T>(_proof: &T)
where
    T: PropertyAlways<StaticMemory, property_arch::Wasm32>,
{
}

#[inline]
pub(super) const fn invalid_wasm() -> Error {
    Error::new(ErrorKind::InvalidWasm, u32::MAX, u32::MAX)
}
