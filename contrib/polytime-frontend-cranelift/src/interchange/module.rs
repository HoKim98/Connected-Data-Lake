//! The compile side of the interchange language: [`CraneliftFrontend`] as
//! the Cranelift module the Rust compiler defines one codegen unit into.
//!
//! The compiler lowers MIR to Cranelift IR and hands every function and data
//! object to this module through Cranelift's own
//! [`::cranelift_module_rustc::Module`] trait. Everything from there to the
//! object's wire records is this frontend's: the closed atomic rewrite, the
//! wide-instruction normalization and the Pulley compilation of each body
//! ([`backend`]), the merge of every codegen unit of a crate (the [`Extend`]
//! implementation) and the lowering of the merged crate into the
//! [`InterchangeFragment`] its object carries, beside the native offset each
//! MIR direct call owns (the [`TryFrom`] implementation).

mod atomic;
mod backend;
mod image;
mod instruction;
mod packet_range;

use ::alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::Arc,
    vec::Vec,
};
use ::cranelift_codegen_rustc::{Context, ir::FuncRef, isa::TargetIsa};
use ::cranelift_module_rustc::{
    DataId, FuncId, Linkage, Module, ModuleDeclarations, ModuleError,
    ModuleReloc, ModuleRelocTarget,
};
use ::polyasm::object::{
    CallableKind, InterchangeFragment, vocabulary::ClosedAtomic,
};
use ::polyasm_format::syscall::PointerWidth;
use ::wasm_direct_core::primitive::ShortPrimitive;

use self::image::{
    PortableData, PortableFunction, PortableImage, Relocation, RelocationTarget,
};
use crate::{
    CraneliftFrontend,
    consts::interchange::module::{
        DATA_NAMESPACE, FUNCTION_NAMESPACE, PACKET_RANGE_NAMESPACE,
    },
};

/// One function body of a codegen unit: its alignment, its Pulley bytes, its
/// relocations and the relocation offsets its MIR call sites own.
type Body = (u32, Vec<u8>, Vec<ModuleReloc>, Vec<(u32, u32)>);

/// One data definition of a codegen unit: its alignment, its bytes and its
/// relocations.
type Initializer = (u32, Vec<u8>, Vec<ModuleReloc>);

/// What one codegen unit lowered, by Cranelift id, and the crate image every
/// unit merged into.
#[derive(Default)]
pub(crate) struct Lowered {
    data: Vec<Option<Initializer>>,
    declarations: ModuleDeclarations,
    functions: Vec<Option<Body>>,
    merged: PortableImage,
    stop: Option<String>,
}

impl From<Arc<dyn TargetIsa>> for CraneliftFrontend {
    /// Answers the frontend of one codegen unit compiled through `isa`.
    ///
    /// The pointer width is the ISA's own, every symbol set starts empty and
    /// the link settings take the values a compile leaves unread; a caller
    /// fills the fields its unit or its link names.
    fn from(isa: Arc<dyn TargetIsa>) -> Self {
        let width = match isa.pointer_bits() {
            64 => PointerWidth::Bits64,
            _ => PointerWidth::Bits32,
        };
        Self {
            #[cfg(feature = "polysrc")]
            options: crate::options::CraneliftFrontendOptions::default(),
            #[cfg(feature = "polysrc")]
            target: None,
            #[cfg(feature = "polysrc")]
            target_opt_level: String::from(crate::consts::target::OPT_LEVEL),
            #[cfg(feature = "polysrc")]
            target_flags: crate::consts::target::ISA_FLAGS
                .iter()
                .map(|flag| String::from(*flag))
                .collect(),
            heap_end: None,
            library: false,
            width,
            isa,
            namespace: String::new(),
            compiler_functions: BTreeSet::new(),
            callable_kinds: BTreeMap::new(),
            host_functions: BTreeSet::new(),
            lowered: Lowered::default(),
        }
    }
}

impl CraneliftFrontend {
    /// Names one declared function, an anonymous one inside this unit's
    /// namespace.
    fn function_name(&self, id: FuncId) -> String {
        let declaration = self.lowered.declarations.get_function_decl(id);
        declaration.name.clone().unwrap_or_else(|| {
            format!(".L{}.fn{:x}", self.namespace, id.as_u32())
        })
    }

    /// Names one declared data object, an anonymous one inside this unit's
    /// namespace.
    fn data_name(&self, id: DataId) -> String {
        let declaration = self.lowered.declarations.get_data_decl(id);
        declaration.name.clone().unwrap_or_else(|| {
            format!(".L{}.data{:x}", self.namespace, id.as_u32())
        })
    }

    /// Rewrites every Cranelift atomic into a call to its closed helper, and
    /// answers whether this function held one.
    ///
    /// Cranelift's interchange instruction selector represents zero atomics,
    /// so an atomic left in the graph reaches the selector's capability miss
    /// and silently leaves this function undefined. The closed helper carries
    /// the PolyASM atomic instruction outside the selector's spelling. LANG
    /// rule 12 makes atomics unconditional, so the answer decides whether
    /// this definition stays open for another object at all.
    fn close_atomic_operations(
        &mut self,
        context: &mut Context,
    ) -> Result<bool, String> {
        let mut callees = BTreeMap::<ClosedAtomic, FuncRef>::new();
        let sites = atomic::sites(&context.func)?;
        let held_atomic = !sites.is_empty();
        for (inst, closed) in sites {
            let callee = match callees.get(&closed) {
                Some(callee) => *callee,
                None => {
                    let signature = atomic::signature(
                        closed,
                        self.isa.default_call_conv(),
                        self.isa.pointer_type(),
                    );
                    let id = self
                        .declare_function(
                            &closed.name(),
                            Linkage::Local,
                            &signature,
                        )
                        .map_err(|error| format!("{error}"))?;
                    let callee =
                        self.declare_func_in_func(id, &mut context.func);
                    callees.insert(closed, callee);
                    callee
                }
            };
            atomic::call(&mut context.func, inst, callee);
        }
        Ok(held_atomic)
    }

    /// Defines each closed atomic helper from its encoded instruction bytes.
    ///
    /// A helper body is one PolyASM atomic instruction and a return, so it is
    /// defined from the bytes `polyasm` assembles in place of a Cranelift
    /// graph, and it stands relocation-free at byte alignment.
    fn define_closed_atomic_helpers(
        &mut self,
        used: &[ClosedAtomic],
    ) -> Result<(), String> {
        for &closed in used {
            let signature = atomic::signature(
                closed,
                self.isa.default_call_conv(),
                self.isa.pointer_type(),
            );
            let body = closed.body()?;
            let id = self
                .declare_function(&closed.name(), Linkage::Local, &signature)
                .map_err(|error| format!("{error}"))?;
            self.define_function_bytes(id, 1, &body, &[])
                .map_err(|error| format!("{error}"))?;
        }
        Ok(())
    }

    /// Restates one Cranelift relocation by symbol.
    fn relocation(&self, reloc: &ModuleReloc) -> Result<Relocation, String> {
        let target = match &reloc.name {
            ModuleRelocTarget::User { namespace, index }
                if *namespace == FUNCTION_NAMESPACE =>
            {
                RelocationTarget::Function(
                    self.function_name(FuncId::from_u32(*index)),
                )
            }
            ModuleRelocTarget::User { namespace, index }
                if *namespace == DATA_NAMESPACE =>
            {
                RelocationTarget::Data(self.data_name(DataId::from_u32(*index)))
            }
            ModuleRelocTarget::User {
                namespace,
                index: length,
            } if *namespace == PACKET_RANGE_NAMESPACE => {
                RelocationTarget::PacketDataRange { length: *length }
            }
            ModuleRelocTarget::User { namespace, .. } => {
                return Err(format!(
                    "invalid Cranelift module namespace {namespace}"
                ));
            }
            ModuleRelocTarget::LibCall(libcall) => {
                RelocationTarget::LibCall(*libcall)
            }
            ModuleRelocTarget::KnownSymbol(symbol) => {
                RelocationTarget::KnownSymbol(format!("{symbol}"))
            }
            ModuleRelocTarget::FunctionOffset(_, offset) => {
                RelocationTarget::SelfFunctionOffset(*offset)
            }
        };
        Ok(Relocation {
            offset: reloc.offset,
            kind: reloc.kind,
            target,
            addend: reloc.addend,
        })
    }

    /// Answers what this unit lowered, by symbol.
    fn finish(&mut self) -> Result<PortableImage, String> {
        for name in &self.host_functions {
            let kind = self
                .callable_kinds
                .entry(name.clone())
                .or_insert(CallableKind::Function);
            if *kind != CallableKind::Function {
                return Err(format!(
                    "host function `{name}` has conflicting callable identity"
                ));
            }
        }
        let mut functions = Vec::new();
        for (id, declaration) in self.lowered.declarations.get_functions() {
            let name = self.function_name(id);
            let definition = self
                .lowered
                .functions
                .get(id.as_u32().to_usize())
                .and_then(Option::as_ref);
            let relocs = match definition {
                Some(body) => body
                    .2
                    .iter()
                    .map(|reloc| self.relocation(reloc))
                    .collect::<Result<_, _>>()?,
                None => Vec::new(),
            };
            functions.push(PortableFunction {
                callable_kind: self
                    .callable_kinds
                    .get(&name)
                    .copied()
                    .unwrap_or(CallableKind::Unknown),
                name,
                linkage: declaration.linkage,
                signature: declaration.signature.clone(),
                alignment: definition.map_or(1, |body| body.0),
                code: definition.map(|body| body.1.clone()),
                compiler_instance: declaration
                    .name
                    .as_ref()
                    .is_some_and(|name| self.compiler_functions.contains(name)),
                relocs,
                source_call_offsets: definition
                    .map_or_else(Vec::new, |body| body.3.clone()),
            });
        }
        let mut data = Vec::new();
        for (id, declaration) in self.lowered.declarations.get_data_objects() {
            let definition = self
                .lowered
                .data
                .get(id.as_u32().to_usize())
                .and_then(Option::as_ref);
            let relocs = match definition {
                Some(initializer) => initializer
                    .2
                    .iter()
                    .map(|reloc| self.relocation(reloc))
                    .collect::<Result<_, _>>()?,
                None => Vec::new(),
            };
            data.push(PortableData {
                name: self.data_name(id),
                linkage: declaration.linkage,
                writable: declaration.writable,
                tls: declaration.tls,
                alignment: definition.map_or(1, |initializer| initializer.0),
                bytes: definition.map(|initializer| initializer.1.clone()),
                relocs,
            });
        }
        self.lowered.declarations = ModuleDeclarations::default();
        self.lowered.functions.clear();
        self.lowered.data.clear();
        Ok(PortableImage { functions, data })
    }

    /// Answers the duplicate-definition error of one function.
    fn duplicate_function(&self, id: FuncId) -> ModuleError {
        ModuleError::DuplicateDefinition(self.function_name(id))
    }

    /// Answers the duplicate-definition error of one data object.
    fn duplicate_data(&self, id: DataId) -> ModuleError {
        ModuleError::DuplicateDefinition(self.data_name(id))
    }
}

impl Extend<CraneliftFrontend> for CraneliftFrontend {
    /// Merges every codegen unit's lowering into this crate's image.
    ///
    /// The first disagreement between two units stays with the image, and
    /// the lowering into the object's records answers it.
    fn extend<T: IntoIterator<Item = CraneliftFrontend>>(&mut self, units: T) {
        for mut unit in units {
            let answer = unit.finish().and_then(|own| {
                let mut image = ::core::mem::take(&mut unit.lowered.merged);
                image.extend(own)?;
                self.lowered.merged.extend(image)
            });
            if let Some(stop) = unit.lowered.stop.take().or(answer.err()) {
                self.lowered.stop.get_or_insert(stop);
            }
        }
    }
}

impl TryFrom<CraneliftFrontend>
    for (InterchangeFragment, BTreeMap<(String, String, u32), u32>)
{
    type Error = String;

    /// Lowers one crate's merged image into the records its object carries,
    /// beside the native relocation offset each MIR direct call owns, keyed
    /// by caller, callee and MIR block.
    ///
    /// Every closed atomic helper a body calls is defined here, once for the
    /// crate, and every record is ordered by symbol.
    ///
    /// # Errors
    ///
    /// Answers the first disagreement between two codegen units, or the
    /// message for a record an interchange image holds zero spellings of.
    fn try_from(mut frontend: CraneliftFrontend) -> Result<Self, String> {
        if let Some(stop) = frontend.lowered.stop.take() {
            return Err(stop);
        }
        let own = frontend.finish()?;
        let mut image = ::core::mem::take(&mut frontend.lowered.merged);
        image.extend(own)?;
        let atomics = image
            .functions
            .iter()
            .filter(|function| function.code.is_none())
            .filter_map(|function| ClosedAtomic::named(&function.name))
            .collect::<Vec<_>>();
        if !atomics.is_empty() {
            let mut helpers = CraneliftFrontend::from(frontend.isa.clone());
            helpers.namespace = String::from("polyasm.closed-atomic");
            helpers.compiler_functions =
                atomics.iter().copied().map(ClosedAtomic::name).collect();
            helpers.callable_kinds = helpers
                .compiler_functions
                .iter()
                .cloned()
                .map(|name| (name, CallableKind::Function))
                .collect();
            helpers.define_closed_atomic_helpers(&atomics).map_err(
                |error| {
                    format!(
                        "failed to define closed PolyASM atomic helper: {error}"
                    )
                },
            )?;
            image.extend(helpers.finish()?)?;
        }
        image.canonicalize()?;
        let calls = image.direct_calls();
        Ok((image.relocatable()?, calls))
    }
}

/// States one closed atomic stop as the backend error a module reports.
fn backend_error(message: String) -> ModuleError {
    ModuleError::Backend(::std::io::Error::other(message).into())
}
