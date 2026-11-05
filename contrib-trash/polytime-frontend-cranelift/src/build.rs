//! Raising one source unit into Cranelift IR, and handing it to the mid-end.
//!
//! Every local is a `Variable`, so `cranelift-frontend` constructs the SSA form
//! and every local stays out of the frame. What the mid-end then does to that
//! form (forwarding a load from the store that reached it, numbering two equal
//! addresses as one, lifting an invariant out of a loop) is Cranelift's
//! decision rather than this module's, which is exactly why the emitted code
//! is worth asserting on.

use ::alloc::vec::Vec;
use ::cranelift_codegen::{
    Context,
    control::ControlPlane,
    ir::{
        AbiParam, ExtFuncData, ExternalName, Function, InstBuilder, MemFlagsData,
        Signature, UserExternalName, UserFuncName, condcodes::IntCC,
    },
    isa::{self, CallConv, OwnedTargetIsa},
    settings::{self, Configurable},
};
use ::cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, U64Primitive},
};

pub(crate) use crate::consts::polysrc::{RECORD_NAMESPACE, WORD};
use crate::{
    options::CraneliftFrontendOptions,
    source::{Record, Statement, Unit},
};

fn alias_region(
    name: &str,
    function: &mut Function,
) -> Result<Option<::cranelift_codegen::ir::AliasRegion>> {
    use ::cranelift_codegen::ir::AliasRegionData;

    let (user_id, description) = match name {
        "none" => return Ok(None),
        "heap" => (1, "heap"),
        "table" => (2, "table"),
        "vmctx" => (3, "vmctx"),
        _ => bail!(
            InvalidInput,
            "an alias region outside the known regions is named"
        ),
    };
    Ok(Some(function.dfg.alias_regions.insert(AliasRegionData {
        user_id,
        description: description.into(),
    })))
}

/// Answers the memory flags every guest access is lowered under.
pub(crate) fn flags(options: &CraneliftFrontendOptions, function: &mut Function) -> Result<MemFlagsData> {
    let mut flags =
        MemFlagsData::new().with_alias_region(alias_region(&options.alias_region, function)?);
    if options.notrap_accesses {
        flags = flags.with_notrap();
    }
    Ok(flags)
}

/// Answers the ISA whose mid-end pipeline a raised function is optimized
/// under.
#[::wasm_direct_core::tracing::instrument(
    name = "clif_target",
    level = Level::INFO,
    skip(options),
    err(Display),
)]
pub(crate) fn target(
    options: &CraneliftFrontendOptions,
) -> Result<OwnedTargetIsa> {
    if !isa::ALL_ARCHITECTURES.contains(&options.isa.as_str()) {
        bail!(
            InvalidInput,
            "an ISA outside this build's architectures is asked for"
        )
    }
    let mut shared = settings::builder();
    let mut set = |name: &str, value: &str| -> Result<()> {
        match shared.set(name, value) {
            Ok(()) => Ok(()),
            Err(_) => {
                bail!(InvalidInput, "Cranelift stops at the setting {name}")
            }
        }
    };
    set("opt_level", &options.opt_level)?;
    set(
        "enable_verifier",
        if options.ir_checks { "true" } else { "false" },
    )?;
    set(
        "enable_probestack",
        if options.probestack { "true" } else { "false" },
    )?;
    let builder = match isa::lookup_by_name(&options.isa) {
        Ok(builder) => builder,
        Err(_) => {
            bail!(
                Unsupported,
                "the ISA {} stands outside this build",
                options.isa
            )
        }
    };
    match builder.finish(settings::Flags::new(shared)) {
        Ok(isa) => Ok(isa),
        Err(_) => {
            bail!(Unsupported, "the ISA stops at the settings it is given")
        }
    }
}

/// Answers the signature every record is entered through.
pub(crate) fn signature() -> Signature {
    let mut signature = Signature::new(CallConv::Fast);
    signature.params.push(AbiParam::new(WORD));
    signature.returns.push(AbiParam::new(WORD));
    signature
}

struct Raiser<'a> {
    builder: FunctionBuilder<'a>,
    flags: MemFlagsData,
    locals: Vec<Variable>,
    options: &'a CraneliftFrontendOptions,
    terminated: bool,
    unit: &'a Unit,
}

impl<'a> Raiser<'a> {
    fn local(&mut self, index: usize) -> Result<Variable> {
        match self.locals.get(index) {
            Some(variable) => Ok(*variable),
            None => {
                bail!(
                    InvalidInput,
                    "a statement named a local every statement left undefined"
                )
            }
        }
    }

    #[inline]
    fn read(&mut self, index: usize) -> Result<::cranelift_codegen::ir::Value> {
        let variable = self.local(index)?;
        Ok(self.builder.use_var(variable))
    }

    #[inline]
    fn write(
        &mut self,
        index: usize,
        value: ::cranelift_codegen::ir::Value,
    ) -> Result<()> {
        let variable = self.local(index)?;
        self.builder.def_var(variable, value);
        Ok(())
    }

    fn callee(
        &mut self,
        name: &str,
    ) -> Result<::cranelift_codegen::ir::FuncRef> {
        let index = match self.unit.resolve(name) {
            Some(index) => index,
            None => {
                bail!(
                    InvalidInput,
                    "a call named a record every declaration leaves out"
                )
            }
        };
        let Some(ordinal) = u32::try_from_usize(index) else {
            bail!(
                InvalidInput,
                "a unit names more records than an ordinal counts"
            )
        };
        let signature = self.builder.func.import_signature(signature());
        let name = self.builder.func.declare_imported_user_function(
            UserExternalName {
                namespace: RECORD_NAMESPACE,
                index: ordinal,
            },
        );
        Ok(self.builder.func.import_function(ExtFuncData {
            name: ExternalName::user(name),
            signature,
            colocated: true,
            patchable: false,
        }))
    }

    fn word_copy(
        &mut self,
        destination: usize,
        destination_offset: i32,
        source: usize,
        source_offset: i32,
        bytes: u32,
    ) -> Result<()> {
        let width = self.options.copy_word_bytes;
        if width == 0 || !bytes.is_multiple_of(width) {
            bail!(InvalidInput, "a copy spans a partial word")
        }
        let flags = self.flags;
        for word in 0..(bytes / width) {
            let step = match i32::try_from(word * width) {
                Ok(step) => step,
                Err(_) => bail!(InvalidInput, "a copy runs past a word offset"),
            };
            let base = self.read(source)?;
            let value = self.builder.ins().load(
                WORD,
                flags,
                base,
                source_offset.wrapping_add(step),
            );
            let into = self.read(destination)?;
            self.builder.ins().store(
                flags,
                value,
                into,
                destination_offset.wrapping_add(step),
            );
        }
        Ok(())
    }

    fn scan(
        &mut self,
        destination: usize,
        address: usize,
        offset: i32,
        length: u32,
        needle: u8,
    ) -> Result<()> {
        let index = self.builder.declare_var(WORD);
        let count = self.builder.declare_var(WORD);
        let zero = self.builder.ins().iconst(WORD, 0);
        self.builder.def_var(index, zero);
        self.builder.def_var(count, zero);

        let header = self.builder.create_block();
        let body = self.builder.create_block();
        let exit = self.builder.create_block();
        self.builder.ins().jump(header, &[]);

        self.builder.switch_to_block(header);
        let current = self.builder.use_var(index);
        let carry = self.builder.ins().icmp_imm(
            IntCC::UnsignedLessThan,
            current,
            i64::from(length),
        );
        self.builder.ins().brif(carry, body, &[], exit, &[]);

        self.builder.switch_to_block(body);
        let flags = self.flags;
        let base = self.read(address)?;
        let current = self.builder.use_var(index);
        let cell = self.builder.ins().iadd(base, current);
        let byte = self.builder.ins().uload8(WORD, flags, cell, offset);
        let hit =
            self.builder
                .ins()
                .icmp_imm(IntCC::Equal, byte, i64::from(needle));
        let hit = self.builder.ins().uextend(WORD, hit);
        let total = self.builder.use_var(count);
        let total = self.builder.ins().iadd(total, hit);
        self.builder.def_var(count, total);
        let stepped = self.builder.ins().iadd_imm(current, 1);
        self.builder.def_var(index, stepped);
        self.builder.ins().jump(header, &[]);

        self.builder.switch_to_block(exit);
        let total = self.builder.use_var(count);
        self.write(destination, total)
    }

    fn repeat(&mut self, count: u64, body: &[Statement]) -> Result<()> {
        if count <= self.options.unroll_limit {
            for _ in 0..count {
                if self.terminated {
                    break;
                }
                self.statements(body)?;
            }
            return Ok(());
        }
        let counter = self.builder.declare_var(WORD);
        let zero = self.builder.ins().iconst(WORD, 0);
        self.builder.def_var(counter, zero);

        let header = self.builder.create_block();
        let inner = self.builder.create_block();
        let exit = self.builder.create_block();
        self.builder.ins().jump(header, &[]);

        self.builder.switch_to_block(header);
        let current = self.builder.use_var(counter);
        let carry = self.builder.ins().icmp_imm(
            IntCC::UnsignedLessThan,
            current,
            count.to_i64(),
        );
        self.builder.ins().brif(carry, inner, &[], exit, &[]);

        self.builder.switch_to_block(inner);
        self.statements(body)?;
        if self.terminated {
            self.terminated = false;
        } else {
            let current = self.builder.use_var(counter);
            let stepped = self.builder.ins().iadd_imm(current, 1);
            self.builder.def_var(counter, stepped);
            self.builder.ins().jump(header, &[]);
        }

        self.builder.switch_to_block(exit);
        Ok(())
    }

    fn statements(&mut self, body: &[Statement]) -> Result<()> {
        for statement in body {
            if self.terminated {
                break;
            }
            self.statement(statement)?;
        }
        Ok(())
    }

    fn statement(&mut self, statement: &Statement) -> Result<()> {
        match statement {
            Statement::Constant { destination, value } => {
                let value = self.builder.ins().iconst(WORD, *value);
                self.write(*destination, value)
            }
            Statement::Add {
                destination,
                left,
                right,
            } => {
                let left = self.read(*left)?;
                let right = self.read(*right)?;
                let sum = self.builder.ins().iadd(left, right);
                self.write(*destination, sum)
            }
            Statement::Load {
                destination,
                address,
                offset,
            } => {
                let flags = self.flags;
                let base = self.read(*address)?;
                let value = self.builder.ins().load(WORD, flags, base, *offset);
                self.write(*destination, value)
            }
            Statement::Store {
                address,
                offset,
                source,
            } => {
                let flags = self.flags;
                let base = self.read(*address)?;
                let value = self.read(*source)?;
                self.builder.ins().store(flags, value, base, *offset);
                Ok(())
            }
            Statement::Copy {
                destination,
                destination_offset,
                source,
                source_offset,
                bytes,
            } => self.word_copy(
                *destination,
                *destination_offset,
                *source,
                *source_offset,
                *bytes,
            ),
            Statement::Scan {
                destination,
                address,
                offset,
                length,
                needle,
            } => self.scan(*destination, *address, *offset, *length, *needle),
            Statement::Call {
                destination,
                callee,
                argument,
            } => {
                let reference = self.callee(callee)?;
                let argument = self.read(*argument)?;
                let call = self.builder.ins().call(reference, &[argument]);
                let Some(answer) =
                    self.builder.inst_results(call).first().copied()
                else {
                    bail!(InvalidData, "a call answered zero values")
                };
                self.write(*destination, answer)
            }
            Statement::Repeat { count, body } => self.repeat(*count, body),
            Statement::Return { source } => {
                let value = self.read(*source)?;
                self.builder.ins().return_(&[value]);
                self.terminated = true;
                Ok(())
            }
        }
    }
}

/// Raises one record into Cranelift IR and hands it to Cranelift's mid-end.
///
/// The answer is the optimized function, so everything a reader takes from
/// the lowered code is decided by the mid-end rather than by the raising.
#[::wasm_direct_core::tracing::instrument(
    name = "clif_raise",
    level = Level::INFO,
    skip(unit, record, options, isa),
    err(Display),
)]
pub(crate) fn raise(
    unit: &Unit,
    record: &Record,
    index: usize,
    options: &CraneliftFrontendOptions,
    isa: &dyn ::cranelift_codegen::isa::TargetIsa,
) -> Result<Function> {
    let Some(ordinal) = u32::try_from_usize(index) else {
        bail!(
            InvalidInput,
            "a unit names more records than an ordinal counts"
        )
    };
    let mut function = Function::with_name_signature(
        UserFuncName::user(RECORD_NAMESPACE, ordinal),
        signature(),
    );
    let mut context = FunctionBuilderContext::new();
    let flags = flags(options, &mut function)?;
    {
        let mut builder = FunctionBuilder::new(&mut function, &mut context);
        let entry = builder.create_block();
        builder.append_block_params_for_function_params(entry);
        builder.switch_to_block(entry);
        let Some(parameter) = builder.block_params(entry).first().copied()
        else {
            bail!(InvalidData, "a record takes zero window parameters")
        };
        let mut locals = Vec::with_capacity(record.locals());
        for _ in 0..record.locals() {
            locals.push(builder.declare_var(WORD));
        }
        let mut raiser = Raiser {
            builder,
            flags,
            locals,
            options,
            terminated: false,
            unit,
        };
        raiser.write(0, parameter)?;
        raiser.statements(record.body())?;
        if !raiser.terminated {
            let zero = raiser.builder.ins().iconst(WORD, 0);
            raiser.builder.ins().return_(&[zero]);
        }
        raiser.builder.seal_all_blocks();
        raiser.builder.finalize(isa.frontend_config());
    }
    let mut context = Context::for_function(function);
    let mut plane = ControlPlane::default();
    match context.optimize(isa, &mut plane) {
        Ok(()) => Ok(context.func),
        Err(_) => bail!(Unsupported, "the mid-end stops at a raised record"),
    }
}

/// Names the record one external name reaches.
pub(crate) fn record_of(
    function: &Function,
    name: &ExternalName,
) -> Option<u32> {
    match name {
        ExternalName::User(reference) => function
            .params
            .user_named_funcs()
            .get(*reference)
            .filter(|external| external.namespace == RECORD_NAMESPACE)
            .map(|external| external.index),
        _ => None,
    }
}
