use std::sync::OnceLock;
use clap::Parser;
use polyasm_format::options::BuildOptions;
use rustc_session::{EarlySession, Session};
use rustc_target::spec::Arch;
use self::prelude::*;

macro_rules! intrinsic_args {
    ($fx:expr, $args:expr => ($($arg:tt),*); $intrinsic:expr) => {
        #[allow(unused_parens, clippy::unused_unit)]
        let ($($arg),*) = if let [$($arg),*] = $args {
            ($(codegen_operand($fx, &($arg).node)),*)
        } else {
            bug!("wrong number of args for intrinsic {}", $intrinsic);
        };
    }
}

pub mod abi;
pub mod driver;
mod intrinsics;
mod lowering;
mod optimize;
mod packet;
mod simd;
mod slot_promote;

pub mod prelude {
    pub use rustc_codegen_cranelift::prelude::*;
    pub use crate::prelude::*;
}

pub fn build_options() -> &'static BuildOptions {
    static OPTIONS: OnceLock<BuildOptions> = OnceLock::new();
    OPTIONS.get_or_init(|| BuildOptions::parse_from(["polyasm-rust"]))
}

pub fn configure(sess: &mut EarlySession) {
    sess.extensions.insert(rustc_codegen_cranelift::extensions::Providers {
        target_triple: Some(|sess| sess.is_polyasm_target().then(|| driver::interchange_triple(sess).parse().unwrap())),
        optimize: Some(optimize::run),
        block: Some(|fx, bb, call| {
            if fx.tcx.sess.is_polyasm_target() {
                let location = if call {
                    let block = u32::try_from(bb.as_usize()).unwrap();
                    assert!(block < 0x3fff_ffff);
                    fx.bcx.func.params.ensure_base_srcloc(SourceLoc::new(0));
                    SourceLoc::new(0x4000_0000 | block)
                } else { SourceLoc::default() };
                fx.bcx.set_srcloc(location);
            }
        }),
        statement: Some(lowering::statement),
        call: Some(abi::call),
        intrinsic: Some(intrinsics::codegen),
        constant: Some(lowering::constant),
        copy_value: Some(|fx, into, from, flags| {
            if byte_vector(fx.tcx, from.layout().ty) {
                let value = from.load_scalar(fx);
                into.store(fx, value, flags);
                true
            } else { false }
        }),
        requires_address: Some(|rvalue| !matches!(rvalue, Rvalue::RawPtr(_, place) if place.projection.first() == Some(&ProjectionElem::Deref))),
        skip_drop: Some(abi::glue_leaves_the_program_unchanged),
        libcall: Some(|fx, name, signature| {
            if !fx.tcx.sess.is_polyasm_target() || name != "memcmp" { return None; }
            let signature = fx.bcx.import_signature(signature.clone());
            Some(fx.bcx.import_function(cranelift_codegen::ir::ExtFuncData {
                name: cranelift_codegen::ir::ExternalName::LibCall(cranelift_codegen::ir::LibCall::Memcmp),
                signature, colocated: false, patchable: false,
            }))
        }),
        indirect_libcall_return: Some(|sess, ty| sess.target.arch == Arch::Wasm32 && matches!(ty, types::I128 | types::F128)),
        comparison_type: Some(comparison_type),
    });
}

fn comparison_type(sess: &Session) -> Type {
    match sess.target.arch {
        Arch::AArch64 | Arch::Arm64EC | Arch::Wasm32 | Arch::Wasm64 => return types::I32,
        Arch::Avr => return types::I8,
        _ => {}
    }
    Type::int(u16::try_from(sess.target.pointer_width).unwrap()).unwrap()
}

pub fn byte_vector<'tcx>(tcx: TyCtxt<'tcx>, ty: Ty<'tcx>) -> bool {
    if !ty.is_simd() || !tcx.sess.is_polyasm_target() { return false; }
    let (count, lane) = ty.simd_size_and_type(tcx);
    count == 16 && matches!(lane.kind(), ty::Int(IntTy::I8) | ty::Uint(UintTy::U8))
}
