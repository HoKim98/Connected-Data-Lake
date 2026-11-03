use rustc_codegen_llvm::builder::Builder;
use rustc_codegen_llvm::llvm::{Attribute, Context, Value};
use rustc_codegen_ssa::traits::*;
use rustc_session::EarlySession;

use crate::ssa::{PolyasmBuilderMethods, PolyasmFunction, PolyasmTerminator};

mod intrinsic;
mod packet;
pub mod publish;

unsafe extern "C" {
    fn LLVMGetEnumAttributeKindForName(name: *const u8, length: usize) -> u32;
    fn LLVMRemoveEnumAttributeAtIndex(function: &Value, index: u32, kind: u32);
    fn LLVMRemoveCallSiteEnumAttribute(call: &Value, index: u32, kind: u32);
    fn LLVMCreateEnumAttribute(context: &Context, kind: u32, value: u64) -> &Attribute;
    fn LLVMAddAttributeAtIndex(function: &Value, index: u32, attribute: &Attribute);
    fn LLVMAddCallSiteAttribute(call: &Value, index: u32, attribute: &Attribute);
}

fn remove(value: &Value, name: &str, call: bool) {
    unsafe {
        let kind = LLVMGetEnumAttributeKindForName(name.as_ptr(), name.len());
        if call {
            LLVMRemoveCallSiteEnumAttribute(value, u32::MAX, kind);
        } else {
            LLVMRemoveEnumAttributeAtIndex(value, u32::MAX, kind);
        }
    }
}

fn add(context: &Context, value: &Value, name: &str, call: bool) {
    unsafe {
        let kind = LLVMGetEnumAttributeKindForName(name.as_ptr(), name.len());
        let attribute = LLVMCreateEnumAttribute(context, kind, 0);
        if call {
            LLVMAddCallSiteAttribute(value, u32::MAX, attribute);
        } else {
            LLVMAddAttributeAtIndex(value, u32::MAX, attribute);
        }
    }
}

impl<'a, 'll, 'tcx> PolyasmBuilderMethods<'a, 'tcx> for Builder<'a, 'll, 'tcx> {
    fn preserve_polyasm_callable(&mut self, function: &'ll Value) {
        for name in ["alwaysinline", "inlinehint", "minsize", "optsize"] {
            remove(function, name, false);
        }
        add(self.llcx, function, "noinline", false);
        add(self.llcx, function, "optnone", false);
    }

    fn request_polyasm_call(&mut self, call: &'ll Value, function: &'ll Value, property: &str, architecture: &str) {
        let kind = self.cx.get_md_kind_id("polyasm.request");
        let property = self.cx.create_metadata(property.as_bytes());
        let architecture = self.cx.create_metadata(architecture.as_bytes());
        self.cx.set_metadata_node(call, kind, &[property, architecture]);
        self.preserve_polyasm_callable(function);
        for name in ["alwaysinline", "inlinehint"] {
            remove(call, name, true);
        }
        add(self.llcx, call, "noinline", true);
    }
}

pub fn configure(sess: &mut EarlySession) {
    sess.extensions.insert(rustc_codegen_llvm::extensions::Providers {
        intrinsic: intrinsic::intrinsic,
        call: |fx, helper, bx, func, args, destination, target, unwind, source, kind, mergeable| {
            crate::ssa::codegen_encoded_ebpf(fx, helper, bx, func, args, destination, target, source, mergeable)
                .or_else(|| fx.codegen_polyasm_static_bind(helper, bx, func, args, destination, target, source, kind, mergeable))
                .or_else(|| fx.codegen_polyasm_static_invoke(helper, bx, func, args, destination, target, unwind, source, kind, mergeable))
                .or_else(|| fx.codegen_polyasm_witness_marker(helper, bx, func, args, destination, target, source, kind, mergeable))
        },
        call_attrs: |bx, fx, helper, instance, call, function| {
            if let Some((property, architecture)) = helper.polyasm_call_request(fx, instance) {
                bx.request_polyasm_call(call, function, property.as_str(), architecture.as_str());
            }
        },
        function_attrs: |cx, instance, function| {
            if (packet::PacketCx { tcx: cx.tcx }).may_exit_packet(instance) {
                remove(function, "nounwind", false);
            }
        },
        callsite_attrs: |bx, instance, call| {
            if (packet::PacketCx { tcx: bx.tcx }).may_exit_packet(instance) {
                remove(call, "nounwind", true);
            }
        },
    });
}
