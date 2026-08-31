mod embedded_graph;
mod entry_evidence;
mod execution;
mod lane_evidence;
mod module_contract;
mod report;
mod runtime_contract;
mod scope_contract;
mod source_contract;

pub(super) use self::execution::assert_one_reachable_mixed_run;
pub(super) use self::module_contract::assert_mixed_module;
pub(super) use self::scope_contract::{
    assert_automatic_scopes_exact, assert_compiler_markers_erased,
    decode_executable, is_direct_source_function,
};
pub(super) use self::source_contract::{
    assert_no_wrapper_sidecar, assert_single_cfg_macro_free_lib,
};

pub(super) fn specialized_reinterpret_entry_block(
    module: &::polyasm::Module,
    lowered: &::polytime_compiler::graph::Module,
    specialized: &::polytime_compiler::graph::Module,
) -> u32 {
    embedded_graph::specialized_function_block(
        module,
        lowered,
        specialized,
        "polyasm_entry",
        "wasm_only_bits",
        embedded_graph::OperationAnchor::Reinterpret {
            order: crate::test_support::ByteOrder::Little,
            ty: crate::test_support::GraphValueType::U32,
        },
    )
    .entry_block
}
