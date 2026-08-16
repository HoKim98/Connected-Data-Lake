use polyasm_runtime::{
    WasmArtifact, WasmExecutionProfile, WasmMemoryProtection,
    WasmProtectionPlan,
};

#[test]
fn memory_protection_comparison_types_are_public() {
    let _: Option<WasmArtifact> = None;
    let profile = WasmExecutionProfile::default();
    let plan = WasmProtectionPlan::default();
    assert_eq!(
        WasmMemoryProtection::default(),
        WasmMemoryProtection::Automatic
    );
    assert_eq!(profile.runtime_ticks(), 0);
    assert_eq!(plan.elided_memory_guards(), 0);
    assert_eq!(plan.retained_memory_guards(), 0);
}
