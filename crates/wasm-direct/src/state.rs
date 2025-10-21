#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateMap;

impl ::wasm_direct_runtime_wasmtime::StateMap for StateMap {
    type Filesystem = ::wasm_direct_fs::Builder;
}
