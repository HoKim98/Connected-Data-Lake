#[allow(unused_doc_comments)]
#[allow(unused_mut)]
#[allow(unused_variables)]
mod generated {
    ::wasmtime::component::bindgen!({
        exports: {
            "wasm-direct:core/metadata": async,
            "wasm-direct:proto/http-entrypoint": async,
            default: exact,
        },
        imports: {
            // WASI :: p2 (ordered)
            // "wasi:cli/environment": exact,
            "wasi:cli/exit": trappable,
            // "wasi:cli/stderr": exact,
            // "wasi:cli/stdin": exact,
            // "wasi:cli/stdout": exact,
            // "wasi:cli/terminal-input": exact,
            // "wasi:cli/terminal-output": exact,
            // "wasi:cli/terminal-stderr": exact,
            // "wasi:cli/terminal-stdin": exact,
            // "wasi:cli/terminal-stdout": exact,
            // "wasi:filesystem/preopens": exact,
            "wasi:filesystem/types": trappable,
            "wasi:http/outgoing-handler": trappable,
            "wasi:http/types": trappable,
            // "wasi:io/error": exact,
            "wasi:io/poll": async,
            "wasi:io/streams": async | trappable,
            // "wasi:random/insecure": exact,
            // "wasi:random/insecure-seed": exact,
            // "wasi:random/random": exact,
            "wasi:sockets/instance-network": trappable,
            "wasi:sockets/ip-name-lookup": trappable,
            "wasi:sockets/network": trappable,
            "wasi:sockets/tcp": trappable,
            "wasi:sockets/tcp-create-socket": trappable,
            "wasi:sockets/udp": trappable,
            "wasi:sockets/udp-create-socket": trappable,
            // this crate
            "wasm-direct:core/filesystem": async,
            "wasm-direct:proto/http": async,
            default: exact,
        },

        // Configuration of how Rust types are generated.
        //
        // This option will change how WIT types are mapped to Rust types. There
        // are a number of ways this can be done depending on the context. For
        // example a Rust `&str` is suitable to pass to an imported function but
        // an exported function receives a `String`. These both represent the
        // WIT type `string`, however.
        //
        // Type generation becomes extra-significant when aggregates come into
        // play (such as a WIT `record` or `variant`), especially when the
        // aggregate is used both in an imported function and exported one.
        //
        // There are three modes of ownership, documented here, but only one
        // can be specified.
        //
        // The default mode is "Owning" meaning that all Rust types will by
        // default contain their owned containers. For example a `record` with
        // a `string` will map to a Rust `struct` containing a `String`. This
        // maximizes the chance that types can be shared between imports and
        // exports but can come at a cost where calling an import may require
        // more allocations than necessary.
        ownership: Owning,

        // Path to parse WIT and its dependencies from. Defaults to the `wit`
        // folder adjacent to your `Cargo.toml`.
        //
        // This parameter also supports the form of a list, such as:
        // ["../path/to/wit1", "../path/to/wit2"]
        // Usually used in testing, our test suite may want to generate code
        // from wit files located in multiple paths within a single mod, and we
        // don't want to copy these files again.
        path: [
            // WASI :: p2 (ordered)
            "wit/wasi/p2/io",
            "wit/wasi/p2/clocks",
            "wit/wasi/p2/filesystem",
            "wit/wasi/p2/random",
            "wit/wasi/p2/sockets",
            "wit/wasi/p2/cli",
            "wit/wasi/p2/http",
            // this crate (ordered)
            "wit/core",
            "wit/proto",
            "wit",
        ],

        // The name of the world that bindings are being generated for. If this
        // is not specified then it's required that the package selected
        // below has a single `world` in it.
        world: "wasm-direct:bindgen/abi",
    });
}

pub use self::generated::{Abi, AbiIndices, AbiPre, exports, wasi, wasm_direct::*};
