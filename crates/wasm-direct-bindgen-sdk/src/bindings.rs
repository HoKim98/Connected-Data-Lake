mod generated {
    macro_rules! generate {
        (
            {$(
                $key:ident : $value:tt ,
            )*}
        ) => {
            ::wit_bindgen::generate!({
                $(
                    $key: $value,
                )*

                // A list of "features" which correspond to WIT features to activate
                // when parsing WIT files. This enables `@unstable` annotations showing
                // up and having bindings generated for them.
                //
                // By default this is an empty list.
                features: [],

                // Indicates that all interfaces not present in `with` should be assumed
                // to be marked with `generate`.
                generate_all,

                // Whether to generate unused `record`, `enum`, `variant` types.
                // By default, they will not be generated unless they are used as input
                // or return value of a function.
                generate_unused_types: true,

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
                ],

                // Indicates whether the `export!` macro is `pub` or just `pub(crate)`.
                //
                // This defaults to `false`.
                pub_export_macro: true,

                // Emits `#[cfg(feature = "std")]` around `impl Error for ... {}` blocks
                // for generated types. This is a niche option that is only here to
                // support the standard library itself depending on this crate one day.
                std_feature,

                // The name of the world that bindings are being generated for. If this
                // is not specified then it's required that the package selected
                // below has a single `world` in it.
                world: "wasm-direct:proto/http-app",
            });
        };
    }

    #[cfg(not(feature = "async"))]
    generate!({});

    #[cfg(feature = "async")]
    generate!({
        async: [
            // "wasm-direct:proto/http@0.1.0#[method]response.body",
            "wasm-direct:proto/http-entrypoint@0.1.0#entrypoint",
        ],
    });
}

pub use self::generated::{export, exports, wasm_direct::*};
