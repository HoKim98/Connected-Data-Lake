//! Every constant this crate defines.

/// Constants of [`crate::bench`].
#[cfg(feature = "bench")]
pub(crate) mod bench {
    /// The kernel file that drops the page, dentry and inode caches.
    pub(crate) const DROP: &str = "/proc/sys/vm/drop_caches";

    /// The request [`DROP`] takes to drop every cache.
    pub(crate) const ASKED: &[u8] = b"3\n";

    /// The guest package measured when a request names neither a path nor a
    /// package.
    pub(crate) const DEFAULT_PACKAGE: &str =
        "wasm-direct-example-polyasm-bench-guest";

    /// The features [`DEFAULT_PACKAGE`] is built with as a native library.
    pub(crate) const DEFAULT_FEATURES: &str = "unwind";
}

/// Constants of [`crate::bench_http`].
#[cfg(feature = "bench-http")]
pub(crate) mod bench_http {
    /// The trailing bytes one chunk of any chunked encoding ends with.
    pub(crate) const TRAILING: &[u8; 2] = b"\r\n";

    /// The chunk extension every streaming payload chunk carries.
    pub(crate) const CHUNK_SIGNATURE: &str = ";chunk-signature=";

    /// The number of hexadecimal digits one `HMAC-SHA256` signature is
    /// written with: two per signature byte.
    pub(crate) const SIGNATURE_LENGTH: usize =
        2 * ::core::mem::size_of::<[u8; 32]>();

    /// The bytes one streaming payload chunk adds around its own data: the
    /// signature extension and the two `CRLF`s, the length itself aside.
    pub(crate) const CHUNK_OVERHEAD: usize =
        CHUNK_SIGNATURE.len() + SIGNATURE_LENGTH + 2 * TRAILING.len();

    /// The maximum number of headers one response carries.
    pub(crate) const MAX_HEADERS: usize = 64;

    /// The number of bytes one header-section read asks for.
    pub(crate) const READ_SIZE: u64 = 1 << 16;

    /// The `x-amz-content-sha256` value selecting a streaming signed payload.
    ///
    /// The `services/s3` object routes accept this payload declaration alone
    /// on a write, so an object write carrying a body defaults to it.
    pub(crate) const STREAMING_PAYLOAD: &str =
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
}

/// Constants of [`crate::gateway`].
pub(crate) mod gateway {
    /// The namespace of the HTTP work a guest publishes.
    pub(crate) const NAMESPACE: &str = "rpc";

    /// The name of the HTTP work a guest publishes.
    pub(crate) const NAME: &str = "http";
}

/// Constants of [`crate::machine`].
#[cfg(feature = "machine-targets")]
pub(crate) mod machine {
    /// Alignment of the initial PolyASM stack offset used by the GPU
    /// launcher.
    pub(crate) const GPU_STACK_ALIGNMENT: u64 = 16;

    /// The object buffer one machine emits its artifact into.
    pub(crate) const OBJECT_BYTES: usize = 16 << 20;

    /// The header line every `PERF.csv` machine benchmark table starts with.
    pub(crate) const PERF_HEADER: &str = concat!(
        "date,guest,lane,rustc,toolchain,case,lower_ns,estimate_ns,upper_ns,",
        "samples,measurement_s,poly_md5,so_md5,outcome\n",
    );

    /// Constants of [`crate::machine::ubpf`].
    pub(crate) mod ubpf {
        /// Includes every reachable record, the selected entry function
        /// among them.
        pub(crate) const UBPF_INSTRUCTION_CAPACITY: usize = 8192;
    }

    /// Constants of [`crate::machine::vm`].
    pub(crate) mod vm {
        /// The captured output one CPU guest execution keeps at most.
        pub(crate) const OUTPUT_BYTES: usize = 16 << 20;
    }
}
