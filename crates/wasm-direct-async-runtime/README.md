# wasm-direct-async-runtime

A lightweight, H/W-offloadable asynchronous runtime for `Rust`.
It is designed to minimize user-level polling and allow the kernel and hardware to perform maximum I/O operations.
It is compliant with `Rust` standards, but its usage differs from general-purpose asynchronous runtimes such as [`tokio`](https://tokio.rs/).

It uses `io-uring` for modern Linux distributions.

Not compatible with the other runtimes such as [`tokio`](https://tokio.rs/).
