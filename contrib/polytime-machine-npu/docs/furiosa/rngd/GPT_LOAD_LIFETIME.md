# GPT checkpoint descriptor lifetime

`checkpoint::load_and_hold` reads15 checkpoint files into the ordinary
resident model. The file owner then awaits `Inventory::close` before publishing
the model. `close` consumes each owned descriptor through `File::close().await`.
The serving task yields while the host completes each close operation.

The guest build selects the fallback `OwnedFd::drop` branch in
`crates/wasm-direct-core/src/fd.rs`. That branch uses `future::block_on`.
Dropping a populated inventory inside the HTTP task reached its synchronous
wait after all model tensors had loaded.

On the64vCPU/104GiB VM, the process held66,512,612KiB RSS at this boundary.
The live PE state showed active0, task297/LOAD, and execution counters0.
CPU sampling attributed99.33% to `Vec<File>` destruction at offset0x372;
the generated instruction at that location was a self-branch.

Read the ownership boundary and its explicit async transition:

```sh
sed -n '160,190p' examples/ai-inference/gpt-oss-120b/guest/src/checkpoint.rs
sed -n '316,334p' examples/ai-inference/gpt-oss-120b/guest/src/checkpoint/assets.rs
sed -n '211,246p' crates/wasm-direct-core/src/fd.rs
```

Publication follows successful descriptor closure. The retained model owns
the tensor arrays; subsequent stage calls borrow those arrays.
