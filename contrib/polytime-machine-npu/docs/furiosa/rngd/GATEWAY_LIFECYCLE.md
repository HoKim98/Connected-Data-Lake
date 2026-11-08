# Gateway deployment lifecycle

`crates/wasm-direct-dylib-polytime/src/offload.rs` moves each image's deployment through one phase at a time. A bound call runs on the device in `serving` and runs its CPU body in every other phase.

| Phase       | Entered by                                                                                                                                      | Work                                                              |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `profiling` | open, with zero stored profile and zero hint                                                                                                    | the first answered work ranks candidates by CPU time              |
| `observing` | ranking, a stored profile or a hint                                                                                                             | the first call of each new bucket is traced and captured          |
| `planning`  | an answered work that traced no new bucket of a callee computing operator rows, once a bucket exists, or the fourth such work (`OBSERVE_WORKS`) | runtime-word classes, stage plans, EDF compile                    |
| `deploying` | compiled stages                                                                                                                                 | polylogy plan and deploy, backend open, EDF load                  |
| `admitting` | opened groups                                                                                                                                   | captured calls replay on the device against CPU bytes             |
| `serving`   | one or more admitted stages                                                                                                                     | admitted buckets run on the device                                |
| `cpu`       | zero admitted stages or a load fault                                                                                                            | the executor drops, groups return to polylogy, touched pages open |

## Candidates

`offload/discover.rs` roots every record a direct call enters and every record only an indirect call enters whose closure carries an operator row (`source::addressed_records`, `source::computes_rows`): a model's `forward`, which the guest's program table calls through a function pointer, roots its own candidate. Such a root takes every indirect call site of the image (`SourcePlan::of_entered_roots`). The trace of `forward` steps through the model call and the LM head, so one stage answers a whole decode or prefill step. A buffer the call returns inside a returned buffer (each tensor of the `Vec<Storage>` that `forward` answers) is a fresh port of its own: its place names the containing port's word past the call's words (`trace::FreshTrace::inside`, `fresh_layout`); the runtime allocates every fresh port before it writes their addresses, the capture reads a nested address once its container's is known, and admission clears each side's nested address slots.

## Profile

The warm-up profile (`offload/profile.rs`) times each bound call from its arrival to the arrival of a call outside its closure, a host call or the work's answer. An operator row returns every innermost open call whose closure carries zero operator rows (`profile::row`, entered from `operator.rs`), so a row's host kernel time joins the call that computes it. The time an observation spends tracing and capturing a call leaves every open call's clock (`profile::exclude`), so the profile the warm-up stores again at its end ranks by CPU-lane time and the next process binds the same candidates.

## Observation

- A selected candidate whose closure computes zero operator rows keeps its CPU body untraced: a command schedule holds rows.
- A traced bucket that differs from every held bucket of its variant in value words moving by two or more amounts carries call data in its key (a prompt's token ids, for one): the words one position sets (the end, a mask extent, a mask stride) move by one amount and count once (`offload.rs::value_changes`), and a runtime word stands for one such amount alone, so the callee yields, its buckets leave the plan and the calls inside it take their own observation (`offload.rs::yields`).
- A stop whose cause lies in the rows the stopped call computes (row-written bytes, a row the units leave unlowered: `ENCLOSED_STOPS`) is the verdict of every untraced candidate enclosing that call (`enclose_stop`).

## Records

- `artifacts/fxb/<poly key>/phase.json`: each phase with its offset from open, `answers`, `device_calls`, `cpu_calls`, `read_only_h2d_bytes`, `other_h2d_bytes`; written per phase and per power-of-two served work.
- stderr: `Polytime phase <name> after <s> s`; per served work its device calls, CPU-body calls and H2D bytes.
- The runner `experiment --goal 3` measures its gateway arm at `serving`.

## Planning and device state

- A plan that writes zero ports keeps its CPU body; a load fault naming `polytime-<ordinal>.edf` takes every stage of its callee variant and the rest compile again.
- A lowering stop naming `stage-<ordinal>` takes that stage, one naming `device callable <record>` takes every stage entered at that record (the root's stages where zero stages enter it), and any other stop takes the stages entered at its root (`failed_stages`); each stop takes every stage of the same callee variant, and the rest compile again.
- Admission replays each capture twice; inputs of 64 KiB or more whose live bytes equal the capture read the first replay's device copy. A stage serves when both agree and the faster call beats the CPU body's call.
- Each traced bucket keeps the callees of the candidate calls open around it (`BucketObserved::within`). A callee's captures replay after the captures of every callee whose calls held them, and a capture taken inside a call of a callee whose every capture ran on the device stays off the card with its plan in standby, out of `served` and unreplayed: the covering stage answers that call (`admission.rs::admit`, `Deployed::standby`). When the covering callee answers `ANSWERED_CALLS` calls in a row with its CPU body and runs its CPU body for good, the standby stages of the calls inside it serve (`offload.rs::answered`). The Qwen2.5-0.5B-Instruct `repeat_kv` and `apply_rotary_emb` stages inside `Qwen2Model::forward` stop the PE queue on both clusters when they replay, and a failed reopen afterwards takes the cards from every admitted stage; with the rule, the 16 `Qwen2Model::forward` stages and the LM head admit in 8 s and the 37 captures inside them stand by (`benchmarks/rngd-qwen-gateway-*`). The GPT-OSS-20B `DecoderLayer::forward` stage admits on two clusters and answers its serving calls with the CPU body; its `Linear::forward` and `Packed::project` stages stand by and then serve 1252 device calls a request (ITL 52.4 ms).
- A host-updated input of 64 KiB or more that two calls meet unchanged seals; later calls read its device copy until a host write.
- A fresh port's device tensor stands for its guest allocation (identity = guest address): a fresh port holding no other fresh buffer's address stays on the device like a guest output, and the next call's input of the same allocation (a KV cache the guest keeps in its state map) reads the device tensor. A guest free of a device-held allocation retires its tensor; retired buffers join a spare pool in retire order, and a new tensor takes the earliest spare set of its kind and size, else the earliest one wide enough, before the arena grows (`ResidentProgram::retire`, `allocate_tensor`): a request's tensors the guest allocates in the order it freed the last request's (its KV cache) take the buffers their predecessors held, so an exact bucket's invocation words for them hold and its relocation groups keep their fields.
- Each plan group queues its own device calls; the end of an answered work completes every queue side by side (`offload/groups.rs`). `ResidentProgram::moved` counts H2D bytes by declared residency.
- A replica's pages open after its replay; the last work on an observed guest memory stops the deployment at its next phase and joins its thread.
- A device call the PE answers with `rows::TRAPPED` (a row guard outside its range) runs its CPU body: the device bytes its ports cover come back to the host and every identity the call writes leaves the device (`offload.rs::hand_back`). The resident runtime carries the PE answer as the OS error of its status beside the PE report.

## Entry and allocations

- A call whose argument words pass one PE frame (`wire::FRAME_ARGV`, 122) writes them to the task's HBM buffer; the frame carries `[wire::ARGV_MARKER, count]` with one copy record into `wire::ARGV_AREA`, where the PE hands them to the task (`RngdSession::spill_argv`, `pe_bootstrap` `argv_ready`). The buffer keeps the words of its last upload, and a call with the same words reuses it without an upload; changed words reach the buffer inside the chip's input transfer batch (`RngdSession::argv_transfer`). A run of several tasks carries each task's copy record inside that task's RUN frame on every PE of its group, so the copies and the runs take one PE batch (`RngdSession::run_tasks_with_copies`).
- The task entry builds each argument structure's image in linear memory, writes field words into their parents and loads a register-protocol callee's argument registers (`descriptor::arguments_entry`); a words-protocol callee takes the word array in register 0.
- Allocator entry points the closure calls take bodies (`lower::rngd::fresh`): an allocation the caller receives goes to a fresh output port, every other one to an arena in linear memory the entry empties per call.
- The runtime places each fresh port in a guest allocation by the image's own allocator (`trace::Tracer::allocate`), copies the port back and writes the guest address where the CPU body leaves it; a replay allocates in its replica.
- A polyasm32 stage reaches its ports through 32-bit offsets from its linear-memory base (4 GiB); polyasm64 stages reach any port.
