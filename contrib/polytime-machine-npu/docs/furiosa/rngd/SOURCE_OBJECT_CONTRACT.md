# Ordinary source contracts for licensed PE objects

The deployment supplies a fixed ordinary PolyASM product through
`pe_object_link.source_polyasm`. The candidate HTTP product supplies marked
callers and actual executable bodies. The compiler compares those bodies before
it links an Apache-2.0 object. The gateway applies the source's scalar, extent,
and index conditions before each invocation.

Current products and deployment files:

| Model | Candidate PolyASM | Fixed ordinary library | Deployment | Stages |
|---|---|---|---|---:|
| Qwen | `/mnt/build/polytime-goal3-qwen/qwen-http.poly` | `qwen-ordinary-source-library.poly` in the same directory | `layout-source-contract.json` | 23 |
| GPT | `/mnt/build/polytime-goal3-gpt/gpt-http.poly` | `gpt-ordinary-source-library.poly` in the same directory | `layout-source-contract.json` | 297 |

The fixed libraries contain 10,356,936 and 12,787,399 bytes respectively. They
preserve the complete ordinary products, including the reachable model bodies,
constant arena, and HTTP work exports. The deployment selects model roots from
those products. Both HTTP products were emitted with zero opaque fallback bodies.
Each `gateway.json` selects its own directory's `layout-source-contract.json`.
Object, target-contract, license, and artifact-template paths select the original
goal2 products through absolute paths. Existing goal2 products retain their paths.

`contrib/polytime-fxb-compiler/src/source.rs::bind_source_contract` compares:

1. The complete relocated data arena and its read-only ranges.
2. Each paired function's parameter/return ABI and instruction count.
3. Every instruction's opcode, registers, auxiliary fields, step, wide mask,
   address fields, relocation indices/offsets, and jump-table arms.
4. Local branch destinations as instruction ordinals within paired functions.
5. Direct calls through a bijective source-record/library-record correspondence.
6. Numeric immediates on other instructions.

Symbol names select the initial library entry. Typed instructions determine the
pairing afterward. Function request hints remain placement metadata. A different
callee body, immediate, branch, register assignment, or constant arena yields a
specific record/PC diagnostic. The complete-arena condition intentionally requires
a fresh explicit library contract when the surrounding product's arena changes.

`DescriptorLowering::read` decodes this reference product once. Each licensed
`pe_object::lower_stage` requires the reference, Apache license text, and a
nonempty `source_conditions` array. It compares the closure, binds each public
port to the word ABI, and checks scalar/shape conditions before writing EDF.
Manifest extras retain library path, paired records, instruction count, arguments,
ports, and conditions. `PreparedStage.source_conditions` carries the same data to
`crates/wasm-direct-dylib-polytime/src/offload.rs::source_conditions`.

Condition schema:

```json
{"positive":{"word":18}}
{"multiple_of":[{"word":19},{"word":20}]}
{"equal":[{"input_dim":[0,1]},{"word":18}]}
{"indices":{"input":1,"upper":{"input_dim":[0,0]},"allow_negative_one":false}}
```

Relations are `positive`, `nonnegative`, `finite`, `integer`, `equal`,
`less_equal`, and `multiple_of`. Expressions are numbers, `word`, `input_dim`,
`output_dim`, `input_elements`, and binary `add/sub/mul/div`. A word declared
`{"f32":value}` is read as the low32-bit FP32 scalar; integer words retain integer
meaning. Constructor conditions use EDF bucket shapes. Invocation conditions use
actual guest shapes and words. I32 index conditions accept `[0,upper)`; a true
`allow_negative_one` additionally accepts the padding sentinel −1.

The adapter also checks guest spans, dtype widths, actual-to-bucket extents, and
fixed scalar agreement. It reads I32 elements before padding/upload. Cache index
upper extents divide the actual cache element count by `KVheads*D`. A source
failure exit travels in `PreparedRoot.guarded_exits` alongside these conditions.
The one-instruction opaque `Trap` body yields a deferred closure result. Other
failure exits retain their exact record/PC, with the library and operand conditions
owning the accepted execution domain.

The nine ordinary stage bodies and scalar domains:

| Source entry | Words read | Positive integer words | Other scalar conditions |
|---|---:|---|---|
| Qwen `first_tokenwise_separate` | 0..22 | 17:T,18:H,19:Qh,20:KVh,21:D | eps22>0; Qh multiple of KVh; D even |
| Qwen `mid_tokenwise_separate` | 0..30 | 24:T,25:H,26:I,27:Qh,28:KVh,29:D | eps30>0; Qh multiple of KVh; D even |
| Qwen `last_tokenwise_separate` | 0..19 | 14:T,15:H,16:I,17:Qwidth,18:V | eps19>0 |
| Qwen `prefill_attention` | 0..16 | 10:B,11:T=A,12:Qh,13:KVh,14:D,16:block | finite scale15; Qh multiple of KVh |
| Qwen `decode_attention` | 0..18 | 12:B,13:A,14:Qh,15:KVh,16:D,18:block | finite scale17; Qh multiple of KVh |
| GPT `gpt_first_tokenwise` | 0..22 | 17:T,18:H,19:Qh,20:KVh,21:D | eps22>0; Qh multiple of KVh; D even |
| GPT `gpt_mid_tokenwise_moe` | 0..43 | 32:T,33:H,34:I,35:Qh,36:KVh,37:D,38:E,39:active,43:block | eps40>0; finite alpha41; finite limit42≥0; active≤E; Qh/KVh integral; D even; H/I multiples of block |
| GPT `gpt_last_tokenwise_moe` | 0..32 | 22:T,23:H,24:I,25:Qwidth,26:E,27:active,28:V,32:block | eps29>0; finite alpha30; finite limit31≥0; active≤E; H/I multiples of block |
| GPT `gpt_attention` | 0..14 | 8:queries,9:A,10:Qh,11:KVh,12:D,13:queriesPerSequence | finite scale14; integral Qh/KVh and queries/queriesPerSequence |

Qwen source coordinates are
`examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs:904,941,972,1139,1168`.
GPT coordinates are
`examples/ai-inference/gpt-oss-120b/serving/src/model.rs:94,224,247,271`.
The HTTP guest imports these ordinary bodies and places a target hint on calls.
GPT HTTP arrays append cache extent at first23, mid44, and attention15; the stage
bodies retain their documented prefix ABI.

Input-content ranges, using public port ordinals:

| Entry | Index inputs and upper extent |
|---|---|
| Qwen first | ids1: embedding0.axis0; positions8: rope7.axis0 |
| Qwen mid | positions15: rope14.axis0 |
| Qwen last | Dense inputs and shape/scalar relations |
| Qwen prefill | scatter3: cache4 rows; scatter5: cache6 rows; each admits −1 |
| Qwen decode | gather3/scatter7: cache4 rows; gather5/scatter8: cache6 rows; each admits −1 |
| GPT first | ids1: embedding0.axis0; positions9: rope8.axis0; scatter10: cache11 rows with −1 |
| GPT mid | positions23: rope22.axis0; scatter24: cache25 rows with −1 |
| GPT last | Dense inputs and shape/scalar relations |
| GPT attention | gather1: cache2 rows with −1 |

Positive widths discharge divide-by-zero exits in grouped attention and packed
weights. Positive T owns Qwen's trailing-row representative subtraction. The
normalization loop bounds each local256-element array access with
`count=min(256,width-offset)`. `active≤E` and `active>0` provide a selected expert
for GPT's first selected-score access. Finite limit≥0 owns the `clamp(-limit,limit)`
domain. Qwen decode A>0 owns `A-1`; positive block owns scatter division/modulo.
Aligned source workspaces are declared by deployment arguments, while linked
objects retain their private SRAM/DRAM stack allocations.

The explicit library-object declaration owns a semantic substitution. Direct
closure comparison closes candidate-to-reference executable identity. Public
dtype/shape/mutability and private argv/copy allocations close invocation identity.
Licensed PE objects retain the original program bytes and physical arithmetic.
The source-to-PE numerical relation retains separate domain details: DPE integer
mantissa grouping and RMS partial/reduction order have richer physical rounding
rules than the ordinary FP32 recurrence. Full CPU-versus-PE arithmetic closure
for arbitrary special values remains an additional implementation condition.
The current gate supplies source identity, guarded operand domains, and explicit
licensed library pairing; model execution measurements belong to the runtime lane.

Related physical knowledge: [PE object linkage](PE_OBJECT_LINK.md),
[Qwen dtype boundaries](QWEN_DTYPE.md), [MAC arithmetic](MAC_FP32.md),
[GPT PE objects](GPT_PE_OBJECTS.md), and [prepared callsites](PREPARE_OFFLOADS.md).
