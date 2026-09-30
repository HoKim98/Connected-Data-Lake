# Source-linked PE objects with a native BF16 greedy stage

The compiler selects a lowering route for each source-bound stage. A stage with `pe_object` links an Apache-2.0 physical object through its marked Rust entry and public argument contract. A stage with ordinary `inputs`, `outputs`, and `arguments` emits a new EDF from the typed PolyASM closure. The mixed Qwen and GPT builds below add newly emitted PE/VPU greedy selection to the previously executed object-linked models.

## 1. Concrete builds and source roots

All repository paths start at `/home/h/Library/Connected-Data-Lake`. `C` below means `contrib/polytime-fxb-compiler/src`.

| Item | Qwen | GPT legacy |
|---|---|---|
| Portable source | `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs` | `examples/ai-inference/gpt-oss-120b/serving/src/model.rs` |
| First-maximum leaf | `first_argmax`, line 812 | `gpt_first_argmax`, line 397 |
| Public entry | `greedy_sample`, line 833 | `gpt_greedy_sample`, line 413 |
| PolyASM | `/mnt/build/polytime-goal2-qwen/qwen-final-bf16-whole-dpe.poly` | `/mnt/build/polytime-goal2-gpt/gpt-source-greedy.poly` |
| PolyASM bytes | 8,403,353 | 8,331,813 |
| Root / leaf records | 3080 / 1070 | 3060 / 1089 |
| Root parameters / typed steps | 1 / 148 | 1 / 148 |
| Reachable closure | `[1070,3080]` | `[1089,3060]` |
| Existing licensed / new native EDFs | 23 / 5 | 297 / 7 |
| Total EDFs / ZIP members | 28 / 29 | 304 / 305 |
| Tokenwise-bucket FXB bytes | 12,338,127 | 949,237,561 |
| Checkpoint catalog tensors | 291 | 687 |

Qwen sampler buckets preserve last-stage order `128,1024,2048,3072,4096`. GPT legacy buckets preserve `4,8,16,256,32,64,512`. Each bucket emits one selected Tensor/vector argmax body. GPT `lib.rs::invoke`, line 9, marks stage 5 as `gpt_greedy_sample`; its stage 4 keeps the full-policy `gpt_random_sample` root. The mixed legacy schedule selects the four model roots plus the new greedy root. Earlier argmax-bucket FXBs remain at their original paths with 12,338,112 B and 949,237,540 B.

The root bodies take `words:*const u64`. Word 0 supplies BF16 logits, word 1 supplies optional i32 row indices, word 2 supplies i32 results, word 3 supplies the sample count, and word 4 supplies vocabulary width. The source selects `indices[sample]`, with a zero indices address selecting the sample ordinal. It calls the first-maximum leaf on that row and stores the index as i32.

## 2. Per-stage linker and typed selection

`C/descriptor.rs::DescriptorLowering::lower`, line 168, plans one manifest for the full stage list. `native_entries` selects entries from stages carrying ordinary tensor descriptors. `raw::aarch64_with_replacements` emits those marked closures. The stage loop sends `pe_object` entries to `C/pe_object.rs::lower_stage`, line 131; native entries continue through the existing typed lowering and own EDF writer.

`lower_stage` carries the original licensed object's private PE program, physical Copy geometry, weights and stack metadata through the source/public ABI link. The original model stage ordinals stay stable when native stages append. `extras.polytime_pe_object_link` records licensed links; `extras.polytime_native_lowering` records native entry, record, parameter count, typed steps, reachable records, argument words, public tensors, selected argmax records and member path.

`C/native_codegen/argmax.rs::pattern`, line 45, supplies a 72-step typed pattern. `select`, line 124, captures integer/float register identities, immediates, auxiliary fields, frame pair and CFG targets. `find_argmax_functions`, line 176, selects that typed body across executable records. The selection follows operations and dataflow; source symbol names label the resulting binding.

The leaf has two I64 parameters and one I64 return. The pattern requires the following chain:

1. `Length<2` returns zero; the remaining branch seeds the BF16 value from element 0.
2. `XLoad16LeU32* → Zext16 → Xshl32U6(16) → BitcastFloatFromInt32` expands raw BF16.
3. `Flt32(previous,candidate)` drives value/index selections, preserving the earliest strict maximum.
4. A two-element loop advances by two, followed by the captured odd-tail branch.
5. `Xmov` transfers the final index to return register 0 and the matched frame restores.

Descriptor lowering replaces the selected leaf with `C/native_argmax.rs::emit_callable`, line 23. The source root's row selection, slice construction, loop and result store compile into the same PE image around that replacement. Public dimensions arrive through invocation words.

## 3. Native layout, public tensors and private argument table

The Qwen layout adds the following ordinary stage; GPT changes the entry, T and V using its model metadata:

```json
{
  "role": "argmax", "entry": "greedy_sample",
  "bucket": {"tokenwise": {"input_size": 128}},
  "inputs": [
    {"name":"logits","dtype":"Bfloat16","shape":[128,151936],"host_updated":true},
    {"name":"logit_indices","dtype":"RawInt32","shape":[1],"host_updated":true}
  ],
  "outputs": [{"name":"result","dtype":"RawInt32","shape":[1]}],
  "arguments": [{"input":0},{"input":1},{"output":0},1,151936],
  "scratch_bytes": 0
}
```

`RawInt32` is the native deployment dtype literal for i32. The present layouts request one sample. The portable source and five-word ABI retain a runtime sample count. Qwen V=151936 and GPT V=201088 come from model/config and source invocation metadata.

The native EDF uses public tensor IDs `[1,3]→[5]`, device IDs `[0,2]→[4]`, and I/O block map `0→block0`, `2→block1`, `4→block2`. Copy nodes carry `1→0` HtoD logits, `3→2` HtoD indices, and `4→5` DtoH result. Public shapes are BF16 `[T,V]`, RawInt32 `[1]`, and RawInt32 `[1]`; the latter two allocate 4 B each. `C/edf.rs::EdfStage::write_file`, line 90, writes this graph and signature.

The loader's incoming X0 table supplies weight slot 0, reserved slot 1, stack slots 2/3 and I/O slots 4/5/6. `C/isa.rs::edf_hbm_slot`, line 533, loads `table[slot]` and adds Device mapping base `0xc000000000`. The wrapper converts tensor addresses to offsets relative to weight-slot linear memory. Native leaf X19 holds the source register file and X20 holds that linear base; adding X20 recovers the HBM pointer.

`C/native_task.rs::emit_image`, line 49, saves 112 B of firmware context, retains the parameter table, selects nearest FP32 mode, clears the source register frame, writes five 8 B invocation words and enters the position-independent image through BLR. Static call chains use the stack below the register frame; dynamic chains use the second EDF DRAM stack. The returning wrapper publishes stores with DSB, restores FPCR/context and branches through runtime function pointer `0xfffc0`.

## 4. Emitted bytes, placement and stack accounting

Direct reads of the compiled native members produced these values:

| Field | Qwen `polytime-00023.edf` | GPT `polytime-00297.edf` |
|---|---:|---:|
| EDF member bytes / CBOR payload bytes | 289720 / 289696 | 302111 / 302087 |
| `binary_shape` | `[1,1,1,12288]` | `[1,2,1,12288]` |
| chip0/cluster0 actual PE bytes | 12208 | 12208 |
| chip0/cluster1 actual PE bytes | single cluster | 20 |
| First PE byte offset in EDF | 58 | 58 |
| Weight arena bytes | 273152 | 273152 |
| DRAM stack block sizes | 1032,1048576 | 1032,1048576 |
| SRAM stack size | 0 | 0 |
| Logits I/O bytes for first bucket | 38895616 | 1608704 |

The binary Blob starts at CBOR offset 50 plus the 8 B length prefix. The first PE occupies 12208 B inside its 12288 B padded span. GPT cluster1 supplies the loader return image; native arithmetic runs in chip0/cluster0. The emitted weight arena holds source linear data, invocation words and packet workspace. Source register allocation occupies a 1032 B stack descriptor; both layouts retain a 1 MiB native stack descriptor.

`native_argmax::FRAME_BYTES=144` and `isa::TUC_YIELD_STACK_BYTES=160` give the leaf's 304 B stack requirement. The 144 B frame saves X19..X30 at bytes 0..95 and stores source cursor at 96, remaining elements at 104, winner BF16 at 112, winner index at 120, next global index at 128 and fresh count at 136. The root/wrapper contributes its own frames separately.

## 5. BF16 key packets and first-position selection

`C/device_argmax.rs::configuration`, line 17, supplies a 1024 B input window and 32 B output window. Four 32-bit candidate words per packet ×64 packets gives 256 positions. Position 0 retains the preceding winner; positions 1..255 carry fresh source elements. Each word combines `(BF16_bits<<16)|descending_tag`, with winner tag `0xffff` and fresh tags `0xfffe,0xfffd,…`.

The PE moves original BF16 bits, fills unused words with `0xffff0000`, clears the output window and publishes the packet. Branch/Logic turns each word into an integer order key. The first main program keeps all candidate keys in SRAM; the second program applies signed IntMax across the four words and 64 temporal packets. Descending position tags retain the earliest equal value, including the preceding winner across batches.

Branch thresholds at main offsets `0x238,0x23c,0x240,0x244` are `0x7fffffff,0x7f80ffff,0xff80ffff,0x80010000`. First-pass Logic route `0x250=0x300106` connects stream→AND→XOR. The final program fetches SRAM `0x1000`, commits at `0x2000`, uses Logic route `0x300600`, and sets Reduce mode `0x3b0=0x40110125` with initial key `0x80000000`. First-source NaN retention follows the source's seeded ordered comparisons; later NaNs receive low keys. This policy describes the portable leaf/native pairing; installed-engine arithmetic policies have their own dispatch boundary.

After completion the PE reads the selected tag, computes `position=0xffff−tag`, retains the old index for position zero, or computes `batch_start+position−1`. It reloads selected BF16 bits from the input packet and continues. One-row work uses `ceil((V−1)/255)` batches: Qwen 596, GPT 789. Each batch owns two vector EXECs and three DMAs.

## 6. DMA, TUC completion and emitter entry points

`native_argmax::append_batch`, line 137, appends three 256 B aligned DMA descriptors and two 16 B aligned MainSFR images into the PE. Descriptor source/destination HBM fields are filled at launch. Main/reduce SFR addresses use command prefix `0xff1000a5000000`. `publish_descriptor`, line 183, reads CTR_EL0, issues DC CVAC across each descriptor and orders publication with DSB.

The dependency sequence is result-clear DMA→WAIT, input DMA→WAIT, main REGS→EXEC→WAIT, reduce REGS→EXEC→WAIT, result DMA→WAIT. It contains 12 commands: DMA3+WAIT5+REGS2+EXEC2; the completion interrupt gives 13 submitted commands. Both EXECs use context 0, main 0, mode `0x2b`. Input DMA copies HBM→SRAM `0x10000000`; result clearing and reading use `0x10002000`. The final SRAM result reaches the 32 B HBM output window. Main `0x110` sets the 64-packet commit extent; Reduce `0x3b0` bits24..39 set the 16-bit temporal accumulation limit.

`isa::submit_tuc_batch_with_completion`, line 708, adds the trailing completion interrupt, installs a task callback at `0xffff8`, stores previous callback state in a 16 B aligned area and counts retirements. While pending, `yield_tuc_completion`, line 772, saves X0..X18/LR in 160 B, calls runtime pointer `0xfffc0` with X0=`0x200`, then resumes the counter loop. Completion restores the previous callback and returns the selected tag to the PE. The task wrapper then publishes the source's i32 result through the EDF output Copy.

Reproduce direct EDF reads with the repository's existing CBOR reader:

```sh
python3 examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py /mnt/build/polytime-goal2-qwen/qwen-source-pe-object-native-greedy-tokenwise.fxb --entry edfs/polytime-00023.edf --depth 8
python3 examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py /mnt/build/polytime-goal2-gpt/compiled-gpt-legacy-native-greedy-tokenwise.fxb --entry edfs/polytime-00297.edf --depth 8
```

## 7. Own compilation commands

Both commands completed with exit 0 through the repository's compiler, licensed-object reader/linker, typed emitter, EDF writer and ZIP packer:

```sh
/mnt/build/connected-data-lake/target/release/polytime-fxb compile \
  --polyasm /mnt/build/polytime-goal2-qwen/qwen-final-bf16-whole-dpe.poly \
  --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct \
  --layout /mnt/build/polytime-goal2-qwen/layout-pe-object-mixed-tokenwise.json \
  --loader-identity /mnt/build/polytime-goal2-qwen/loader-canonical.json \
  --output /mnt/build/polytime-goal2-qwen/qwen-source-pe-object-native-greedy-tokenwise.fxb
/mnt/build/connected-data-lake/target/release/polytime-fxb compile \
  --polyasm /mnt/build/polytime-goal2-gpt/gpt-source-greedy.poly \
  --model /mnt/build/models/furiosa-ai/gpt-oss-120b \
  --layout /mnt/build/polytime-goal2-gpt/layout-pe-object-legacy-mixed-tokenwise.json \
  --loader-identity /mnt/build/polytime-goal2-gpt/loader-legacy.json \
  --output /mnt/build/polytime-goal2-gpt/compiled-gpt-legacy-native-greedy-tokenwise.fxb
```

Qwen's original kernelwise export contains 23 model EDFs. Its mixed FXB carries 28 EDFs and requires a serving schedule that submits the added sampler. GPT's mixed v3 FXB carries 304 EDFs with the legacy model stages and new role `argmax`.

## 8. Measured model boundary and installed-engine dispatch

Current mixed-artifact serving calls: **Qwen 0, GPT 0**. Their native sampler EDF emission and source binding are complete. Actual HTTP selection through those EDFs remains a separate installed-engine call closure.

Direct b7 role serde at `0x28a0279..0x28a028e` recognizes `argm`/`ax` and joins enum 0 at `0x28a0725`; its name table uses RO `0x5e8678="argmax"`, relocation `0xa556868`, and length `RO0x5e65e0[0]=6`. Bucket parser `0x2b48370..0x2b484e0` accepts `tokenwise=0`, `attention=1`, `vision_encoder=2`; table `0xa57cdd8/count3` feeds `0x2b484a7..0x2b484ae`. Earlier `bucket.argmax` artifacts reach unknown-variant handling. Both tokenwise companion layouts compiled with exit 0 into the current FXBs above; their manifests carry role `argmax` and `bucket.tokenwise.input_size=T`. Sampler caller ports remain active analysis items.

The executed ordinary temperature-zero frontend follows rank3 `0x2d21685→0x288a9b0→0x288aa60→0x2a0f220→0x2a0f42c→0x2c5b7c0`. It selects BF16 row −1 at `0x2c5b85e`, compares temperature with 1e−5 at `0x2c5ba5a`, then reaches host greedy `0x2cefa70→0x26f1840→0x2f99070`. Activating the mixed native sampler requires the installed engine to bind last logits, request row index and result to the generated EDF and submit its NPU task. GPT's TP32 model mesh and the current single-chip native sampler also require the caller's placement contract. That observed submission defines the full decode arithmetic placement claim.

The [official b15 release notes](https://developer.furiosa.ai/v2026.4.0/en/whatsnew/release-2026.4.0.html#engine-core-performance), Sampling item at HTML line297, add NPU-sampling kernel compilation for selected GPT-OSS/Qwen3-MoE presets and assign execution integration to follow-up work. Newer FXB schema support and active HTTP NPU sampling retain separate execution boundaries. Package routes are in [SDK_SAMPLER_DISTRIBUTION.md](SDK_SAMPLER_DISTRIBUTION.md).
