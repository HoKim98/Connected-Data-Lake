# GPT-OSS-120B HTTP and RNGD contract

## Image and route

The guest exports `POST ^/v1/chat/completions/?$` through PolyASM Work
`0x10eec2d0`. The request names `furiosa-ai/gpt-oss-120b` and carries the
OpenAI chat-completions body. The Linux VM mounts the published model at
`/mnt/build/models/furiosa-ai/gpt-oss-120b`.

| Image | SHA-256 | Declared memory |
| --- | --- | ---: |
| `/mnt/build/polytime-npu-work/gptoss-http-padded-head-polyasm32.poly` | `7020c7acb48a66ff50f6505d73021a5266b56a77e90b711fcd37c5f29b618c96` | 637,743 B; 156 pages of 4 KiB |
| `/mnt/build/polytime-npu-work/gptoss-http-padded-head-polyasm64.poly` | `73cc1d1769fb95ed552743d86bca635f7216ac6bbb99a666baf1e431ee04d655` | 794,499 B; 194 pages of 4 KiB |

The declared memory covers the linked image. The Work host lends a separate
guest heap. The streaming decoder owns bounded weight windows within a
32-bit heap extent, and the 64-bit image carries native-width call arguments.

## Model data path

`checkpoint::assets::inspect` reads the index and fifteen safetensors headers
and records the 687 published tensor names, dtypes, shapes and byte ranges.
The indexed payload totals 65,248,815,744 bytes. `StreamedPlacement` retains
this inventory, the published tokenizer and the final normalization vector.

`Decode::step_streamed` reads one embedding row and one layer's
attention/router tensors at a time. Routing selects four experts, and each
expert owner contributes to the mixture before the next owner enters. Output
head weights enter in row-major windows of at most 128 rows. The decode cache
allocates for the request's prompt plus generation bound. The HTTP Work calls
this path through `engine::infer_streamed`.

The tokenizer defines 200,019 output IDs. The guest reads full 128-row head
windows, including 45 published padding rows in the final window. It scans
exactly the tokenizer's IDs and retains the first maximum on a tie. The
published output head carries 201,088 rows. The served context bound is 8,192
tokens.

## Accelerator callables

`contraction::project_head_window` applies
`marker::<Accelerator, arch::Npu, _>(bf16_matvec_128x2880)` to every full
128-row output-head window. The callable returns `()` and uses three pointer
arguments:

| Register | Payload | Bytes |
| --- | --- | ---: |
| R0 | 2,880 little-endian BF16 activations | 5,760 |
| R1 | 128 FP32 outputs | 512 |
| R2 | 128 × 2,880 row-major little-endian BF16 weights | 737,280 |

The portable body initializes each row sum to +0.0, multiplies columns in
ascending order with FP32 products and sums, and writes each FP32 output.
The caller expresses every finite normal FP32 activation as up to four exact
BF16 components, calls the marked body once per component, and adds its
128-value output to the window result. Finite normal and signed-zero BF16
weights enter this path. Other input values enter the portable projection.

Other stored-matrix products enter `contraction::contracted`. For 8..128 rows
and 16..4096 columns, it marks `bf16_matvec_window` with five arguments:
BF16 input pointer, FP32 output pointer, BF16 row-major weight pointer,
`u32` rows and `u32` columns. The caller decodes at most 128×4096 scalars
into a bounded owner, retains exact BF16 weight bits, splits each FP32
activation into at most four BF16 terms, and adds each marked call's output
to the caller's sums. The portable body uses ascending row and column order.

`contraction::contracted` also carries a compact 8×16 tile callable for
remaining eligible shapes. Its body takes 16 FP32 inputs, eight FP32 outputs
and 128 FP32 bit patterns holding exact BF16 weights. Both images carry the
same 16,130-byte tile body, SHA-256
`f1237823623871114b56925926c941e9dc87adda7852e9d32b9be6d0df6e945c`.

| Image | Generic marker; body SHA-256 | Head marker; body SHA-256 | Tile marker |
| --- | --- | --- | ---: |
| 32-bit | 6312; `f84099e8069fda8e1db7c153d0e36b146f41f7b5963a741213466f3cb04bedcc` | 6315; `ede31bc95fb71a79ff00d699774ea747aaf79f4e7f60078e1ee79994827e8fed` | 9042 |
| 64-bit | 6252; `bea6aa0d1bb7698bab2bcbddd95ee2c4678596cd9da1f63b0ee4892c4746b982` | 6255; `b1af65c6c66fdb7ed4d56965423eb19d90a74131ed5424aa8d36d6b40bd57a3b` | 9043 |

The head record reads loop bounds from linked read-only data. The 32-bit
image places `(0,128)` at 48340 and `(0,2880)` at 48380 as two u32 pairs.
The 64-bit image places the same values at 59232 and 59296 as two u64 pairs.
The generic record reads its bounded shape from the two scalar arguments.
`work-table` records their relocation offsets, ownership and first bytes in
`/mnt/build/polytime-npu-work/gptoss-padded32-records.txt`
and
`/mnt/build/polytime-npu-work/gptoss-padded64-records.txt`.
The framed opcode lists are in `gptoss-padded32-steps` and
`gptoss-padded64-steps` beside these files.

## Host placement

`RuntimeWorkModule::with_host` establishes the RNGD virt-pci session and
applies independent machine predicates to each requested record before it
publishes the HTTP Work. The guest's `placement::require_rngd()` enters that
installed Work. The host owns the placement decision; the guest marker
supplies the function identity and target request.

For both matvec callables, the host reads complete guest pointer ranges,
stages BF16 inputs in RNGD task memory, runs `Session::matvec_large`, and
writes FP32 results to the guest range. The generic call binds its row and
column counts to those ranges.
For the 64-bit tile callable, the host stages full-width guest pointer ranges
into 32-bit task memory and copies eight outputs back. The tile stream is
direct PolyASM bytecode emitted by the local compiler backend.

## Build and request

The 64-bit image uses the isolated backend at
`/mnt/build/polytime-npu-work/toolchain-wide-const`:

```sh
env LD_LIBRARY_PATH=/mnt/build/polytime-npu-work/toolchain-wide-const/lib:$LD_LIBRARY_PATH \
  RUSTC=/mnt/build/polytime-npu-work/toolchain-wide-const/bin/rustc \
  CARGO_TARGET_DIR=/mnt/build/connected-data-lake/target \
  /home/h/.rustup/toolchains/nightly-x86_64-unknown-linux-gnu/bin/cargo build \
  -p gpt-oss-120b-guest --target polyasm64-unknown-unknown \
  --profile nostd --no-default-features \
  --features export,unwind,request-npu --offline
```

The 32-bit image uses the same command with target
`polyasm32-unknown-unknown`. The HTTP request shape is:

```sh
curl -sS -X POST "$GATEWAY_URL/v1/chat/completions" \
  -H 'content-type: application/json' \
  -d '{"model":"furiosa-ai/gpt-oss-120b","messages":[{"role":"user","content":"Hi"}],"max_tokens":1,"stream":false}'
```
