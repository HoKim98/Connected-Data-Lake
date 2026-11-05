# Qwen projection and attention value boundaries

## Checkpoint, PE and source inputs

The Qwen object library is `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`. Its first128, mid128 and prefill1024 PE payloads use these EDF coordinates:

| EDF member                             | PE payload start | PE bytes |
| -------------------------------------- | ---------------: | -------: |
| `7482236ed330efa3c9df12377cc7f3a5.edf` | 1753             | 51712    |
| `b0377e65585f5c0f9658b0978b5ddf50.edf` | 2672             | 87040    |
| `d881ed2c7a76f4ec72ec0074ddfc2c9c.edf` | 1239             | 52480    |

`task_binaries_map.binaries` holds each PE byte string. `LOADSFR` low 24 bits select an SPM byte offset inside that string. The model checkpoint starts with a little-endian u64 JSON length `0x7eb0`=32432; tensor bytes start at file byte32440. L0 gamma, Q/K/V bias and RoPE coefficients use BF16. Header `data_offsets` for K/Q/V bias are `[298421760,298422016]`, `[300257024,300258816]`, `[310253056,310253312]`; file positions add32440. The PE arithmetic expands these BF16 values to FP32.

The portable entry bodies: `pre_attention_separate` performs norm, Q/K/V and RoPE; `attention_separate` performs QK, scale, mask, softmax and PV; `post_attention` performs O, RMS and MLP. [QWEN_CALL_ABI.md](QWEN_CALL_ABI.md) gives public argument order. All offsets in this document address Main SFR images in PE SPM.

## Norm and Q/K/V

First norm Main `0x9990` carries FP route `+0x338=0x546000`: Mul0 receives ClusterIo, Mul1 receives Mul0, and ClusterIo receives Mul1. Both multiplication mode words at `+0x380/+0x398` are `0x00f0000000010001`. Thus FP32 input×inverse and gamma multiplication form one FP32 route. VRU cast `+0x1c2=0x16` and commit cast0, width16/16B store BF16. Mid Main `0xdcf0` and `0x12d88` carry the same norm route. The source `scale_f32` and `mul_f32_to_bf16` express this value boundary.

RMS mean Main `0x8e40` squares BF16-expanded inputs, accumulates 56 values per lane and divides by 896. The FP32 epsilon scalar at `+0x408` has bits `0x338637bd`, equal to `1e−6/16`; the scalar at `+0x3e0` is 896. Main `0x9468` takes the square root and reciprocal; Main `0x9990` multiplies inverse and gamma. [QWEN_MATMUL.md](QWEN_MATMUL.md) and [QWEN_GAT_FIELDS.md](QWEN_GAT_FIELDS.md) give the matching 16-lane and projection routing coordinates.

First QKV projection Main `0xabb8` connects DPE FP32 output to VRD Add through route `+0x1c8=0x00010005`; RF Add mode at `+0x1e8=0x00f0000000010002` supplies BF16-expanded bias. Main `+0x80=0x0b` enables DPE, VRD and commit in one execution. Commit cast1 and widths32/16B store BF16 projection values. The portable order is FP32 dot, FP32 bias addition and BF16 output. The licensed weight and bias ports enter through the public word ABI.

The cast formatter in the installed b7 native ELF at `0x8313a40..0x8313ad8` separates low-byte mode bits0..2 and count bits4..7. Formatter `0x8313af0` maps mode6 to `Bfloat16` at RO `0x5d9418`; `0x16` is mode6/count1. The NPU host ELF path is `/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so`.

## Attention score, mask and probability

QK-scale Main images `0x9f00` and `0xa4e8` carry VRD Mul route `+0x1c8=0x00045000`, mode `+0x1d0=0x00000000f0000102` and scalar `+0x1d8=0x3e000000`=0.125. DPE dot and scale share one FP32 execution path. Commit cast1, widths32/16B store BF16 scores. The scale equals `1/sqrt(64)`.

Mask Main `0x8340` carries Logic route `+0x250=0x100006`, mode `+0x258=0x11000231` and scalar `+0x260=0xff7f0000`, the most negative finite BF16 value expanded to FP32. Function `0x994` loads this image. PE `0xb1c..0xb60` writes branch mode3 and read limit4096 to context1 at `0xff1a30`. The installed `furiosa/models/core/attention/ops/attention_mask.py::conditional_masking` uses `torch.where(attn_mask,attn_score,mask_value)`: Bool1 selects the score and Bool0 selects the finite minimum. The selector enum formatter `0x8308200` maps raw2 to Equal. Cast `0x16` and commit16/16B store BF16 masked scores.

Softmax max Main `0xb4d8` carries Reduce word `0x0000000100440125` and FP32 seed `0xff800000` (−∞). Exp/sum Main `0x8868` carries FP route `0x300106`: FMA→Exp with FP32 accumulation. Final Main `0x8d90` carries FP route `0x200136` for FMA→Exp→FPU division, VRU cast `0x16`, and BF16 commit16/16B. The portable expression subtracts the FP32 peak, computes FP32 exp/sum/division and stores BF16 probabilities. For an all-masked row, the finite minimum produces equal exponent terms and BF16 `1/A` probabilities; packed K/V and PV consume those probabilities. A negative gather index selects a zero-filled cache row in the source expression.

## MLP and residual

Mid O Main `0xbc70`, mid down `0x114a8`, last O `0xc480` and last down `0x10b90` carry VRU source `0x0143`, VRD Add `0x00010005`, RF mode `0x00f0000000010002` and commit cast1 width32/16B. Each Main adds FP32 DPE output to a BF16-expanded residual and stores BF16. The portable source uses FP32 residual addition with one BF16 output cast.

Mid first MLP dot images `0xef00/0xf4e8` store BF16 through DPE commit cast1 width32/16B. PE argument `+64` supplies the UP weight public port; argument `+112` supplies the GATE weight port. Mid `0xfb50/0x10078` carries FP route `0x402060`: FPU→Mul0, FPU mode `0x00000000f0000106`, Mul0 mode `0x00f0000000010021`. Reader4 is FpMul0 OperandRead and writer5 is SplitLayer OperandWrite. Main `0x105a0` reads the BF16 intermediate and applies FMA MulF, storing BF16. The source represents UP BF16, GATE FP32, SiLU FP32 and BF16 product as separate values. [QWEN_MLP_FIELDS.md](QWEN_MLP_FIELDS.md) gives the RF operands and the PE weight addresses.

ELF unary parser `0x7e07e4e..61` maps Sigmoid to source ordinal6; jump table `0x9d6974` selects body `0x7e04e74`, which computes `1/(1+exp(−x))`. Lowerer `0x3aea9d3→0x3aebb0b` maps source6 to typed FPU5 through RO `0x786d8b`. Family14 mapper `0x83081c0` maps typed5 to hardware6 through RO `0x9eb2f8`. Mul mode argument selector2 uses Mode10. These three ordinal domains connect the pure sigmoid operation to the separate gate multiplication.

## Direct byte reads

```sh
QWEN_ZIP=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip
unzip -p "$QWEN_ZIP" 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 of=/tmp/qwen-first.pe status=none
unzip -p "$QWEN_ZIP" b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=2672 count=87040 of=/tmp/qwen-mid.pe status=none
od -Ax -tx1 -j$((0x9990+0x338)) -N16 /tmp/qwen-first.pe
od -Ax -tx1 -j$((0xabb8+0x1c8)) -N48 /tmp/qwen-first.pe
od -Ax -tx1 -j$((0xef00+0x100)) -N32 /tmp/qwen-mid.pe
objdump -d -Mintel --start-address=0x8313a40 --stop-address=0x8313b18 /mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
```

The source FP32 operations use ordinary arithmetic and BF16 output casts. The licensed DPE computes its dot products with mantissa alignment described in [MAC_FP32.md](MAC_FP32.md). Output cast locations and public dtypes follow the PE fields above.
