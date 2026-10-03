# GPT sampler group prefixes, CDF and public log probabilities

The sampler uses a physical vocabulary extent of 204800 cells, arranged as 256 groups of 800. The public width is 201088; the final Copy removes padded cells. A natural token label is `i=800s+t`, with `s=0..255` and `t=0..799`. The licensed sampler4 object is `edfs/random_sample_sampler4.edf` in the GPT RC0 FXB. Its chip0/cluster0 PE stream starts at EDF file byte60. `Edf.nodes[0].Npu.task_binaries_map.binary_info.chip0_cluster0[0].backtraces.inner` names the phases and bound tensors.

## Q30 cutoff-tie prefix

Let `q_i` be Q30 probability mass and `tie_i=I[key_i=cutoff]`. Main `0x14aa0` forms `W_i=q_i×tie_i` and commits 800 I32 words at SRAM5b00. The paired fetch limits `[1,25,2,4]` and signed strides `[32,32,−36352,800]` read mass and tie planes; FXP mode `0x0088000000020022` selects integer Mul. The original constant record for group s begins at `chip*0x920000+cluster*0x490000+s*0x4900` in the PE weight arena.

A forward TPE partial image `0x14418` reads 100×32 B packed mass and emits 800 rows at 32 B pitch. Its TPE bytes are `10 01 10 03 00`, giving 16 input columns, one input row and 16 output rows. Each valid scalar occupies output column zero. The inverse partial `0x1fa80` reads 800 rows and gathers valid column zero into packed output words; its TPE bytes are `08 02 01 03 00`. The scalar coordinate is `packed[4t]→row[32t]→packed[4t]`.

The branch seed at record offset0 contains 800 packed u32 values: index0 carries zero, indices1..798 carry `0x33333333`, and index799 carries `0x11111111`. Phase258 stores this seed into RF row0/count100. Main `0x165c8` uses numeric RF base `0xf80`, reader4/writer5 module6 FxpAdd, operations23/02 and indexers with limits `[32,25]`, strides `[32,0]`. Its mode is `0x00d1000000020002`. Branch IDs 0/3/1 select scalar zero for index0, RF carry for indices1..798 and a carry read for index799. The accepted numeric RF address is `f80+32×(n mod32)`; the writer address has a one-packet lead over the reader address. Its valid scalar satisfies `P[s,0]=W[s,0]`, `P[s,t]=wrapping_I32(P[s,t−1]+W[s,t])`.

Main `0x14578` reduces each 800-cell group with IntAdd mode `0x0000000320000105`, temporal limit800 and zero seed, giving `C[s]=P[s,799]`. Record offset `+0x2c80` contains an Int8 triangular selector `M[s,j]=I[s<j]` in 256×8 bytes; Main `0x15a18` expands it and multiplies group totals through RFc80. Its VRU source `0x1543`, group8 and integer Add produce `O[0]=0`, `O[j]=wrapping_I32_sum(C[s],s<j)`. Phase312 loads full Main `0x165c8` into Main0 and patches RF bases `0xf80`; phase314 stores group totals in RFc80; phase316 loads Main `0x1f558` with FXP Add mode `0xf0000000010002` and reader0 to broadcast O. Profile320 Main `0x1fbe0` pairs inclusive prefix Y_i and W_i with signed fetch stride `−3328` and computes exclusive mass `Z_i=Y_i−W_i`.

## FP32 probability CDF

The selected score mask enters Main `0x23678/0x23ba0/0x240c8`: FP32 FloatMax, score-minus-maximum, ExpSum and normalized softmax. Main `0x24b18` reduces each 800-cell group with FloatAdd, temporal limit800 and seed zero. Main `0x251a0` combines those group totals with a Float32 triangular matrix at record `+0xc80`; it has eight identical lanes and value `0.0` when `j≤s`, `1.0` when `j>s`. The conditional Logic stage selects group total g_s for `s<j` and plus zero for `s≥j`.

The group offset follows ascending group order. Native scalar Add at `0x6c0cf25` stores each partial result at `0x6c0ce67`; operand/result handling at `0x6c0cea5..cf47` flushes FP32 subnormals to signed zero and canonicalizes NaNs. The portable `sampler_add` in `serving/src/model.rs` expresses that arithmetic. Main `0x25788` performs the local 800-cell FP32 prefix with common RF reader4/writer5, 32 cyclic RF addresses and 25 repetitions. Its ClipAdd mode is `0x00d1000000020003`; indexers have limits `[32,25]` and strides `[32,0]`. The seed word zero initializes the local carry. Main `0x25cb0` reads group offset RFc80 and adds it across the 800 cells with ClipAdd `0x00f0000000010003`.

For finite nonnegative probability masses p, the logical CDF is:

```text
g_s       = ordered_FP32_sum(p[800s], ..., p[800s+799])
offset_0  = +0.0
offset_s  = ordered_FP32_sum(g_0, ..., g_(s−1))
local_s,t = ordered_FP32_sum(p[800s], ..., p[800s+t])
CDF_s,t   = ordered_FP32_add(offset_s, local_s,t)
```

The original group matrix also visits zero operands in its 256-record reduction. Its packet lanes carry the selected offset through group8 routing. `sampler_add` and the original FP32 scalar folding field specify the rounding order for source implementations.

## Final FP32 log-probability placement

Profile372 Main `0x240c8` commits FP32 probabilities for the filtered score stream. Profile374 Main `0x245f0` carries FP route `0x00200060`, FPU `+0x360=0xf0000108` for NaturalLog and 32/32B fetch/commit. PE `0xc178..c1c8` supplies the full image; helper `0x354` sets fetch SRAM12000 and commit SRAMc900. The public expression is `log_probs[i]=ln(softmax_FP32(filtered_scores)[i])`; zero probability yields negative infinity.

PE `0xc318` constructs the 352-byte prefix image at SPM `0x25040`. It patches fetch c900, commit E400 and runs Main1 EXEC `0x20010023` at `0xc3d8`, producing the aligned log stream. Profile390 uses DMA template SPM `0x256c8`: source limits `[1,2,16,25]` and strides `[256,134217728,8388608,256]` B; destination limits `[1,2,16,25]` and strides `[256,102400,6400,256]` B. It moves four 102400B segments from SRAM E400 to DRAM offsets `0,0x32000,0x64000,0x96000` in private stack0. Task tensor IDs 1384 and1439 share this private offset.

Profile402 uses DMA template SPM `0x25728` with 400 cells×256B and stride256B. Cluster0 writes padded row offsets 0..409599; cluster1 starts at physical marker `0xc000064000` and fills offsets409600..819199. Task IDs1494/1495 share public device block11. The final EDF Copy 1495→1509 reads `201088×4=804352` B per chip and writes each piece at host offset `chip×804352`, yielding public Float32 `[4,201088]`. The Copy keeps 201088 of the 204800 cells per physical vocabulary row; the 3712 padding cells stay in device memory. The public source word11 receives the same FP32 natural logs.

Main `0x261d8` computes `maximum=max_i(CDF_i)` with two `−inf` seeds, temporal limit800 and group8. Public noise input2 maps argv+48→E800→E300 and pairs with this maximum in Main `0x26700` using fetch strides `[32,+256]`. Main `0x22c28` forms `d_i=FP32(CDF_i−noise×maximum)`. Branch Greater311 at Main `0x26c28` retains natural label i for `d_i>0`; its Logic scalar 204800 fills all other cells, including `d_i=0`. Main `0x27150` reduces with IntMin, temporal limit200 and two `0x7fffffff` seeds. It returns the smallest label whose CDF exceeds the scaled noise.

## Source coordinates

```sh
python3 examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb --entry edfs/random_sample_sampler4.edf --depth 8
rg -n 'sampler_add|sampler_softmax|gpt_random_sample' examples/ai-inference/gpt-oss-120b/serving/src/model.rs
```
