# GPT sampler public log-probability dataflow

2026-09-28. The supplied sampler4 returns the logarithm of its final filtered FP32 distribution. This document connects that arithmetic to the public output through emitted Main images, runtime SFR writes, private DRAM aliases and both cluster copies.

## Primary coordinates

FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`; ZIP member `edfs/random_sample_sampler4.edf`.
ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
The original EDF has an8B frame. `Edf.nodes[0].Npu.task_binaries_map.binaries` starts at payload52/file60 and has shape[4,2,1,162304]. Chip0/cluster0 has162200 actual PE bytes; chip0/cluster1 has162056. Each SPM address below is relative to its cluster PE.
The existing decoder is `examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py`.
[SAMPLER_POLICY.md](SAMPLER_POLICY.md) records probability casts and eligibility; [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md) records the public10-input/2-output ABI.

## Final arithmetic and SRAM output

| Profile | Original tensors | Emitted operation |
|---:|---|---|
|362|1114/1306/1488→725|Conditional−inf after minimum-probability comparison|
|366|802/1289/1491→413|Final score mask using the existing Branch/Logic path|
|368|413→1310|FP32 FloatMax|
|370|413/1310→1311|Subtract peak, Exp, FP32 sum|
|372|413/1310/1311/413→838|FP32 softmax,32/32B Commit|
|374|838→468|FP32 NaturalLog|
|376|836→671|Probability-stream transpose for token selection|
|378|1165→1171|Per-group probability reduction|
|380|1382→1383|Log-output aligned repartition|
|390|1257→1384|SRAM log-output DMA to private DRAM|
|402|1439→1494|Private DRAM log-output DMA to public device block11|

Main245f0 carries FPU360=`0x00000000f0000108` and FP route338=`0x00200060`. Its fetch/Commit each have limits[100,1,…],32B first stride and32/32B storage. Thus NaturalLog operates on the final FP32 softmax stream.
PE0xc178..c1c8 prepares the full Main245f0 descriptor. PE0xc248 calls helper354 after phase372.
Helper354 first executes the inherited phase372 Main1, then loads Main245f0 into Main0 at0x504..514. Its0x540..54c SFR patch sets Main0fetch18 from SRAM12000;0x578..58c sets Main0Commit108 to SRAMc900.
The caller supplies EXEC2000002b at stack+72. Helper0x628..644 emits it for phase374.
The concrete arithmetic boundary is `log_probs_i = NaturalLog(softmax_FP32(final_filtered_scores)_i)`.
The physical probability mask and earlier BF16 cast remain part of the upstream policy documented in SAMPLER_POLICY.

## Log repartition and probability-prefix separation

The next probability path reads SRAM12000 through a Main1 prefix. PE0xc304/helper1144 executes that I/O transpose, then loads reduction Main24b18 into Main0.
Helper1144 at0x12ac..12b8 patches its Commit from incoming x7=D600 and caller stack+0=`ff001108`; the reduction result enters SRAMD600.
That distinct group sum feeds phase382 StoVRF and phase386 group-offset arithmetic in [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md).

PE0xc318 forms `0x24a10+0x630=0x25040`. Its LOAD descriptor encodes a352B Main1 prefix, including the fetch/Commit images.
PE0xc31c supplies c900;0xc32c supplies SFR`ff001818` for Main1fetch18. PE0xc330 supplies E400;0xc324 supplies `ff001908` for Main1Commit108.
Helper3ae8 at0x3b6c publishes the prefix;0x3b98..3ba0 patches fetch;0x3bd8..3be0 patches Commit.
PE0xc3d8..c3f4 emits EXEC20010023. Its enabled I/O units move the log stream from c900 to E400 through the aligned repartition prefix25040.
This connects Log output468 to the public-copy input1257 through physical placement. Phase380's tensor IDs1382/1383 describe the repartition aliases.

## SRAM gather and private DRAM ownership

PE0xc628..c6d0 builds four DMA descriptors and calls helper40f8 for phase390. The template is0x256c8,96B copied into the descriptor's shape/stride region.

| Descriptor field | Limits | Byte strides |
|---|---|---|
|Source|[1,2,16,25,1,1,1,1]|[256,134217728,8388608,256,0,0,0,0]|
|Destination|[1,2,16,25,1,1,1,1]|[256,102400,6400,256,0,0,0,0]|

Its first axis carries256B cells; the source's134217728/8388608 strides traverse physical cluster/core placement. The destination packs the same cells into DRAM.
At0xc684/690, SRAM source becomes`0x1000e400`. Private argv+16 supplies the DRAM stack base; PE0xc660/664/69c chooses relative offsets0,0x32000,0x64000,0x96000 for its four descriptors.
Helper40f8 writes source and destination separately at descriptor+16/+24, copies96B shape data at+32 and emits DMA_W22 at0x4340.
`task_data.dram_stack_blocks[0]` has size2052096B and gives tensor1384 offset0 and tensor1439 offset0. These two tensor IDs own the same private DRAM location across phases390/402.
The simultaneous Main1 load at0xc6a4 uses15f40/fetchc7a0/Commitc900 for the subsequent group-prefix operations. The DMA sourceE400 remains the saved log stream in this step.

## Two-cluster public row assembly

Chip0/cluster0 PE0xc8cc loads public output argv+120;0xc8d4 loads private stack argv+16. Both use the physical DRAM segment marker`0xc000000000`.
PE0xc8e8/8fc/8b0 supplies offsets0x4b000/0x19000/0x32000, plus offset0, for four source/destination descriptor pairs.0xc954 sets profile402;0xc96c calls helper40f8.
The DMA template25728 has source/destination limits[1,400,1,…] and strides[256,256,0,…]. Each descriptor moves102400B; four descriptors move409600B.
Chip0/cluster1 PE0xc994/9a4/9d0 constructs marker`0xc000064000`, adding0x64000=409600B.0xca3c sets profile402 and0xca64 calls its equivalent helper4344.
Its four destination offsets therefore continue at409600,512000,614400,716800B. The two clusters assemble the819200B padded log-probability row on each chip.
`task_data.io_block_map[1494]` and[1495] both equal[11,0,819200]. The public device result1495 retains the row written through1494.

The final EDF Copy node is1495→1509 with `is_htod=false`. For chip c=0..3, it reads804352B from local offset0 and writes host offset`c*804352`.
804352=201088×4 strips the3712 padded vocabulary elements and returns Float32[4,201088] to the caller.
The complete connection is `phase374 Log468 → SRAMc900 → phase380 E400 → phase390 DRAM1384/1439 → phase402 block11 1494/1495 → Copy1509`.
The portable Rust sampler currently writes log probabilities before its filters. The closed public path supplies the final filtered-distribution storage point for the source arithmetic update.

## Direct reproduction

Run these commands from the repository root. They read original bytes and use the existing EDF decoder.

```sh
python3 - <<'PY'
import io,os,runpy,struct,subprocess,zipfile
p='/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb'
r=runpy.run_path('examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py')
with zipfile.ZipFile(p) as z: raw=z.read('edfs/random_sample_sampler4.edf')
e=r['decode'](io.BytesIO(raw[8:]))['Edf'];n=e['nodes'][0]['Npu'];b=n['task_binaries_map'];q=8+b['binaries'].offset
pe=raw[q:q+b['binary_info']['chip0_cluster0'][0]['actual_binary_size']]
for a in [0x245f0,0x25040]:
    print(hex(a),'fetch',struct.unpack_from('<8H',pe,a+0x20),'commit',struct.unpack_from('<8H',pe,a+0x110),'FPU',hex(struct.unpack_from('<Q',pe,a+0x360)[0]))
for a in [0x256c8,0x25728]:
    print(hex(a),'src',struct.unpack_from('<8H',pe,a),struct.unpack_from('<8i',pe,a+16),'dst',struct.unpack_from('<8H',pe,a+48),struct.unpack_from('<8i',pe,a+64))
t=n['task_data'];print('public aliases',t['io_block_map'][1494],t['io_block_map'][1495]);print('private',t['dram_stack_blocks'][0][1][1384],t['dram_stack_blocks'][0][1][1439]);print(e['nodes'][12]['Copy'])
for cluster,ranges in [(0,[(0xc178,0xc248),(0x504,0x648),(0xc2c8,0xc334),(0x12a0,0x12c0),(0xc8a0,0xc970)]),(1,[(0xc994,0xca68)])]:
    z=q+cluster*162304; fd=os.memfd_create('sampler-primary'); os.write(fd,raw[z:z+b['binary_info'][f'chip0_cluster{cluster}'][0]['actual_binary_size']])
    for a,end in ranges:
        print(subprocess.run(['aarch64-linux-gnu-objdump','-D','-b','binary','-m','aarch64',f'--start-address={a}',f'--stop-address={end}',f'/proc/self/fd/{fd}'],pass_fds=(fd,),capture_output=True,text=True).stdout)
    os.close(fd)
PY
```
