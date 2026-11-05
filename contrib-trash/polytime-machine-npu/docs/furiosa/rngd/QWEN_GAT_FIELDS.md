# Qwen projection GAT coordinates

The Qwen checkpoint supplies row-major BF16 matrices. `examples/ai-inference/qwen2.5-0.5b/guest/src/model.rs` expresses `[M,K] × [N,K] → [M,N]` projections as `Gemm` rows. The PE objects in `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip` supply grouped result routing. [QWEN_MATMUL.md](QWEN_MATMUL.md) maps matrix dimensions; [VECTOR_FIELDS.md](VECTOR_FIELDS.md) defines register structure.

| EDF member                                         | PE payload start | PE bytes | Main SPM images                         |
| -------------------------------------------------- | ---------------: | -------: | --------------------------------------- |
| `7482236ed330efa3c9df12377cc7f3a5.edf`, first T128 | 1753             | 51712    | Q/K/V `0xabb8`                          |
| `b0377e65585f5c0f9658b0978b5ddf50.edf`, mid T128   | 2672             | 87040    | O `0xbc70`, UP `0xef00`, down `0x114a8` |

SPM offsets address PE payloads. `LOADSFR` descriptors carry each SPM byte offset in the low 24 bits. Arrays and register words use little-endian encoding. The installed formatter ELF on the NPU host is `/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so`.

```sh
QWEN_ZIP=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip
unzip -p "$QWEN_ZIP" 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 of=/tmp/qwen-first.pe status=none
unzip -p "$QWEN_ZIP" b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=2672 count=87040 of=/tmp/qwen-mid.pe status=none
od -Ax -tx1 -j44312 -N104 /tmp/qwen-first.pe
od -Ax -tx1 -j61536 -N104 /tmp/qwen-mid.pe
ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x3af00cf --stop-address=0x3af03cd "$ELF"
```

The `od` locations are `0xabb8+0x160` and `0xef00+0x160`.

## VRU fields and projection geometry

| Main offset | Width   | Meaning                                      |
| ----------- | ------: | -------------------------------------------- |
| `0x160`     | 3B      | Four VRU source selectors, four bits each    |
| `0x163`     | 1B      | Valid generator mode; projections carry zero |
| `0x164`     | 1B      | Route mask `G−1`                             |
| `0x165`     | 1B      | Group exponent `log2(G)`                     |
| `0x166`     | 2B      | Base index                                   |
| `0x168`     | 8×u16   | Index limits                                 |
| `0x178`     | 8×u16   | Index strides                                |
| `0x1c8`     | 8B      | Vector Add route `0x00010005`                |
| `0x1e8`     | 8B      | RF Add mode `0x00f0000000010002`             |
| `0xeb`      | 1B      | DPE MAC row count                            |
| `0x94/0x95` | 1B each | DPE pop/shift dimensions                     |

Selector fields at bits 0/4/8/12 address IO, GACC, Reduce and Arithmetic. Enum values are 0 Hang, 1 DataPath, 2 ReduceChannel, 3 DistributeChannel, 4 VRU and 5 VAU. `0x0143` routes IO from DistributeChannel, GACC from VRU and Reduce from DataPath. `0x3145` also routes Arithmetic from DistributeChannel and IO from VAU. The four projection images carry zero-filled lowered-dimension fields `0x188..0x1c7` and base index zero.

| Main                 | Source/mask/log2G | DPE limits `0xa0` | `acc_info` C/L  | VRU limits / strides        | I    | P   |
| -------------------- | ----------------- | ----------------- | --------------- | --------------------------- | ---: | --: |
| first Q/K/V `0xabb8` | `3145/0f/4`       | `[4,4,7,14]`      | `10040007` 4/7  | `[4,4,56]` / `[4,1,0]`      | 896  | 56  |
| mid O `0xbc70`       | `0143/07/3`       | `[2,7,4,2,14]`    | `10020007` 2/7  | `[2,8,28]` / `[0,1,0]`      | 448  | 56  |
| mid UP `0xef00`      | `0143/03/2`       | `[4,2,7,4,19]`    | `1004001c` 4/28 | `[4,4,38]` / `[0,1,0]`      | 608  | 152 |
| mid down `0x114a8`   | `0143/3f/6`       | `[2,5,4,4,2,28]`  | `10020005` 2/5  | `[2,8,4,56]` / `[8,1,16,0]` | 3584 | 56  |

`C=(acc_info>>16)&63`, `L=acc_info&65535`, `D=product(DPE limits)`, `I=product(VRU limits)`, `G=route_mask+1`, and `P=I/G=C×D/(L×G)`. The rows give `(D,I,G,P)` values `(1568,896,16,56)`, `(1568,448,8,56)`, `(4256,608,4,152)` and `(8960,3584,64,56)`. `P` counts 32-byte MAC8 result packets per group coordinate. The index arrays produce group ordinals `4i0+i1`, `i1`, `i1`, and `8i0+i1+16i2`; zero-stride axes repeat output positions. These arrays connect K-reduction groups to destinations.

## Extent producer and MAC feed

The installed lowerer `0x3af0125` calls `0x792bf20→0x7909e70`. The latter derives the iterator and mask; `0x790a200..20f` combines coordinate values and `0x790a28a..28e` applies the group-width mask. Builder `+0x4ac` becomes main `+0x164`. Lowerer `0x3af019f` calls `0x792bf00→0x792c060→0x793b420`; `0x793b490..4f1` extracts extents, `0x793b50c` fills limits and `0x793b650` fills strides. Builder `+0x4ae/+0x4b0/+0x4c0` become main `+0x166/+0x168/+0x178`. `0x3af05cb..d1` reads the group count, applies `tzcnt`, and writes main `+0x165`.

`0x82f3731` reads DPE structure `+0x63`, which maps to main `+0xeb`; formatter `0x82f3aa3..3abd` names it `mac_rows`. The supplied Q/K/O/UP/down/head images use eight MAC rows. `0x3afe771→0x79b0f20` multiplies MAC row axes and stores the extent. `0x3afec47→0x79b1750` supplies `pop_dim`; `0x3afec61→0x79b1600` supplies `shift_dim`. Q/UP use `2/2`; K/O/down use `1/1`. Renegade configuration RO `0x9ed698` gives 64 slices, MAC width 64, MAC height 8, RF 65536B, SRAM 524288B, `gat_data_width=8`, and `ve_max_access_width=8`.

The owned compiler maps the same logical matrix call through `contrib/polytime-machine-npu/src/compiler/native_matmul/device.rs::Tile::new`. It chooses a K-leaf group from `[16,4,64,8,1]`, assigns `logical_leaf=ceil(K/G)`, pads each leaf to BF16 flits and uses `mac_rows=1`. G4/G16 leaves place eight active products in each sixteen-product root; `native_matmul.rs::pack_k_leaves` fills remaining positions with zero bits. `native_matmul/group_sum.rs::emit` accumulates leaf FP32 partials in ascending group order and converts the final BF16 result. The supplied MAC8 route and owned MAC1 plus FP32 fold have distinct packet layouts and shared public matrix dimensions.

```sh
objdump -d -Mintel --start-address=0x3af05c1 --stop-address=0x3af05d7 "$ELF"
objdump -d -Mintel --start-address=0x82f3a69 --stop-address=0x82f3ac0 "$ELF"
objdump -d -Mintel --start-address=0x3afec44 --stop-address=0x3afec7c "$ELF"
```
