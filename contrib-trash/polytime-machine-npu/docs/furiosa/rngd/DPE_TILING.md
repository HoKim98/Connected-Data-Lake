# BF16 행렬 곱의 K leaf와 FP32 partial fold

`contrib/polytime-machine-npu/src/compiler/native_matmul.rs::emit_callable_output`는 BF16 `X[M,K]`, BF16 `W[N,K]`, BF16 또는 FP32 `Y[M,N]`의 호출을 내린다. `src/compiler/native_matmul/device.rs::Tile`은 K축을 `G`개 leaf로 나누고 128개 출력 channel의 32B packet을 배치한다. `src/compiler/native_matmul/group_sum.rs::emit`은 leaf의 FP32 partial을 VPU에서 group index 오름차순으로 더한다.

## 공급 Qwen PE의 leaf 형상

표의 SPM main 주소는 각 EDF PE image 시작 byte 기준이다. First `7482236ed330efa3c9df12377cc7f3a5.edf`, middle `b0377e65585f5c0f9658b0978b5ddf50.edf`, last `3aa4aab44071be8cb22388260eee3ea3.edf`는 공급 `binary_bundle.zip`의 member다.

| 연산/main              | K    | tree/read log | temporal limit | route group raw | G   | logical/physical leaf |
| ---------------------- | ---: | ------------: | -------------: | --------------: | --: | --------------------: |
| first QKV `0xabb8`     | 896  | 3/3           | 7              | 4               | 16  | 56/56                 |
| middle O `0xbc70`      | 896  | 4/4           | 7              | 3               | 8   | 112/112               |
| middle UP `0xef00`     | 896  | 3/3           | 28             | 2               | 4   | 224/224               |
| middle DOWN `0x114a8`  | 4864 | 4/4           | 5              | 6               | 64  | 76/80                 |
| last LM head `0x117c0` | 896  | 3/3           | 28             | 2               | 4   | 224/224               |

Main `+0xe0` bits0..15는 accumulation limit, `+0xe9`는 tree depth, `+0xf1`은 register read log, `+0x165`는 GAT `log2(G)`다. 한 leaf의 BF16 폭은 `2^read_log * temporal_limit`이고 DOWN은 물리 leaf의 네 BF16 tail cell을 0으로 채운다. 원형 IR node `+0x190`은 K축 크기, `+0x198`은 `routing_mask`다. ELF `0x484dd5f..0x484dd95`는 두 필드명을 직렬화한다. `0x3af05cb..0x3af05d1`은 K축 크기의 `tzcnt`를 main `+0x165`에, `0x3af0189`는 mask를 `+0x164`에 쓴다. `G=16/8/4/64`는 raw `4/3/2/6`을 낸다.

## 자체 tile 선택과 byte 수

`MatmulPlan`의 `KSplit`이 G를 정한다. 기본 `KSplit::Fit`은 `Tile::new(K,1)`이 resident 한도 안에 드는 K(≤16384)에 `G=1`을, 그보다 넓은 K에 full-root `G=8` 또는 `G=64`를 쓴다. `KSplit::Reference`는 weight pointer를 deployment의 read-only port와 비교하고 `N*weight_stride*2`가 포트 byte 범위에 들어가는지 읽는다. `N=1` 또는 동적 weight는 `G=1`이다. Read-only weight에서 `weight_stride>K`는 `G=16`, `N>K`는 `G=4`, `K>N`는 `G=64`, `N=K`는 `G=8`을 선택한다. K와 row stride는 소스 함수의 호출 인수다.

```text
L = ceil(K/G)
A = 8, G∈{4,16};  A = 16, G∈{1,8,64}
P = 16*ceil(L/A)
padded K elements = G*P
resident K bytes = P*2*TIME_GROUPS ≤ 0x10000
```

`Tile::new`는 `P`를 `leaf_columns`에 기록하고 `NativeGroupedBf16Gemv::new(G*P)`로 입력·weight workspace를 정한다. `pack_k_leaves`는 `G=4/16`에서 source BF16 8개와 zero BF16 8개를 16-product root에 놓는다. `G=1/8/64`의 root에는 source BF16 16개가 들어간다. zero tail은 source K 범위 밖을 채운다. [MAC_FP32.md](MAC_FP32.md)는 exponent-zero product suppression과 root FP32 반올림을 기술한다. 한 authored leaf는 physical slice 64개, channel group 2개, MAC row 1개, read log 4, `acc_info=0x10020000 | (P/16)`을 사용한다. [TRF_DPE_ROWS.md](TRF_DPE_ROWS.md)는 TRF bank와 packet을 연결한다.

## Partial packet과 VPU fold

`Tile::configuration`은 `G>1`의 DPE Commit을 FP32로 설정한다. leaf 하나의 출력은 channel 128개 × 32B packet이다. `group_sum::emit`은 같은 output channel의 leaf partial을 첫 word에 두고 두 channel half를 한 32B staging packet의 word0/word1에 합친다.

| region          | 주소                           | packet 값                                    |
| --------------- | ------------------------------ | -------------------------------------------- |
| DPE partial     | `output_workspace+4096*g+32*n` | leaf `g`, channel `n`, FP32 word0            |
| staging 입력    | `staging+2048*g+32*s`          | word0=`n=s`, word1=`n=s+64`, 나머지 6 word 0 |
| VPU accumulator | `staging+2048*G+32*s`          | 두 channel의 FP32 합                         |
| 공개 Y          | `Y+element_bytes*(row*N+n)`    | BF16 또는 FP32 channel 값                    |

Staging 입력은 `2048*G`B, accumulator는 2048B다. `Tile::weight_scratch_bytes`는 weight bytes에 `2048*G+2048`B를 더한다. group 0은 integer transfer로 accumulator를 만든다. 각 `g=1..G−1`에는 `device_vector::binary_configuration(Add,F32)`가 VRF와 VPU를 통해 FP32 두 word를 더한다. 이 main의 FP route `+0x338=0x100006`, FMA `+0x340=0x00010001`, reader0 module `0x0a`, operation `0x26`이 source packet을 읽는다. TUC는 DMA → VRF load → main load → EXEC mask `0x2b` → DMA로 accumulator packet을 갱신한다. 마지막 group은 BF16 출력에서 `BinaryFormat::F32ToBf16`, FP32 출력에서 `BinaryFormat::F32`를 쓴다. `G=1`은 DPE Commit이 public 출력 dtype을 직접 쓴다.

공급 GAT software calculator ELF `0x6c0cc4d..0x6c0cf78`은 partial 0을 복사하고 group 1부터 `0x6c0cf25 addss`로 FP32를 누적한다. 자체 VPU fold는 동일 group index 순서를 명시한다. G>1 schedule은 32B packet stride에서 public row-major channel로 core가 복사한다(`native_matmul.rs::emit_leaves`).

## G=1 상주 schedule

`native_matmul.rs::emit_resident`는 leaf 함수마다 한 번 나오고, K 폭마다 `resident_block`이 input·weight descriptor template, Main·TRF image, 둘째 input buffer용 TRF 첫 64B, `K`·`P`·`2P`·`256P`를 담은 data block을 둔다. Dispatch는 K가 같은 block 주소를 X21에 싣고 공통 body로 들어간다.

| 단계      | 동작                                                                                                                                                 |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| panel     | fused PE마다 128 channel weight sub-panel을 SRAM `0x1001_0000`에 한 번 싣는다([PE_FUSED_PLACEMENT.md](PE_FUSED_PLACEMENT.md))                        |
| stage     | batch의 input row 4개를 slice-0 SRAM `0x1003_0000`에 한 번 싣는다                                                                                    |
| broadcast | row r을 64 slice의 input buffer `r % 2`(`0x1000_0000` 또는 `+2P`)에 256B fragment로 복제한다. DMA tag 1이고 row r−1의 TRF·DPE·gather와 겹친다        |
| TRF       | 두 channel group이 같은 사본을 읽는다: fetch limits `[4F, 2]`, group stride 0. 홀수 row는 fetch base `2P`의 TRF image를 쓴다                         |
| gather    | channel마다 Commit packet 첫 8B fragment 하나를 slice-0 SRAM `0x1003_a000+4096·row+8c`로 모은다. fragment 폭은 8B다(4B·2B fragment는 틀린 값을 낸다) |
| pull      | batch k의 gather row(row당 1 KiB)를 batch k+1 제출 첫머리에서 lead SCM으로 옮긴다(PE당 DMA 하나)                                                     |
| packing   | lead core가 batch k+1의 row 1..3과 겹쳐 LD2(FP32)·LD4(BF16)로 batch k의 값을 SCM dense row(pitch 2048B)에 모은다                                     |
| writeback | 제출 k+1의 첫 DMA가 dense row를 `Y`에 쓴다. row byte와 `Y` row가 256B 배수이면 256B fragment, 그 밖은 32B fragment와 core tail이다                   |

한 batch는 제출 둘이다: row 0까지(operand cell 47개)와 row 1..3(39개). 둘째 제출은 게시만 하고, 제출 k+1의 queue 대기가 그 완료를 기다린다. panel 마지막 batch는 pull 제출 하나와 packing으로 마감한다. Weight row는 `K=P`이고 `W`와 row stride가 32B 배수이면 원본 행에서 바로 DMA된다; 그 밖의 panel은 `pack_row`가 linear-memory workspace에 `P` 폭으로 채운다.

row당 device 단계: broadcast 3.0 µs, TRF 1.3, DPE 0.9, gather 1.0. Commit 출력은 Main image 둘(commit base `0x20000`, `0x28000`)이 row마다 번갈아 쓰고, gather는 DMA tag 2·3으로 row r+1의 TRF·DPE와 겹친다. batch당 packing 5.6 µs는 row 1..3과 겹친다.
