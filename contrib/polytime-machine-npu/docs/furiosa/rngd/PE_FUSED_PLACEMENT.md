# 4-PE fused group 배치와 자체 행렬 N 분할

Qwen kernelwise artifact는 `pipelines[0].devices = {"0": "npu:0:0-3"}`, `parallel_config.tensor_parallel_size=4`를 쓰고, 각 EDF는 `binary_shape=[1,1,1,N]`과 `binary_info.chip0_cluster0` 하나를 싣는다. 네 PE가 하나의 fused group을 이루고 image 하나를 공유한다. 자체 native stage는 같은 배치를 사용한다: layout은 `clusters_per_chip=1`, serve 인자는 `--devices npu:0:0-3`이다.

## Group 실행 계약

| 계층 | 값 | 좌표 |
|---|---|---|
| 관리 SFR | slice-control `+8 = ordinal \| ((group_count>1)<<32)`, TUC `+8`·tensor-DMA `+8 = fusion` | [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md) |
| PEOS | TUC `0x0c000008` ordinal 0이 PEC·TUC와 task를 실행하고 ordinal 1..3은 WFE loop에 머문다 | [PE_BOOTSTRAP_RUNTIME.md](PE_BOOTSTRAP_RUNTIME.md) |
| Task | lead PE의 AArch64 core 하나가 task 전체를 실행한다 | EDF image 1개 |
| TUC | lead의 LOADSFR·EXEC가 group의 모든 tensor unit을 구동한다 | 공급 image의 EXEC는 lead 명령열에만 있다 |
| DMA_W | operand slot p는 fused PE p의 tensor DMA가 실행한다; `0xffffffff`는 빈 slot이다 | 아래 공급 image 좌표 |

공급 last T128 member `3aa4aab44071be8cb22388260eee3ea3.edf`의 PE image(EDF byte 1364부터)에서:

- `0x9314..0x9340`: `window = ((([0xfffe0]+0x80)<<3) + ([0xfffe8]&3)) << 29`를 `0xffed8`에 둔다. `0xfffe0`은 virtual NPU, `0xfffe8`은 physical PE다.
- `0x0070..0x0138`: `[0xffed0]`의 256B descriptor 네 개에 PE별 source·destination을 쓴다.
- `0x0248..0x02fc`: DMA_W(`0x2c000000`) operand slot 0에 `[0xffed0]`, slot 1..3에 `[0xffed0]+[0xffed8]+0x100/0x200/0x300`을 싣는다. Sibling PE는 lead SPM의 descriptor를 lead window로 읽는다.
- `0x37f8`, `0x3958`: descriptor destination은 PE-local slice 주소 `0x1000_xxxx`다. 실행 PE가 자기 slice에 쓴다.

```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 3aa4aab44071be8cb22388260eee3ea3.edf | dd bs=1 skip=1364 count=75264 status=none > last.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x9314 --stop-address=0x9344 last.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x248 --stop-address=0x300 last.bin
```

## 자체 행렬 body의 PE 분할

`contrib/polytime-fxb-compiler/src/native_matmul.rs::Placement`는 `CLUSTER`(fused PE 4)와 `SINGLE`(1)을 제공하고 `MatmulPlan::default()`는 `CLUSTER`다. Prologue는 공급 식과 같은 lead window를 frame `WINDOW`에 둔다. `globalize`는 slot p≥1에 쓰는 lead SCM 주소(`<0x1000_0000`)에 window를 더하고 HBM 주소는 그대로 둔다.

| 대상 | slot p descriptor |
|---|---|
| weight | source `W + (panel + 128p)·stride`, destination local `0x1001_0000` |
| input | source 같은 input row, destination local `0x1000_0000` |
| gather | source local `0x1002_0000`, destination lead SCM packet row `(4j+p)·1024` |

한 panel은 `active·128` channel이다. 128-row sub-panel이 PE마다 하나씩 들어가고, 64 channel 이하 tail은 channel group 0만 싣는 PE 0 sub-panel이다. 64 초과 128 미만 tail과 정렬 조건 밖의 weight는 lead PE 하나가 packed panel로 계산한다. 쉬는 PE와 빈 row의 DMA slot은 `0xffffffff`이고 그 EXEC 결과는 SRAM에 남아 packing 단계가 건너뛴다. 단일 PE 배치는 같은 image에서 slot 1..3을 비운다.

Frame은 SCM task window `[0x314000,0x360000)` 안에 놓인다. `native_task.rs::emit_image`는 정적 native stack이 이 window 바닥을 넘으면 EDF HBM stack을 쓴다; 그 경우 `globalize`는 HBM 주소를 그대로 넘긴다. K leaf schedule([DPE_TILING.md](DPE_TILING.md)의 G>1)은 lead PE 하나로 실행한다.
