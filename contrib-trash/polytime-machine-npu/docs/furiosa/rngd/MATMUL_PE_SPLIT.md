# 자체 행렬 body의 fused PE 분할

`contrib/polytime-machine-npu/src/compiler/native_matmul.rs::Placement`는 `CLUSTER`(fused PE 4)와 `SINGLE`(1)을 제공하고 `MatmulPlan::default()`는 `CLUSTER`다. Prologue는 공급 식과 같은 lead window를 frame `WINDOW`에 둔다([PE_FUSED_PLACEMENT.md](PE_FUSED_PLACEMENT.md)). `globalize`는 slot p≥1에 쓰는 lead SCM 주소(`<0x1000_0000`)에 window를 더하고 HBM 주소는 그대로 둔다.

| 대상   | slot p descriptor                                                         |
| ------ | ------------------------------------------------------------------------- |
| weight | source `W + (panel + 128p)·stride`, destination local `0x1001_0000`       |
| input  | source 같은 input row, destination local `0x1000_0000`                    |
| gather | source local `0x1002_0000`, destination lead SCM packet row `(4j+p)·1024` |

한 panel은 `active·128` channel이다. 128-row sub-panel이 PE마다 하나씩 들어가고, 64 channel 이하 tail은 channel group 0만 싣는 PE 0 sub-panel이다. 64 초과 128 미만 tail과 정렬 조건 밖의 weight는 lead PE 하나가 packed panel로 계산한다. 쉬는 PE와 빈 row의 DMA slot은 `0xffffffff`이고 그 EXEC 결과는 SRAM에 남아 packing 단계가 건너뛴다. 단일 PE 배치는 같은 image에서 slot 1..3을 비운다.

Frame은 SCM task window `[0x314000,0x360000)` 안에 놓인다. `native_task.rs::emit_image`는 정적 native stack이 이 window 바닥을 넘으면 EDF HBM stack을 쓴다; 그 경우 `globalize`는 HBM 주소를 그대로 넘긴다. K leaf schedule([DPE_TILING.md](DPE_TILING.md)의 G>1)은 lead PE 하나로 실행한다.

```sh
rg -n 'enum Placement|CLUSTER|SINGLE|fn globalize|WINDOW' contrib/polytime-machine-npu/src/compiler/native_matmul.rs
rg -n 'SCM_STACK_FLOOR|pub fn emit_image' contrib/polytime-machine-npu/src/compiler/native_task.rs
```
