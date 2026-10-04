# GPT-OSS 칩 배치와 칩 간 교환

`polytime-fxb-compiler/src/descriptor.rs`가 stage를 칩 N개에 펼치고 `native_moe.rs::Shard`가 O partial과 expert 결과를 PE peer DMA로 모은다.

| 항목 | 값 |
|---|---|
| 칩 수 | N = `tensor_parallel_size` / (`clusters_per_chip` × `cluster_pes`, 기본 4); `furiosa-llm serve` engine은 `num_key_value_heads`를 나누는 N을 받는다 |
| 칩 순서 | 칩 c = polylogy lease ring 순서의 c번째 카드(`DeviceClaim::open_sessions`, peer-group ordinal c, [DEVICE_CLAIM](DEVICE_CLAIM.md)) |
| image | `binary_shape [N, clusters, 1, slot]`, 칩마다 cluster 0에 같은 text, 나머지 cluster는 진입 즉시 반환 |
| port | role `chip_split [[port, axis], ..]`(출력은 `{"output": i}`) → `LabelStride{axis, s}×N`, s = ⌈extent/N⌉; 그 밖은 `Broadcast×N` |
| head | 칩 c는 query·KV head의 c번째 N분할: Q/K/V weight·bias row, k/v cache axis 2(engine KV 배치), query·attention 출력 열, sinks, O weight 열; stage word Qh·KVh는 칩당 수 |
| 출력 | io block `NpuDramShared`, 칩마다 전체 Copy 조각 |
| weight block | host `[chip N, inner]`, 칩별 linear memory, placement word 256 B: +0 칩 번호, +8 shared block 주소(진입 때 X0 slot 3), +16 교환 순번, +64 outbox 64 B |
| stack | slot 2 NpuDram native stack, slot 3 NpuDramShared 교환 영역(stage마다 다른 구간, 크기 = 구간 끝) |
| role key | `moe`·`attention`·`rows`·`mxfp4`가 식 평가 뒤 stage key가 되어 그 lowering만 켠다(`LeafLowering::stage_key`); attention 식 기호 `G`·`M` = gather·mask 폭 |

## Mixture 교환

mid·last role은 weighted_v·O weight를 axis 1, expert port 7..15를 axis 0으로 나눈다. 칩마다 O partial(FP32)을 교환해 칩 순서로 더하고, 잔차·RMSNorm·router·top-k는 모든 칩이 같은 값을 낸다. 칩 c는 expert c·s..min((c+1)·s, E)의 stash row `bf16(bf16(d+b)·w)`를 만들어 두 번째 교환으로 보낸다.

| 단계 | 동작 |
|---|---|
| token | `tag<<32 \| 순번`, tag = loader uuid 앞 8 hex ⊕ EDF ordinal |
| 송신 | peer p마다 `peer_dma`(slot `0xfff90`): row 블록 → p의 영역 `(parity·N+c)·region`, outbox → p의 flag `2N·region+(parity·N+c)·64`; `yield_task(0x300\|id, 0, 0)`(slot `0xfffc0`)은 전송 완료 지점에서 돌아온다(공급 mid image `0x1aa40`) |
| 수신 | 자기 flag(p)를 `dc civac` 뒤 읽어 token과 같으면 0으로 지운다; 2^32회 한도 상태 37 |
| 합 | O: 칩 순서 `((P0+P1)+…)`; expert: rank 순서로 owner 칩의 row를 0.0부터 더해 source 반올림을 따른다 |

peer 주소 = `((0x80+N+p·⌊(16−N)/N⌋)<<32) + (shared 주소 − 0xc0_0000_0000) + offset`([RUNTIME_HBM_ADDRESS](RUNTIME_HBM_ADDRESS.md)). parity 교대로 한 영역의 row는 모든 칩이 더한 다음 새 값을 받는다. 장치 조건: 모든 칩의 shared stack이 같은 task offset, PEOS가 두 callback slot을 둔다.

## 서빙

칩 4개 `--fxb` 서빙(`benchmarks/rngd-gpt-own-edf-*`)의 token id는 공식 artifact와 같다. 공급 RC0 FXB의 같은 bucket EDF와 공개 port 순서·dtype·원 모양이 같고, layout은 PE 객체·target contract를 쓰지 않는다.
