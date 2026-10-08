# GPT-OSS 칩 배치와 칩 간 교환

`contrib/polytime-machine-npu/src/compiler/descriptor.rs`가 stage를 칩 N개에 펼치고 `native_moe.rs::Shard`가 O partial과 expert 결과를 PE peer DMA로 모은다.

| 항목         | 값                                                                                                                                                                    |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 칩 수        | N = `tensor_parallel_size` / (`clusters_per_chip` × `cluster_pes`, 기본 4); `furiosa-llm serve` engine은 `num_key_value_heads`를 나누는 N을 받는다                    |
| 칩 순서      | 칩 c = polylogy lease ring 순서의 c번째 카드(`RngdBackend::open`, peer-group ordinal c, [DEVICE_CLAIM](DEVICE_CLAIM.md))                                              |
| image        | `binary_shape [N, clusters, 1, slot]`, 칩마다 cluster 0에 같은 text, 나머지 cluster는 진입 즉시 반환                                                                  |
| port         | role `chip_split [[port, axis(, align)], ..]`(출력은 `{"output": i}`) → `LabelStride{axis, s}×N`, s = ⌈extent/N⌉을 align 배수로 올린 값; 그 밖은 `Broadcast×N`        |
| head         | 칩 c는 query·KV head의 c번째 N분할: Q/K/V weight·bias row, k/v cache axis 2(engine KV 배치), query·attention 출력 열, sinks, O weight 열; stage word Qh·KVh는 칩당 수 |
| 출력         | io block `NpuDramShared`; device→host Copy 조각은 (칩 c의 device 구간, host 구간 c·s..) 순서 쌍                                                                       |
| LM head      | last role: `lm_head_weight` axis 0·logits axis 1을 align 128로 나눈다(칩 4개 s = 50304); stage word V = s. K-group 본문은 칩당 channel이 8·E·PE 배수일 때 돈다        |
| weight block | host `[chip N, inner]`, 칩별 linear memory, placement word 256 B: +0 칩 번호, +8 shared block 주소(진입 때 X0 slot 3), +16 교환 순번, +64 outbox 64 B                 |
| stack        | slot 2 NpuDram native stack, slot 3 NpuDramShared 교환 영역(stage마다 다른 구간, 크기 = 구간 끝)                                                                      |
| role key     | `moe`·`attention`·`rows`·`mxfp4`가 식 평가 뒤 stage key가 되어 그 lowering만 켠다(`LeafLowering::stage_key`); attention 식 기호 `G`·`M` = gather·mask 폭              |

## Mixture 교환

mid·last role은 weighted_v·O weight를 axis 1, expert port 7..15를 axis 0으로 나눈다. 칩마다 O partial(FP32)을 교환해 칩 순서로 더하고, 잔차·RMSNorm·router·top-k는 모든 칩이 같은 값을 낸다. 칩 c는 expert c·s..min((c+1)·s, E)의 stash row `bf16(bf16(d+b)·w)`를 만들어 두 번째 교환으로 보낸다.

| 단계  | 동작                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| token | `tag<<32 \| 순번`, tag = loader uuid 앞 8 hex ⊕ EDF ordinal                                                                                                                                                                                                                                                                                                                                                                                |
| 송신  | 두 round: round 0은 peer마다 `peer_dma`(slot `0xfff90`)로 row 블록 → p의 영역 `(parity·N+c)·region`, round 1은 outbox → p의 flag `2N·region+(parity·N+c)·64`; round마다 모든 peer의 요청을 먼저 게시하고 요청 id마다 `yield_task(0x300\|id, 0, 0)`(slot `0xfffc0`, 전송 완료 지점에서 반환, 공급 mid image `0x1aa40`)을 부른다. 자체 kmod는 요청마다 PLDA channel(8개)을 따로 잡아 한 round의 전송이 겹치고, flag는 row 완료 뒤에 출발한다 |
| 수신  | 자기 flag(p)를 `dc civac` 뒤 읽어 token과 같으면 0으로 지운다; 2^26회 한도 상태 37                                                                                                                                                                                                                                                                                                                                                         |
| 합    | O: 칩 순서 `((P0+P1)+…)`; expert: rank 순서로 owner 칩의 row를 0.0부터 더해 source 반올림을 따른다                                                                                                                                                                                                                                                                                                                                         |

peer 주소 = `((0x80+N+p·⌊(16−N)/N⌋)<<32) + (shared 주소 − 0xc0_0000_0000) + offset`([RUNTIME_HBM_ADDRESS](RUNTIME_HBM_ADDRESS.md)). parity 교대로 한 영역의 row는 모든 칩이 더한 다음 새 값을 받는다. 장치 조건: 모든 칩의 shared stack이 같은 task offset, PEOS가 두 callback slot을 둔다.

## 칩 안 두 cluster의 expert 분담

role `moe` key `clusters: 2`이면 `LeafLowering::worker`가 cluster 1 본문(`native_moe::emit_worker`)을 내고, `native_task::emit_worker`가 X20 = linear memory 기준으로 그 본문을 부르는 cluster 1 task를 만든다. lead(cluster 0)와 worker는 linear memory의 mailbox로 만난다.

| mailbox          | 쓰는 쪽       | 값                                                        |
| ---------------- | ------------- | --------------------------------------------------------- |
| +0 / +64         | lead / worker | 각자 호출 수(호출마다 1 증가, 양쪽이 같은 호출에 같은 수) |
| +128             | lead          | `count << 8 \| 1` expert 게시, `\| 2` lead 단독           |
| +192             | worker        | `count << 8 \| 1` 완료                                    |
| +256.. / +1024.. | lead          | frame locals(L_WORDS..PORTS+128), arena routes..entries   |

block 하나인 호출에서 lead는 route·dispatch 뒤 게시하고, expert 순서로 행이 있는 expert를 번갈아 짝수 번째는 lead, 홀수 번째는 worker가 맡는다. worker는 게시를 2^18회까지 기다리고, 자기 gathered·up·gate·activated·down·dequantized·matrix 영역과 공유 stash에 쓰고 완료를 쓴다. lead는 완료를 2^18회까지 기다리고, 그 횟수가 지나면 홀수 번째 expert도 직접 계산한다. block이 여럿인 호출과 게시 전에 끝나는 호출은 단독 게시로 worker를 끝낸다.

## 서빙

칩 4개, 두 cluster 분담, extend bucket, 두 round 교환, slot 4개 점수 step, 자체 모듈 peer DMA register 읽기 축소 구성의 요청 R은 own/official 1.957 [1.934, 1.980](평균 635.6 / 325.3 ms, 165회 token id 일치)이다. 공급 RC0 FXB의 같은 bucket EDF와 공개 port 순서·dtype·원 모양이 같고, EDF member는 모두 자체 compile 결과다.
