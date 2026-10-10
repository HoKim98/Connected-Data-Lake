# GPT-OSS 칩 배치와 칩 간 교환

`contrib/polytime-machine-npu/src/compiler/descriptor.rs`가 stage를 칩 N개에 펼친다. 칩 사이 교환은 PE peer DMA다.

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
