# 자체 EDF Qwen 서빙

native layout 컴파일은 자체 EDF 59개(T·A bucket 64·96·128 포함)와 `model.fxb`를 만들고, `furiosa-llm serve <model dir> --fxb model.fxb --devices npu:0:0-3 --no-enable-jit-compilation`이 자체 모듈 위에서 적재한다([FXB_SERVE_PORTS.md](FXB_SERVE_PORTS.md)). layout은 prefill attention role에 `dense_attention`([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md))을, 최상위에 `one_row_k_groups: false`([EDF_PROGRAM_BYTES.md](EDF_PROGRAM_BYTES.md))를 둔다. first·mid의 Q·K·V bias word는 loader weight 순서(V·K·Q)로 이은 층별 row 표 하나(`constant_layers.tensors`, byte `offset`, [KERNELWISE_SERVE.md](KERNELWISE_SERVE.md))를 가리키고 mid word 38이 그 row 간격이어서, bias가 연속이면 한 copy로 window에 온다. decode attention role은 `tensor_scores`와 B=1 `bucket_entries`(`cached_attention_row`)를, 여러 row tokenwise role은 `entry`로 `*_tokenwise_rows`를 둔다([NATIVE_ATTENTION.md](NATIVE_ATTENTION.md), [EDF_PROGRAM_BYTES.md](EDF_PROGRAM_BYTES.md)). 고정 VM 요청 지연(`benchmarks/rngd-qwen-own-edf-20261003T121210`, 블록 8개, 16 token): 48 token은 자체 161.55 ms, 공식 159.50 ms, 비 1.013 [0.999, 1.027](token id 92/92 일치)이고 80 token은 180.81·161.72 ms, 비 1.118 [1.103, 1.134](token id 92/92 일치)다. 같은 두 prompt에서 decode attention QK를 core가 계산하는 tree는 1.041 [1.016, 1.066]·1.186 [1.153, 1.220]이다(`benchmarks/rngd-qwen-own-edf-20261003T114141`). PE trace(`benchmarks/rngd-qwen-stage-profile-20261003T122608`): decode step 7.65–8.99 ms(중앙값 8.25), prefill 24.4–29.0 ms(T=64)·37.9 ms(T=96); 공식 decode step 8.01 ms, prefill 20.05 ms다. decode step 사이 host 간격은 서버 시작마다 0.6~0.7 ms 또는 1.2~1.3 ms로 갈린다.

| 항목 | 내용 |
|---|---|
| decode bucket | layout T에 1을 두어 sequence 하나의 decode step이 B=1 attention·T=1 stage로 돌고, T=1 stage는 `*_tokenwise_row` entry로 들어간다([KERNELWISE_SERVE.md](KERNELWISE_SERVE.md)) |
| PE 실행 제한 | 모듈 인자 `ipc_timeout_ms` → `Inst::Init` leaf 끝 u64 초 |
| profile | layout `profile: true` → stage·body·bulk copy CNTVCT 합이 `0x408000..0x40e000`(EDF당 512 B)에, 행렬 phase가 `0x40e000`에 쌓이고 모듈 인자 `pe_profile`이 읽는다 |
| 출력 기록 | 출력 port의 HBM 내용은 VM·모듈 재적재를 거쳐 유지되어, 비교 블록마다 다른 prompt 요청이 먼저 출력을 덮는다 |

decode step 호출당 지연(B=1, T=1, A=64, `profile: "stages"`·`true`, `benchmarks/rngd-qwen-stage-profile-20261003T122608`):

| stage | 지연 | 구성 |
|---|---|---|
| first | 44.3 µs | Q·K·V 합본 matmul 17.6 µs |
| mid ×23 | 179.2 µs (text 118.8 KB) | 행렬 133 µs(QKV·gate FP32 48.4, O·up·down BF16 84.8), bulk copy 10.2, RMSNorm 6.9, SiLU·곱 8.9 µs |
| decode attention ×24 | 54.0 µs(A=64), 79.0(A=96), 89.1(A=128) | QK는 tensor unit batch 13.7 µs와 반올림 KV head당 1.4 µs, PV는 core FMLA 한도로 KV head당 11.5 µs |
| last | 883.4 µs | LM head(N 151936) 약 736 µs |

호출마다 stage 밖에서 약 25 µs(PE runtime launch)와 프로그램 1 KiB당 0.175 µs가 더해진다. prefill 호출당(first·mid·attention·last): T=A=64 0.35·0.74·0.17·1.67 ms, T=A=96 0.54·1.11·0.26·2.53 ms. mid T=64 0.74 ms는 행렬 341(입력 row를 slice마다 복제), 구간 RMSNorm 151, bulk copy 40, RoPE 39, BF16 합 34, cache scatter 28 µs다.

T=1 row entry는 O·down 출력, 잔차 합, RMSNorm row, Q·K·V 곱을 SCM window에 두고 행렬이 그 window를 Y로 쓰며(`post_attention_row`, `project_row`), K·V row는 window에서 cache slot으로 scatter한다. 여러 row stage는 trailing row 묶음을 한 번 계산하고 출력 row를 복제한다(`leading_rows`, `replicate_rows`).

PE 코어: HBM load ≤32 B당 300 ns, store 70-80 ns, SCM 2 ns. `MemoryCopy` ≥256 B는 lead PE tensor DMA(`native_copy.rs`)가 옮긴다(HBM→SCM 50 KiB 5.68 µs). DMA 대역은 [TUC_DMA.md](TUC_DMA.md)에 있다.

source 좌표: `polytime-fxb-compiler/src/{descriptor,native_matmul,native_rows,native_stream,device_separate_attention}.rs`, `qwen2.5-0.5b/guest/src/serving.rs`, `furiosa-npu-driver-rngd/guest/src/kmod/pe.rs::pe_profile`.
