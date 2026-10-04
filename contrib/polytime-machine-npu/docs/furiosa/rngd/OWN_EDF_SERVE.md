# 자체 EDF Qwen 서빙

native layout 컴파일은 자체 EDF 124개(T·A bucket 48..128의 16 간격, 256, 1024..4096)와 `model.fxb`를 만들고, `furiosa-llm serve <model dir> --fxb model.fxb`가 자체 모듈로 적재한다([FXB_SERVE_PORTS.md](FXB_SERVE_PORTS.md)).

| layout | 내용 |
|---|---|
| prefill attention | `dense_attention`([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md)); 최상위 `one_row_k_groups: false`([EDF_PROGRAM_BYTES.md](EDF_PROGRAM_BYTES.md)) |
| Q·K·V bias | V·K·Q 순서 층별 row 표 `constant_layers.tensors`의 byte `offset`, mid word 38은 row 간격, 연속 bias는 copy 1회([KERNELWISE_SERVE.md](KERNELWISE_SERVE.md)) |
| decode | T 목록의 1이 B=1 attention(`tensor_scores`, `bucket_entries` `cached_attention_row`)과 T=1 `*_tokenwise_row` entry를 고른다([NATIVE_ATTENTION.md](NATIVE_ATTENTION.md)) |
| 다중 row | `entry` `*_tokenwise_rows`; trailing row 묶음 1회 계산과 출력 row 복제(`leading_rows`, `replicate_rows`) |
| PE 실행 제한 | 모듈 인자 `ipc_timeout_ms`가 `Inst::Init` leaf 끝 u64 초 값 |
| `profile: true` | stage·body·bulk copy CNTVCT 합 `0x408000..0x40e000`(EDF당 512 B), 행렬 phase `0x40e000`; 모듈 인자 `pe_profile`이 읽는다 |

출력 port HBM 내용은 VM·모듈 재적재 너머 유지된다. 고정 VM 요청 지연(`benchmarks/rngd-qwen-own-edf-*`, 블록 8개, 출력 16 token, token id 92/92 일치):

| prompt token | 자체 ms | 공식 ms | 비 [신뢰구간] |
|---|---:|---:|---|
| 48 | 155.40 | 164.66 | 0.944 [0.922, 0.967] |
| 80 | 173.13 | 163.33 | 1.061 [1.034, 1.088] |
| 110 | 186.51 | 165.50 | 1.127 [1.105, 1.150] |

PE trace(`benchmarks/rngd-qwen-stage-profile-*`, 48·80·110 token): decode step 중앙값 8.0·8.51·8.98 ms, prefill 21.0·28.1·34.0 ms; 공식 decode step 8.01 ms, prefill 20.05 ms. decode step 간 host 간격: 서버 기동별 0.6–0.7 또는 1.2–1.3 ms.

| decode 호출 | 지연 | 구성 |
|---|---|---|
| first | 44.0 µs | Q·K·V 합본 matmul 17.6 µs |
| mid ×23 | 179.6 µs(text 119.8 KB) | 행렬 133(QKV·gate FP32 48.4, O·up·down BF16 84.8), bulk copy 10.2, RMSNorm 6.9, SiLU·곱 8.9 µs |
| attention ×24 | 위치 49–80 52.7, 81–112 76.9, 113–128 93.5 µs | 위치 n개: PV core FMLA 0.29·n, 최대·지수 0.1·n µs |
| last | 885.0 µs | LM head(N 151936) 약 736 µs |

호출당 추가 지연은 PE runtime launch 약 25 µs + 프로그램 KiB당 0.175 µs다. prefill 호출(first·mid·attention·last): T=A=48 0.28·0.59·0.11·1.51 ms, 80 0.33·0.76·0.20·2.22 ms, 112 0.35·0.96·0.25·2.50 ms. mid T=80은 행렬 483(slice별 입력 복제), RMSNorm 96, RoPE 53, BF16 합 36 µs다.

T=1 row entry는 O·down 출력·잔차 합·RMSNorm row·Q·K·V 곱을 SCM window의 행렬 Y로 두고(`post_attention_row`, `project_row`) K·V row를 cache slot으로 scatter한다. PE core: HBM load ≤32 B당 300 ns, store 70–80 ns, SCM 2 ns. `MemoryCopy` ≥256 B는 lead PE tensor DMA(`native_copy.rs`, HBM→SCM 50 KiB 5.68 µs, [TUC_DMA.md](TUC_DMA.md))다.

source: `polytime-fxb-compiler/src/{descriptor,native_matmul,native_rows,native_stream,device_separate_attention}.rs`, `kmod/pe.rs::pe_profile`.
