# GPT-OSS-120B 하드웨어 구성

하드웨어 실행은 `/mnt/build/npu-hw.lock`을 보유한다. 스크립트·JSON은 `benchmarks/rngd-gpt-<kind>-*`에 둔다. kind는 목표 1 driver, 목표 2 own-edf, 목표 3 gateway다.

| 공통 | 값 |
|---|---|
| VM | q35 KVM split irqchip, `-cpu host`, 64 vCPU, 104G, kernel 7.0.0-30-generic, 9p rootfs, hostfwd 18126→8000 |
| 카드 N | polylogy/control `survey`(`polytime-npu-claim --class`의 RNGD class)가 free로 보고하는 vfio-pci 함수를 그 topology 순서로 N개, `pref64-reserve=128G`; insmod마다 guest RNGD 함수 reset, BAR0+0x4000018c W1C |
| serve | FXB manifest `parallel_config` tp×pp = 8N, `--devices npu:0..N-1 --no-enable-jit-compilation`, `TIKTOKEN_RS_CACHE_DIR` 어휘 cache; 공식 artifact는 N=4(RC5 `{32,1}`); `--fxb` engine은 N \| `num_key_value_heads` |
| 자체 bucket | T {1,4,128}, A {128,256}, extend (A,q) {(128,4),(256,4),(256,128)}: prefix cache·chunked prefill on; `moe` `clusters: 2` |
| 요청 R | chat "List the integers from 1 through 100…", max_tokens 16, temperature 0, token id·top-5 logprob |
| 블록 | 다른 prompt 1, warm-up 5, 표본 50; client는 NPU host |
| 동등 조건 | token id = official, 기하평균 비 95% CI(log Welch t, HAC lag 5) ∋ 1 또는 상한 < 1 |

| 목표·구성 | 구성 요소 | 성립 조건 |
|---|---|---|
| 1 모듈 (CPU) | `examples/furiosa-npu-driver-rngd` kmod [GPT_LOAD_CHANNELS](GPT_LOAD_CHANNELS.md), [PE_PEER_HBM](PE_PEER_HBM.md) +256 MiB; runner의 own.ko, 원형 kbuild의 official.ko | vermagic 7.0.0-30-generic |
| 1 측정 (HW) | 순서 own, official, official, own, own, official; 297 EDF FXB `…2606290751.fxb`; dmesg `uring opcode=`·`-16`, `io_metrics`, 대기 stack | `/v1/models` 200, `-16`·`-110` 0줄, 동등 조건 |
| 2 결선 (CPU) | [GPT_CHIP_PLACEMENT](GPT_CHIP_PLACEMENT.md): `manifest.rs` gpt_oss 역할 14/2·28/2·18/1·6/1, `descriptor.rs` leaf 4종·role key, `binary_shape [N,2,1,slot]`, head·expert·LM head 칩 분할, `native_moe.rs` O partial·stash 교환 PE opcode 0x80, expert plane은 fused GEMV([GPT_DEVICE_LEAVES](GPT_DEVICE_LEAVES.md)); 입력 config·checkpoint·serving `.poly`, loader `parallel_config {8N,1}` | 자체 EDF 100%, 포트 = [GPT_FXB_SERVE_PORTS](GPT_FXB_SERVE_PORTS.md) |
| 2 적재 (HW) | own.ko·자체 FXB, 모델 디렉터리 = config·tokenizer·safetensors·LICENSE 링크; `profile`·`pe_profile` 시간 | HTTP 200, R token id = official |
| 2 측정 (HW) | official·own-fxb, 1 측정 순서 | 동등 조건 |
| 3 결선 (CPU) | [GPT_GATEWAY](GPT_GATEWAY.md) guest 호출·trace, [GATEWAY_CARDS](GATEWAY_CARDS.md) `acquire_spread`(카드 수 = 상수 byte·polylogy free 함수)·`placed.rs` 카드별 상주; 입력 guest `.poly` 하나 | EDF 50개, admission 30개, warm-up token id = official |
| 3 측정 (HW) | `wasm-direct gateway --polytime-mode aot`, 시작 모듈 0개, `.ko`는 실행 파일 옆; 순서 official, gateway, own-fxb, own-fxb, gateway, official; `io_metrics` H2D·PE·D2H | gateway/official 동등 조건, CPU 경로 호출 0, 요청당 weight H2D 0 B, Furiosa 프로세스 0개 |
