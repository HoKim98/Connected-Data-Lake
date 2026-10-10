# GPT-OSS-120B 하드웨어 구성

하드웨어 실행은 `/mnt/build/npu-hw.lock`을 보유한다. 측정은 runner `furiosa-npu-driver-rngd-runner experiment --goal N`이고, `benchmarks/<kind>-*`에 runner 명령 script와 결과를 둔다.

| 공통      | 값                                                                                                                                                                                                 |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| VM        | q35 KVM split irqchip, `-cpu host`, 64 vCPU, 104G, kernel 7.0.0-30-generic, 9p rootfs, hostfwd 18126→8000                                                                                          |
| 카드 N    | polylogy/control `survey`(`claim::rngd_class`의 RNGD class)가 free로 보고하는 vfio-pci 함수를 그 topology 순서로 N개, `pref64-reserve=128G`; insmod마다 guest RNGD 함수 reset, BAR0+0x4000018c W1C |
| serve     | FXB manifest `parallel_config` tp×pp = 8N, `--devices npu:0..N-1 --no-enable-jit-compilation`, `TIKTOKEN_RS_CACHE_DIR` 어휘 cache; 공식 artifact는 N=4(RC5 `{32,1}`)                               |
| 요청 R    | chat "List the integers from 1 through 100…", max_tokens 16, temperature 0, token id·top-5 logprob                                                                                                 |
| 블록      | 다른 prompt 1, warm-up 5, 표본 50; client는 NPU host                                                                                                                                               |
| 동등 조건 | token id = official, 기하평균 비 95% CI(log Welch t, HAC lag 5) ∋ 1 또는 상한 < 1                                                                                                                  |

| 목표·구성       | 구성 요소                                                                                                                                                                                          | 성립 조건                                                                                |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| 1 모듈 (CPU)    | `examples/furiosa-npu-driver-rngd` kmod [GPT_LOAD_CHANNELS](GPT_LOAD_CHANNELS.md), [PE_PEER_HBM](PE_PEER_HBM.md) +256 MiB; runner의 own.ko, 원형 kbuild의 official.ko                              | vermagic 7.0.0-30-generic                                                                |
| 1 측정 (HW)     | 순서 own, official, official, own, own, official; 297 EDF FXB `…2606290751.fxb`; dmesg `uring opcode=`·`-16`, `io_metrics`, 대기 stack                                                             | `/v1/models` 200, `-16`·`-110` 0줄, 동등 조건                                            |
| 2 compile (CPU) | polytime이 guest `.poly`(`services/ai-inference/gpt-oss-120b`)의 operator row를 stage마다 static TUC command schedule로 lower한다([LOWER_RNGD](LOWER_RNGD.md))                                     | 모든 row가 unit program을 받고, stage 명령열이 공식 EDF task 명령열과 같은 구조다        |
| 2 측정 (HW)     | 자체 모듈 위 wasm-direct가 stage를 실행하고 공식 serve와 같은 요청을 받는다; stage별 PE 시간과 공식 EDF task 시간                                                                                  | 동등 조건, stage마다 공식 이하                                                           |
| 3 결선 (CPU)    | [GPT_GATEWAY](GPT_GATEWAY.md) guest 호출·trace, [GATEWAY_CARDS](GATEWAY_CARDS.md) polylogy plan(구간 상수 ≤ 카드 메모리)·`groups.rs` group별 상주; 입력 guest `.poly` 하나                         | EDF 50개, admission 30개, warm-up token id = official                                    |
| 3 측정 (HW)     | `wasm-direct gateway --polytime-mode aot`, 시작 모듈 0개, `.ko`는 실행 파일 옆, PE clock은 [500 MHz 해제](PE_CLOCK_RELEASE.md); 순서 official, gateway, gateway, official; `io_metrics` H2D·PE·D2H | gateway/official 동등 조건, CPU 경로 호출 0, 요청당 weight H2D 0 B, Furiosa 프로세스 0개 |
