# GPT-OSS-120B 하드웨어 단계

진입 조건: Qwen 목표 1–3 판정 기록, Qwen 파일 편집 종료, `/mnt/build/npu-hw.lock` 보유. 단계마다 [실험 계약](EXPERIMENT_CONTRACT.md)의 스크립트·JSON을 `benchmarks/rngd-gpt-<kind>-*`에 둔다.

| 공통 | 값 |
|---|---|
| VM | q35 KVM split irqchip, `-cpu host`, 64 vCPU, 104G, kernel 7.0.0-30-generic, 9p rootfs, hostfwd 18126→8000 |
| 카드 | 9d·9e·e3·e4 vfio-pci, `pref64-reserve=128G`; insmod마다 sysfs reset, BAR0+0x4000018c W1C |
| serve | SDK 2026.3.0 `-tp 32 --devices npu:0,npu:1,npu:2,npu:3 --no-enable-jit-compilation` |
| 요청 R | chat "List the integers from 1 through 100…", max_tokens 16, temperature 0, token id·top-5 logprob |
| 블록 | 다른 prompt 1 → warm-up 5 → 표본 50, client NPU host |
| 판정 | token id = official, 기하평균 비 95% CI(log Welch t, HAC lag 5) ∋ 1 또는 상한 < 1 |

1. 모듈 (CPU) `kmod/{admin,node,peer,transfer}.rs`에 [GPT_LOAD_CHANNELS](GPT_LOAD_CHANNELS.md) §수정 적용, [PE_PEER_HBM](PE_PEER_HBM.md) +256 MiB.
   runner `toolchain/shim/module` → own.ko, 원형 kbuild → official.ko. 완료: vermagic 7.0.0-30-generic.
2. 목표 1 적재 (HW) arm official → own, 297 EDF FXB `…2606290751.fxb`. dmesg `uring opcode=`·`-16`,
   `io_metrics`, 대기 stack 수집. 완료: `/v1/models` 200 ≤ 1200 s, `-16` 0줄, R 20회 token id = official.
3. 목표 1 측정 (HW, kind driver) official, own, own, official, official, own. 완료: 판정.
4. 목표 2 결선 (CPU) `polytime-fxb-compiler/src`: `descriptor.rs` leaf 4종·layout 키 moe·attention·rows·mxfp4,
   `manifest.rs` gpt_oss 역할 14/2·28/2·18/1·6/1, bucket T {1,128}·B1 A {128,256}, `edf.rs` `binary_shape [4,2,1,N]`,
   `inter_chip_axes` 분할, 칩 간 부분합 PE opcode 0x80. 입력 config·safetensors 15·tokenizer·serving `.poly`,
   loader `parallel_config {32,1}`. 완료: 자체 EDF 100%, 포트 = [GPT_FXB_SERVE_PORTS](GPT_FXB_SERVE_PORTS.md).
5. 목표 2 적재 (HW) own.ko·자체 FXB, 모델 디렉터리 = config·tokenizer·safetensors·LICENSE 링크.
   max_tokens 1 top-5, `pe_profile` 역할별 시간. 완료: HTTP 200, R token id = official.
6. 목표 2 측정 (HW, kind own-edf) official ↔ own-fxb, 순서 3단계와 같음. CI 상한 > 1이면
   최대 격차 역할의 컴파일러 라운드(attention DPE, MXFP4 dequant Main, mixture stack) → 6단계. 완료: 판정.
7. 목표 3 결선 (CPU) `polytime-frontend-llvm`(`Mxfp4::decode_block` placement), `runtime/{claim,resident,driver}.rs`
   (함수 4개 claim, 칩별 image, peer group), `offload.rs`·`admission.rs`, `hinted.rs`(칩 수 = 상주 byte·빈 함수).
   입력 guest `.poly` 하나. 완료: hinted root 6개 배치, 파일 상수 port 687개 65,248,815,744 B.
8. 목표 3 측정 (HW, kind gateway) `wasm-direct gateway --polytime-mode aot`, 시작 모듈 0개, `.ko`는 실행 파일 옆.
   순서 gateway, own-fxb, official, official, own-fxb, gateway; 블록 R 20 + 다른 길이 10, `io_metrics` H2D·PE·D2H.
   완료: gateway/official 판정, CPU 경로 호출 0, 요청당 weight H2D 0 B, Furiosa 프로세스 0개.
