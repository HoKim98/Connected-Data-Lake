# 병렬 EDF 생성 경로

`contrib/polytime-fxb-compiler/src/compile.rs`는 출력 이름과 실행 단위로 중간 파일을 묶는다.
FXB 출력 `qwen.fxb`의 EDF 경로는 `qwen.edfs.<pid>.<시각nonce>/polytime-NNNNN.edf.cbor`다.
시각nonce는 UNIX 기준 나노초이고 pid는 컴파일 프로세스 번호다.
`descriptor.rs`가 순번별 EDF를 이 경로에 기록하고 `bundle.rs`가 FXB를 작성한다.
서로 다른 bucket 묶음의 컴파일은 각 실행의 EDF 경로를 유지한다.

2026-09-28 source `qwen-wtl-up-gate.poly`는8390000B다.
`layout-wtl-fused.json`은16개, `layout-wtl-full-fused.json`은23개 scheduler entry를 담는다.
두 layout의 activated 공간은 BF16 up 2TI와 FP32 gate 4TI를 위한6TI bytes다.
소스ABI는 first28·mid36·last20 words를 유지한다.
checkpoint·loader·layout·PolyASM 입력은 각 실행에서 독립적으로 읽는다.

```sh
cargo build --locked --release -p polytime-fxb-compiler --bin polytime-fxb
/mnt/build/connected-data-lake/target/release/polytime-fxb compile --polyasm /mnt/build/polytime-goal2-qwen/qwen-wtl-up-gate.poly --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct --layout /mnt/build/polytime-goal2-qwen/layout-wtl-fused.json --loader-identity /mnt/build/polytime-npu-work/qwen-serving-aligned/loader.json --output /mnt/build/polytime-goal2-qwen/qwen-wtl-up-gate.fxb
```
