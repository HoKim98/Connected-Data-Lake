Qwen H896의 원형 RMS는 연속56개씩16부분으로 입력을 배치한다.
원형 γ DMA8800의112개 chunk와 forwarding89c0의56개 half 배치가 이 좌표를 잇는다.
main8e40의 temporal limit56·group_size4·epsilon/16은 이 배치를 함께 표현한다.
직접 원형 주소와 실행 순서는 `LTW_RUNTIME.md`에 기록했다.

자체 `native_codegen/square_sum.rs`는96개의 typed step에서
BF16 load·16-bit shift·FP32 multiply·같은 accumulator add·분기를 읽는다.
입력·길이·FP32 return 슬롯을 이 흐름에서 포착한다.
source의4개 연속 제곱·add와 scalar tail을 함께 처리한다.

`native_reduce::emit_bf16_square_callable`은64개의16B BF16 packet을 만든다.
각 packet의 첫 half에 한 BF16 값을 넣고 나머지 일곱 half에0을 둔다.
FP route406000과 Mul0 modef0000111은 두 stream 입력을 제곱한다.
fetch16B·conversion8은 FP32 32B로 확장하며 words4·flits64를 FP unit에 전달한다.
depth0은 첫 lane의 제곱을 temporal FloatAdd에 순서대로 전달한다.
Split1·Concat1은 FP 연산 입력과 출력을 buffering으로 연결한다.
Reduce limits `[2,64,1]`과 byte strides `[1,0,2]`가 32B 입력의 두 half cycle을 처리한다.
Qwen의56개 값 뒤8개의0을 배치하고 temporal 처리 폭을 split/concat mode와 연결한다.
동일 callable의 다음 입력 batch는 main3b8에 앞 결과를 이어 넣는다.
FP32 Sum은 첫 값부터 four-lane tree로 묶고 main3b8에 앞 batch 합을 이어 넣는다.
각 결과는 guest FP32 return 슬롯으로 전달되고 H division·offset 연산과 연결된다.
첫 batch는 SRAM page table128B를 배치하고 Main flag `ff020010000000`을 연결한다.
DMA 앞 TUC 순서는 immediate `0000000100ff0030`,page-table Main,`0000000100ff0200`이다.

```sh
env CARGO_TARGET_DIR=/mnt/build/polytime-goal2-qwen/poly-target CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit cargo +polyasm-stage1-current build -Zbuild-std=core,alloc --locked -p qwen2-5-0-5b-serving --target polyasm64-unknown-unknown --profile nostd
cargo build --locked --release -p polytime-fxb-compiler --bin polytime-fxb
```
