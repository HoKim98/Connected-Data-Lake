# Source 부분 텐서의 contraction 폭

public tensor 폭과 함수 내부의 부분 텐서 폭을 함께 native 코드로 낮춘다.
`matrix_idiom::subdivided_widths`가 현재 callable의 closure 안에서 실제 integer dataflow를 읽는다.
integer parameter→Xmov→Xshr64UU6를 따라 constant rightshift의 크기를 모은다.
다른 integer write는 해당 register의 parameter 연결을 끝낸다.
floating register write는 integer 흐름과 각각의 bank에서 처리한다.
각 public 폭을 발견한 shift만큼 나눈 positive 폭으로 native geometry를 확장한다.
source에 표현된 구간 나눔이 compiler의 matrix dispatcher에 직접 들어간다.

현재 ordinary RMS의 실제 typed 흐름은 다음과 같다.
```text
Xmov R29 R1                    width parameter
Xshr64UU6 R21 R29,4            width / 16
Xband64S8 R20 R29,15           width % 16
count = R21 + (partition < R20)
project_f32(input,input,null,sum,1,count)
```
H896에서 contraction count는56,4864에서304,1024에서64다.
descriptor가 public tensor 폭에 이 source 부분폭을 더해
native_matrix와 native_matmul의 runtime column 분기·작업영역을 생성한다.
NPU·GPU marker와 모델 함수의 ordinary Rust 표현은 이 shape 흐름을 유지한다.
모델의 공개 argument 배치는 deployment description에서 전달한다.

```sh
cargo build --locked --release -p polytime-fxb-compiler --bin polytime-fxb
/mnt/build/connected-data-lake/target/release/polytime-fxb compile --polyasm /mnt/build/polytime-goal2-qwen/qwen-wtl-rms16-dpe.poly --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct --layout /mnt/build/polytime-goal2-qwen/layout-wtl-fused.json --loader-identity /mnt/build/polytime-npu-work/qwen-serving-aligned/loader.json --output /mnt/build/polytime-goal2-qwen/qwen-wtl-rms16-dpe.fxb
```
