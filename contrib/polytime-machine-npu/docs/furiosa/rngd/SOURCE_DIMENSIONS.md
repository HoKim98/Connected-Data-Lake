# 정수 자료 흐름과 행렬 폭

`contrib/polytime-machine-npu/src/compiler/matrix_idiom.rs::subdivided_widths`는 `RuntimeImage`, 공개 텐서 폭, root에서 닿는 함수 record를 입력받아 행렬 geometry의 양수 폭 집합을 반환한다. 공개 텐서 폭은 원본 크기를 제공하고, 일반 Rust 함수의 정수 연산은 분할 폭을 제공한다.

함수의 I64 매개변수 register를 shift 0의 기원으로 둔다. destination bank가 Integer이고 register 하나를 쓰는 명령에 규칙을 적용한다.

| opcode                | destination 기원                              |
| --------------------- | --------------------------------------------- |
| `Xmov`                | source register의 기원                        |
| `Xshr64UU6`           | source 기원과 `step.aux`의 합; 합계는 64 미만 |
| 그 밖의 Integer write | 독립 값                                       |

`Xshr64UU6`의 양수 shift를 수집하고 각 공개 폭 `W`에 `W >> shift`를 적용한다. 0보다 큰 결과와 원본 폭을 정렬·중복 제거한다. 예를 들어 source의 `width >> 4`는 공개 폭 896에서 56을, 4864에서 304를 만든다. Floating register는 별도 bank를 사용한다.

이 폭은 source 함수의 integer 자료 흐름에 종속된다. Deployment `arguments`는 같은 함수의 실제 인자를 연결하고, native 행렬 포착기는 [DPE_TILING.md](DPE_TILING.md)의 K축 geometry에 이 집합을 사용한다. 공개 텐서 형상은 원형 EDF 공개 포트가 정한다.

```sh
rg -n 'fn subdivided_widths|Xshr64UU6|subdivided_widths\(' contrib/polytime-machine-npu/src/compiler
```
