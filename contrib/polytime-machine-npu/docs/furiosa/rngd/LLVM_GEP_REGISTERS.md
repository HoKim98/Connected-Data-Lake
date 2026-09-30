# LLVM GEP 계산 중 레지스터 수명

2026-09-29. `polytime-frontend-llvm/src/lower.rs::element_pointer`의 공통 규약이다.
GEP는 base, 가변 index, stride, 상수 displacement를 합쳐 주소를 만든다.
`define`은 결과 레지스터를 배정하고 값을 SSA 맵에 등록한다.
`take`는 빈 레지스터가 소진되면 SSA 값을 스택으로 옮겨 공간을 확보한다.
결과 등록과 실제 주소 계산 사이에는 목적 레지스터의 소유권을 유지한다.

## 실제 Qwen HTTP 실행

토크나이저의 `regex_automata::nfa::thompson::compiler::Compiler::c`에서 관측했다.
이전 PolyASM 명령 순서는 다음과 같았다.

```text
2104 XStore64LeO64 R7 R30 10960
2105 Xmov R7 R10
2106 Xshl64U6 R7 R7 4
2107 Xadd64 R7 R8 R7
2108 XLoad64LeO64 R10 R30 10960
2109 XStore64LeO64 R11 R10 0
```

2104는 계산 전 R7 값을 저장했고2108은 그 값을 결과 주소로 읽었다.
실행 시 계산 결과는0x5d4290, 저장된 이전 값은0xfffffffffffffffe였다.
2109의 native store가 guest base−2를 접근하며 SIGSEGV를 발생시켰다.

## 하강 규약과 명령 추출

`holding([base,index])` 뒤 `define`으로 결과를 배정한다.
즉시 `guard([destination])`를 호출해 결과를 계산 구간 전체에 보관한다.
32비트 주소 선택, index 확장·곱셈, displacement까지 같은 guard를 유지한다.
마지막 `unhold(owed)`가 진입 전 guard 집합을 복구한다.
컴파일 명령과 저장 bitcode 입력은 [LLVM_INTEGER_WIDTH.md](LLVM_INTEGER_WIDTH.md)에 둔다.

```sh
/mnt/build/connected-data-lake/target/debug/polyasm-poly-dump \
 /mnt/build/polytime-goal3-qwen/qwen-http.poly \
 --function compilerNtB5_8Compiler1c --output /tmp/qwen-compiler-steps.tsv
```
