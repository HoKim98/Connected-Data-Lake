# LLVM switch의 정수 폭

2026-09-29. `polytime-frontend-llvm/src/lower.rs::switch`의 공통 하강 규약이다.
LLVM 정수는 선언된 비트 폭 안에서 비교한다.
PolyASM의8·16비트 계산은32비트 레지스터에 중간값을 보관한다.
switch 진입에서 선언 폭이32보다 작으면 `(1<<bits)-1`로 조건 값을 마스킹한다.
분기 상수의 zero-extended bit pattern과 조건 값의 하위 bits가 일치하도록 한다.
임시 레지스터를 배정하는 동안 원래 조건 레지스터를 guard에 보관한다.

## Qwen 요청 토큰화에서 관측한 경계

모델 텐서 준비 뒤 regex DFA의 `Lazy::cache_next_state`에 도달했다.
원래 LLVM은 다음 비교를 실행했다.

```llvm
%123 = call i8 @llvm.scmp.i8.i64(i64 %122, i64 0)
switch i8 %123, label %124 [
  i8 -1, label %129
  i8 0, label %138
  i8 1, label %125
]
124:
  unreachable
```

scmp 하강은 `(lhs>rhs)-(lhs<rhs)`를32비트로 계산했다.
음수 결과의 register 값은0xffffffff, 분기 즉시값은0xff였다.
default의 UD2에서 SIGILL을 받았으며 native 함수 offset은15103이었다.
조건 마스크0xff는−1의8비트 패턴을 분기값255에 연결한다.

## 생성 명령

컴파일과 저장 bitcode 입력은 [LLVM_INTEGER_WIDTH.md](LLVM_INTEGER_WIDTH.md)에 둔다.
명령 열은 아래와 같이 추출한다.

```sh
/mnt/build/connected-data-lake/target/debug/polyasm-poly-dump \
 /mnt/build/polytime-goal3-qwen/qwen-http.poly \
 --function cache_next_state --output /tmp/qwen-cache-next.tsv
```
