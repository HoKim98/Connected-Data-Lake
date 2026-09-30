# BF16 MAC 그룹과 FP32 반올림

2026-09-28. 현재 Qwen 원형 EDF·b7 ELF에서 읽은 주소와 산술식을 기록한다.
ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
text의 file offset은 VA−0x1000, rodata의 file offset은 VA다.
first PE는 `/mnt/build/polytime-goal2-qwen/official-first-primary.bin`이다.
라이선스·포트 계약은 `TARGET_CONTRACT.md`, GAT·RMS 연결은 `LTW_RUNTIME.md`를 따른다.

## BF16 직접 호출 경로

| VA 또는 GOT | 직접 연결 |
|---|---|
| `0x7e0f060` | GOT `0xa8f3700`으로 jump |
| `0xa8f3700` | RELATIVE addend `0x7e10090` |
| `0x7e10090` | BF16 배열32개씩, depth, 특수값 분류 |
| `0x7e107ca` | `0x7e0f070` 호출 |
| `0x7e0f070` | signed mantissa 제품·지수·그룹 합 |
| `0x7e0fe4e` | GOT `0xa8f3708`, 인자 `(S,E,254)` |
| `0xa8f3708` | RELATIVE addend `0x82e2170` |
| `0x82e2171` | GOT `0xa8f4838` 호출, 반환 u32→FP32 bits |
| `0xa8f4838` | RELATIVE addend `0x8361d60` |
| `0x8361d60` | signed i64 합→FP32, ties-even·범위 처리 |

`0x7e0f935..945`는 depth d와 그룹 길이 `D=1<<d`를 만든다.
`0x7e0fa1b..20`은 공개 결과 수 `32>>d`를 만든다.
`0x7e0fa93..fa9a`는 그룹 시작을 `group_index<<d`로 계산한다.
따라서 d3은 연속8 제품의 결과4개, d4는 연속16 제품의 결과2개다.
실제 logical K 좌표는 각 main의 TRF·weight fetch stride를 함께 따른다.

## 정상 유한 BF16의 제품 정렬

각 BF16 raw16 값 u에서 `e=(u>>7)&255`, `a=128+(u&127)`을 읽는다.
제품 지수는 `e_i=e_x+e_w`, 제품 mantissa는
`m_i=sign(x,w)*a_x*a_w`다. sign은 두 raw sign bit의 XOR로 정한다.
`0x7e0f096..118`은 exponent 추출·합을 수행한다.
`0x7e0f0ca..0xfd`는 mantissa mask·hidden bit·정수 곱·부호를 구성한다.
RO `0x521c30`의 u16은127, `0x51edc0`은128, `0x525ac0`은255다.
그룹 최대 제품 지수 `E=max(e_i)`는 `0x7e0fac1..fc02`가 구한다.

각 제품에서 `A=m_i<<14`, `delta=E-e_i`를 계산한다.
`delta=0`은 A를 유지한다. `1<=delta<=63`의 정렬식은 아래와 같다.

```text
mask = (1<<delta)-1
remainder = A & mask
threshold = (mask>>1) + (m_i<0)
aligned_i = (A arithmetic_shift_right delta) + (remainder>threshold)
```

`0x7e0fc30..fc62`는 이 식을 그대로 구성한다.
`0x7e0fc73..fc7e`는 delta>63에서 aligned_i=0을 기록한다.
정렬의 정확한 절반은 양·음수 모두 절댓값 증가 방향으로 반올림한다.
제품마다14개의 하위 정밀도 bit를 유지한 뒤 지수 차이만큼 줄인다.
`0x7e0fd70..fd9b`의 `paddq`, `0x7e0fdb0` 이후 scalar `add`가
그룹 정수합 `S=sum(aligned_i)`를 만든다. 정수합은 FP32 저장을 마지막에 수행한다.

## 그룹 정수합의 FP32 변환

정상 그룹의 실제 수는 `S * 2^(E-282)`다.
BF16 정상 값의 식 `a*2^(e-134)`와14bit 확장이 이 지수 상수를 만든다.
`0x8361d60..d83`은 `abs(S)`의 leading-zero 수 z를 구한다.
`0x8361d84..d88`은 `N=abs(S)<<(z-27)`로 leading bit를 bit36에 둔다.
Qwen depth3·4 그룹의 정수합은 이 left-shift 범위 안에 들어간다.

```text
mantissa24 = (N>>13)&0xffffff
grs_lsb = ((N&0x7ff)!=0) | ((N>>10)&0xe)
increment = grs_lsb in {5,6,7,12,13,14,15}
rounded = mantissa24 + increment
carry = rounded>=0x1000000
biased_exponent = E-z-92+carry
```

`0x8361d8e..de3`은 sticky·round·guard·mantissa LSB를 위4bit로 모은다.
집합12는 guard1,round0,sticky0,LSB1의 절반을 올려 ties-even을 만든다.
`0x8361de6..df5`는 caller의 bias254와 상수162로 exponent를 구성한다.
`0x8361dfb..e3a`는 S=0, exponent<=0의 signed0,
exponent>=255의 signed infinity를 구성한다.
정상 결과 bits는 `sign(S) | exponent<<23 | (rounded&0x7fffff)`다.
이 경계는 BF16 제품의 그룹 합 뒤 FP32 한 번의 RNE다.

## Zero·subnormal·특수값 경계

`0x7e100b9..1023e`는 raw exponent·mantissa로 입력 class를 구성한다.
RO `0x5223e0`은 sign 제거 mask32767, `0x5223f0`은 infinity32640이다.
exponent0 입력은 class3을 사용하며 zero·subnormal을 같은 class로 모은다.
`0x7e1040c..10430`은 두 입력의 class와 class3 여부를 결합한다.
`0x7e10794..107ab`는 제품 suppress flag를 byte1로 만들고 계산기에 전달한다.
`0x7e0f14b..15a`와 이어지는 각 element 분기는 flag1의 mantissa·exponent를0으로 쓴다.
wrapper는 infinity·NaN class와 sign을 별도 fold하고 마지막 FP32 결과에 결합한다.
이 문서의 정상 그룹식은 normal과 suppress 제품을 포함한 Qwen dense 산술 경로다.
wrapper의 IEEE-NaN multiplication 인자1 분기는 `0x7e10e4b`에서 panic 경로로 간다.

정상 finite8제품을 `[active8,zero8]`로16제품에 배치하면 depth4가 depth3의
동일 그룹값을 생성한다. class3 suppression은 padding의 m=0,e=0을 만든다.
active 정상 제품의 e_x+e_w는2이상이며 padding은 최대 지수 E와 i64 합 S를 유지한다.
모든 제품이 suppress class이면 E=0,S=0을 양쪽 경로가 공유한다.
zero·subnormal 입력도 wrapper의 같은 class3 규약을 따른다.
14guard 정렬과 마지막 `0x8361d60` FP32 변환을 양쪽 depth가 공유한다.
각 active8 그룹에 zero8을 독립적으로 붙이고 temporal ceil(L/8)을 유지한다.
32제품 macro의 depth4 root0/1은 이16제품 그룹0/1에 각각 대응한다.

## 실제 main과 그룹 크기

| 원형 main | tree/read log | temporal | leaf 요소 | GAT extent |
|---|---:|---:|---:|---:|
| first QKV `0xabb8` |3|7|56|16|
| mid O `0xbc70` |4|7|112|8|
| mid UP `0xef00` |3|28|224|4|
| mid down `0x114a8` |4|5|80|64|

leaf는 temporal번의 로컬 MAC 그룹 결과를 FP32 누적한다.
GAT extent는 IR `contraction_size`에서 정하고
ELF `0x3af05cb`의 tzcnt가 main VRU route_group_size에 log2 extent를 기록한다.
GAT FP32 소프트웨어 경로 `0x6c0cf25`는 partial0부터 partialG−1까지 ascending addss를 수행한다.
main의 BF16 tree, temporal FP32 누적, GAT FP32 fold가 각 round 경계를 분리한다.
generic 자체 배치는 `src/native_matmul/device.rs::Tile`에 logical leaf·read log·temporal·GAT을 유지한다.
portable ordinary source는 같은 그룹식을 산술 연산으로 표현하며 target compiler가 장치 lowering을 맡는다.

## 재현 명령

```sh
objdump -d --start-address=0x7e0f060 --stop-address=0x7e0f180 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7e0f935 --stop-address=0x7e0faac /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7e0fc07 --stop-address=0x7e0fe60 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7e10794 --stop-address=0x7e107e2 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82e2170 --stop-address=0x82e217d /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x8361d60 --stop-address=0x8361e44 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
od -Ax -tx2 -j $((0x521c30)) -N16 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
od -Ax -tx1 -j $((0xabb8+0xe0)) -N32 /mnt/build/polytime-goal2-qwen/official-first-primary.bin
```

`.rela.dyn`은 file byte0x9818부터0x50fa00B이며 각24B를 `<QQq>`로 읽는다.
GOT target은 첫 u64, type8 RELATIVE의 마지막 i64는 target VA다.
`0xa8f3700→0x7e10090`, `0xa8f3708→0x82e2170`,
`0xa8f4838→0x8361d60`을 이 relocation에서 직접 재현한다.
