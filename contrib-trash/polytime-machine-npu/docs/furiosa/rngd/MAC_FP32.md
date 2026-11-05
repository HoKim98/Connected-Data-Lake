# BF16 MAC root의 FP32 수치 규칙

공식 b7 ELF `/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so`의 BF16 calculator는 `0x7e0f060→GOT 0xa8f3700→0x7e10090→0x7e0f070→GOT 0xa8f3708→0x82e2170→GOT 0xa8f4838→0x8361d60`으로 연결된다. ELF `.text` file byte offset은 VA−`0x1000`이다. 공급 Qwen EDF의 DPE main tree depth와 register read log가 한 root의 제품 수를 정한다.

| main SPM              | depth/read log | BF16 제품/root | temporal limit | GAT groups |
| --------------------- | -------------- | -------------: | -------------: | ---------: |
| first QKV `0xabb8`    | 3/3            | 8              | 7              | 16         |
| middle O `0xbc70`     | 4/4            | 16             | 7              | 8          |
| middle UP `0xef00`    | 3/3            | 8              | 28             | 4          |
| middle DOWN `0x114a8` | 4/4            | 16             | 5              | 64         |

`0x7e0f935`는 `D=1<<depth`를, `0x7e0fa1b`은 32-product macro 안의 root 수 `32/D`를 만든다. Root `j`의 시작 product는 `j<<depth`다. TRF register index가 이 연속 product를 논리 K좌표에 배치한다. [TRF_DPE_ROWS.md](TRF_DPE_ROWS.md)는 row byte와 register stride를 연결한다.

Finite normal BF16 bit `u`의 exponent는 `e=(u>>7)&255`, significand는 `a=128+(u&127)`이다. 원형 `0x7e0f096..0x7e0f118`은 각 product의 `m=sign(x,w)*a_x*a_w`, `e_i=e_x+e_w`를 만든다. `0x7e0fac1..0x7e0fc02`는 root exponent `E=max(e_i)`를 구한다. 14-bit guard를 가진 정렬식은 아래와 같다.

```text
A = m<<14
delta = E-e_i
mask = (1<<delta)-1
remainder = A&mask
threshold = (mask>>1)+(m<0)
aligned_i = arithmetic_shift_right(A,delta)+(remainder>threshold)
S = sum_i(aligned_i)
root = FP32_RNE(S*2^(E−282))
```

`0x7e0fc30..0x7e0fc7e`은 delta 0에 `A`, delta>63에 0을 고른다. `0x7e0fd70..0x7e0fdb0`은 signed i64 `S`를 만든다. `0x8361d60..0x8361e44`는 S를 24-bit FP32 significand로 정규화하고 guard/round/sticky와 retained-low-bit를 이용해 tie-even을 처리한다. Zero, underflow, exponent overflow, sign도 같은 변환의 분기다. Root마다 FP32 반올림 한 번이 발생하며 temporal accumulation과 GAT group fold는 각각 별도 FP32 연산이다.

원형 `0x7e100b9..0x7e1023e`은 exponent-zero BF16을 분류한다. Class 3 flag는 `0x7e10794..0x7e107ab`에서 전달되고 `0x7e0f14b..0x7e0f15a`는 그 product의 mantissa와 exponent를 0으로 놓는다. `native_matmul.rs::pack_k_leaves`는 `G=4/16`에서 BF16 source 8개와 BF16 zero 8개로 authored depth-4 root를 채운다. Zero half의 product mantissa는 0이므로 finite 8-product root의 E와 S를 보존한다. `G=1/8/64`는 source 16개를 depth-4 root에 둔다. [DPE_TILING.md](DPE_TILING.md)는 leaf 크기와 VPU group fold를 정의한다.
