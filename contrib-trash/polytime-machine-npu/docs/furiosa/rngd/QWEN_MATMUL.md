# Qwen BF16 행렬의 K·N 배치와 출력 byte

원본 T128 first/mid/last EDF member는 각각 `7482236ed330efa3c9df12377cc7f3a5.edf`, `b0377e65585f5c0f9658b0978b5ddf50.edf`, `3aa4aab44071be8cb22388260eee3ea3.edf`다. 첫 PE image의 EDF byte offset은 1753/2672/1364, 길이는 51712/87040/75264 B다. EDF frame과 binary map은 [FXB_FORMAT.md](FXB_FORMAT.md)에 있다.

## 일반 함수와 자체 K leaf

Source matmul은 BF16 `X[M,K]`와 `W[N,K]`에서 `Y[M,N]`을 산출한다. `MatmulArguments`의 `columns`, `input_stride`, `weight_stride`는 논리 K와 각 BF16 행의 실제 stride를 독립적으로 표현한다. Strided Q/K/V projection은 행 stride1024의 원본에서 K896을 읽는다. Source의 FP32 projection 공간과 bias 덧셈은 함수 본문의 반올림 경계에 연결된다.

`contrib/polytime-machine-npu/src/compiler/native_matmul/device.rs::Tile`은 group 후보 `[16,4,64,8,1]`을 사용한다. Group 수 G의 논리 leaf는 `ceil(K/G)`다. G4/16은 16-product root의 활성 BF16 제품 8개와 영 값 8개를 사용하고, 나머지 G는 root당 활성 제품 16개를 쓴다. Resident leaf 폭은 `ceil(logical_leaf/products_per_root)×16` BF16 원소다. 이 leaf의 input 공간은 `leaf_columns×2×TIME_GROUPS≤0x10000` B다.

기본 `KSplit::Fit`은 Qwen의 모든 K에 G1 상주 schedule을 쓴다. `KSplit::Reference` dispatch는 출력 채널 한 개 또는 동적 weight에 G1, read-only weight의 byte row stride가 `2K`보다 큰 경우 G16, `N>K`에 G4, `N<K`에 G64, 정방형에 G8을 선택한다. `native_matmul.rs`는 input·weight·gather DMA descriptor와 TRF·DPE image를 호출한다. G>1은 각 group의 FP32 partial을 `group_sum`의 group 순서로 접어 최종 BF16/FP32로 변환한다. G1은 요청 출력 형식을 Commit에서 바로 만든다([DPE_TILING.md](DPE_TILING.md)).

## Serving leaf와 device body

`native_matmul/select.rs::find_leaves`는 loop counter의 곱셈·덧셈 위치로 역할을 정한다: 출력 주소는 row counter를 곱하고 channel counter를 더하며, input 주소는 row counter를, weight 주소는 channel counter를 곱한다. 비교 명령이 counter와 bound 인수를 묶는다. 6-인수와 8-인수(strided) 함수 모두 register 배치·명령 순서·unroll 폭과 독립으로 같은 선택 결과를 낸다. `native_codegen::find_matmul_functions`의 고정 형상 결과도 합친다.

| source leaf           | 호출 위치                                      | M×N×K                      | 자체 body                                |
| --------------------- | ---------------------------------------------- | -------------------------- | ---------------------------------------- |
| `matmul_f32` Q/K/V    | `project_with_bias` ← `pre_attention_separate` | T×896/128×896              | stationary wide, 16 ch/slice             |
| `matmul_f32` O, gate  | `post_attention`                               | T×896×896, T×4864×896      | stationary wide, panel 4096 channel      |
| `matmul_bf16` up      | `post_attention`                               | T×4864×896                 | stationary wide BF16, 32 ch/slice        |
| `matmul_f32` down     | `post_attention`                               | T×896×4864                 | stationary long, MAC row 4 × part 4      |
| `matmul_bf16` LM head | `last_tokenwise`                               | tokens×151936×896          | stationary wide BF16, panel 8192 channel |
| `matmul_f32` score    | `attention_separate`                           | 7×A×64                     | G1, 동적 packed key                      |
| `matmul_bf16` P·V     | `attention_separate`                           | 7×64×A                     | G1, PE 0 channel group 0                 |
| `matmul_strided_f32`  | `project_batch` ← `pre_attention`              | T×896/128×896, stride 1024 | stationary wide, 2048B stride 제자리 DMA |
| `project_f32`         | `rms_inverse`                                  | 1×1×896                    | `matrix_idiom` → `native_matrix`         |

```sh
rg -n 'GROUPS|struct Tile|fn find_leaves|fn emit_resident|fn resident_block|Placement|pack_row' contrib/polytime-machine-npu/src/compiler/native_matmul*
```

## 원본 TRF·DPE 수치

표는 활성 limits를 표시한다. 그 밖의 limits는 1, strides는 0이다. TRF fetch stride는 byte, DPE register stride는 BF16 register index다. 공통 offset은 [SFR_FIELDS.md](SFR_FIELDS.md), bank 행은 [TRF_DPE_ROWS.md](TRF_DPE_ROWS.md)에 있다.

| 원본 연산 | TRF fetch limits / byte strides     | network flits / words | DPE limits / register strides  |
| --------- | ----------------------------------- | --------------------- | ------------------------------ |
| first Q   | [2,4,7,8] / [8,1024,16,128]         | 448 / 8               | [4,4,7,14] / [32,8,128,0]      |
| first K   | [14,8] / [8,128]                    | 128 / 14              | [4,56] / [64,1]                |
| mid MLP   | [2,2,7,8] / [8,1024,16,128]         | 896 / 4               | [4,2,7,4,19] / [16,8,256,64,0] |
| last head | [2,2,7,8] / [8,1024,16,128]         | 896 / 4               | [4,2,7,4,32] / [16,8,256,64,0] |
| last down | [4,2,5,8,8] / [8,10240,32,1280,160] | 640 / 4               | [2,5,16,8,7] / [16,32,0,160,0] |

TRF Sub `+0x80`의 bits2..5는 `mac_rows`, bits28..39는 `row_count`다. 표의 연산은 모두 MAC rows8을 사용하고 row count는 56,16,112,112,80이다. First Q DPE `acc_info=0x10040007`, last head는 `0x1004001c`다. 후자는 acc limit28, acc cols4, acc reset0, acc major1을 담는다.

First Q register index는 `32i0+8i1+128i2+lane`이며 bank별 BF16 896위치를 덮는다. TRF write volume `56×8×32=14336` B는 8 bank의 값을 공급한다. Last head index는 `16i0+8i1+256i2+64i3+lane`이며 bank별 BF16 1792위치를 덮는다. TRF volume은 `112×8×32=28672` B다. 이 byte 등식은 DPE register stride가 BF16 element 단위라는 점을 연결한다.

First Q와 last head는 register type3, read-log-size3을 사용한다. Main `+0xf0..0xf3` byte는 `03 03 00 00`이며 한 head half는 `03 03 01 00`이다. 원형 cache mode는 0이다. 자체 K-group 경로는 source의 논리 행렬 결과를 대상으로 한다. Group별 VRU·GAT route는 [QWEN_GAT_FIELDS.md](QWEN_GAT_FIELDS.md)에 있다.

## LM-head panel과 public 출력

Last-tokenwise head의 output N151936은 8192-channel panel 18개와 4480-channel tail panel 하나로 구성된다. Panel당 DPE EXEC 둘이 38개 EXEC를 이룬다. Weight DMA descriptor 넷이 panel을 물리 PE별로 나눈다. Descriptor 하나의 source limits는 [1,2,32,224,1], strides는 [256,1835008,57344,256,0] B; destination strides는 [256,0x8000000,0x400000,256,0] B다. Panel·PE p·DPE group g·slice s·256-B 조각 q의 source 주소는 아래 식이다.

```text
panel_base + p×2048×K×2 + g×1024×K×2 + s×32×K×2 + q×256
```

Matrix fetch는 [14,128], byte strides [32,448]을 commit [14,4,32], strides [32,14336,448]로 재배치한다. Head DPE의 TPE Main `+0xf8..0xff` byte `08 04 08 02 00 00 00 00`은 입력 columns8, rows4, 출력 rows8, data type2, width shift0이다. DPE commit은 폭 8/8 B, limits [16,32], strides [256,8]이며 slice span은 4096 B다.

출력 DMA destination limits [1,2,4,8,32], strides [256,2048,9723904,256,303872]은 한 token의 byte 수 `303872=151936×2`와 32-token group의 byte 수 `9723904=32×303872`를 지정한다. Source limits [1,2,32,32]는 panel의 packed slice를 담는다. T128 public BF16 출력 span은 `128×151936×2=38895616` B다. 공개 Copy 형상은 [QWEN2_5_0_5B_FXB.md](QWEN2_5_0_5B_FXB.md)에 있다.

원형 PE의 관련 Main SPM 좌표는 first Q `0xabb8`, mid MLP `0xf4e8`, last head `0x117c0/0x11d28`, last down `0x10b90`이다.
