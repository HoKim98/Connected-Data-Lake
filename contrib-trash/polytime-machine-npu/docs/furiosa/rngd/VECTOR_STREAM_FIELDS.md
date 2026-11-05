# Vector stream Main 필드와 공급 batch 해독

`contrib/polytime-machine-npu/src/compiler/native_stream.rs`의 Main builder(`widen_main`, `pair_main`, `silu_main`)가 쓰는 값과, 공급 Qwen PE image batch의 vector unit 설정을 담는다. 공급 값의 출처는 PE image 실행 중 TUC command·operand cell 쓰기 기록이다: LOADSFR가 싣는 SPM Main byte와 SETSFR가 덧쓰는 필드를 함께 읽는다. 정적 SPM Main의 branch word·RF base·fetch·commit base는 0이고 batch의 SETSFR가 그 값을 쓴다.

## 공급 batch 해독 환경

| 요소            | 값                                                                                                                     |
| --------------- | ---------------------------------------------------------------------------------------------------------------------- |
| 실행기          | Python unicorn AArch64, PE image를 SPM 0에 두고 0에서 시작                                                             |
| TUC             | `0x0c000100+4s` command, `0x0c000200+8r` operand, `0x0c000028` tail 쓰기에서 command 해독; head 읽기는 tail을 돌려준다 |
| firmware 포인터 | `0xfff80..0xfffd8`는 `ret` stub; `0xfffc0` 양보 호출은 INTERRUPT 수만큼 `[0xffff8]` completion hook(X0=0)을 부른다     |
| X0              | operand table; slot i는 HBM offset `0x10000000·(i+1)`                                                                  |

mid T128 image(`b0377e65585f5c0f9658b0978b5ddf50.edf`, EDF byte 2672)는 573 command, attention image(`d881ed2c7a76f4ec72ec0074ddfc2c9c.edf`, byte 1239)는 462 command로 끝난다. `[0xfff88]` 포인터 0은 주소 0으로의 분기라서 image가 같은 batch를 반복한다.

## 교대 run Main (`pair_main`)

| offset                 | 값                                                         | 뜻                                                          |
| ---------------------- | ---------------------------------------------------------- | ----------------------------------------------------------- |
| `+0x0c`                | `0x0008_0080` (BF16 run) / `0x80` (FP32 run)               | fetch 변환 8: BF16→FP32                                     |
| `+0x18/+0x1c`          | 첫 run SRAM / 16 또는 32                                   | fetch base·flit byte                                        |
| `+0x20/+0x30`          | limits `[1,16,2,U]`, strides `[f,f,B−A,16f]`               | 16 flit chunk, run 교대, U chunk                            |
| `+0x50/+0x54`          | `32U` / `f/4`                                              | fetch flit 수, 4B word 수                                   |
| `+0x108/+0x10c/+0x10d` | 결과 SRAM / 16 / 16                                        | BF16 packet commit                                          |
| `+0x110/+0x120`        | `[16U]` / 16                                               | commit packet 수·stride                                     |
| `+0x160/+0x164`        | `0x1005` / `0xff`                                          | IO←VAU, Arithmetic←DataPath                                 |
| `+0x1c0/+0x1c2`        | `0x8821` / `0x16`                                          | compaction Conditional/Equal/ID8/mask8, BF16 cast           |
| `+0x230`               | `0x10000002`                                               | branch mode 2(count), `+0x233` branch당 operand 16          |
| `+0x24e`               | `0x8002`                                                   | SRF write 필드                                              |
| `+0x338`               | `0x00100006` (곱) / `0x00600000` (합)                      | IO→FMA→IO / FP 통과                                         |
| `+0x340`               | `0x0088000000020023` (곱)                                  | FMA MulF, RF comparator Equal, ID/mask 쌍 bits 48..55 = 8/8 |
| `+0x3f8/+0x400`        | `0x1004` / `0x0088000000020023` (합)                       | Clip Add route, ClipOp AddF 같은 조건                       |
| `+0x44c/+0x44d`        | `0x0a`/`0x0a` (곱), `0x10`/`0x10` (합)                     | reader4·writer5 module FpFma / ClipAdd                      |
| `+0x454/+0x455`        | `0x23` / `0x02`                                            | OperandRead access2 / OperandWrite                          |
| indexer4·5             | 곱 limits `[32,U]` stride 16, 합 limits `[16,U]` stride 32 | FMA 접근 16B(flit당 둘), Clip 접근 32B                      |

batch는 LOADSFR, SETSFR `0x0000000800ff1230 ← 0x10000002` 순서(공급 batch와 같음)로 쓰고 EXEC mask `0x2b`를 낸다. 첫 chunk(branch 0)가 register file에 쓰이고 둘째 chunk(branch 1)가 같은 index 열을 읽으므로 두 indexer는 같은 limits·stride·base를 쓴다. 곱·합은 교환법칙을 따르므로 run 순서와 값은 독립이다.

## 확장 Main (`widen_main`)

BF16 run을 fetch 변환 8로 FP32 flit으로 넓히고 VAU 단계를 모두 통과시켜(`+0x338=0x00600000`, Clip `0x4000`) commit 32/32B FP32 packet으로 둔다. RF operation byte `+0x454/+0x455`는 0이다. FP32+BF16 합은 이 Main으로 BF16 run을 넓히고 FP32 두 run의 Clip Add Main을 이어 돈다.

## `rms_norm_rows` 배치

| slice SRAM              | 내용                            |
| ----------------------- | ------------------------------- |
| `0x0`                   | BF16 row (`W = width/128` unit) |
| `0x1_0000`              | FP32 확장 row                   |
| `0x2_0000`              | FP32 역수 run (`2W` fragment)   |
| `0x3_0000` / `0x3_8000` | `y = bf16(x·inverse)` / gamma   |
| `0x4_0000`              | `bf16(y·gamma)`                 |

lead PE가 최대 32 row 묶음의 row마다 slice 하나를 쓴다. core가 네 row를 lane에 나눠 열 순서 FP32 제곱합(source의 `sum += x*x`)과 `1/sqrt(sum/width + eps)`를 계산하고 row마다 역수 64개(256B)를 frame에 쓴다. tensor DMA는 그 256B를 stride 0 축으로 `2W`번 복제해 역수 run을 만들고, gamma는 slice 축 stride 0으로 모든 slice에 둔다. batch 하나가 row DMA·역수 DMA·gamma DMA·확장·FP32 곱·BF16 곱·결과 DMA를 낸다. PE-local 입력 row와 역수 run은 `DC CVAC`로, PE-local 출력 row는 batch 앞의 `DC CIVAC`와 batch 완료 지점의 `DC IVAC`로 cache를 맞춘다.

## 자체 softmax Main (`native_softmax.rs::vector_mains`)

slice 하나가 token 하나의 head row들(BF16, row마다 `A` 위치)을 SRAM 0에 row 순서로 둔다. 세 Main은 공급 attention Main 값을 따르고, batch가 row 수·위치 수를 쓴다.

| Main   | 설정                                                                                                                                              | 결과                                      |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------- |
| max    | route 2, reduce `0x00440125`, `+0x3b3` row당 access `A/4`, accumulator limits `[A/4, heads]` strides `[0,1]`, seed `−∞`, compaction `0x0112`      | EXEC `0x20b`, VRF row 0부터 `⌈heads/8⌉`개 |
| exp 합 | FP route `0x00300106`, FMA SubF `0x00f0000000010002`(reader0 FpFma op `0x25`, base 0), Exp `0xf0000101`, reduce `0x00330125`, compaction `0x0112` | VRF row `count`부터                       |
| 확률   | FP route `0x00200136`, FPU DivF `0x00f0000000010001`(reader1 FpFpu base `32·count`), cast `0x16`, commit 16/16 제자리                             | BF16 확률                                 |

reader indexer는 limits `[2, A/8, heads]`, strides `[0, 0, 4]`다: flit의 두 16B 접근이 같은 값을 읽고 row마다 FP32 하나(4B)씩 나아간다. compaction `0x0112`(mode 2, comparator 1, ID 1)가 row의 마지막 누산값만 VRF로 보낸다. compaction 0 구성은 row 0 외 row에 inf·NaN을 낸다. Exp unit은 FP32 `exp`를 0..1 ulp 안에서 낸다(65536 값 중 16462개가 1 ulp 위).

core는 token마다 head의 KV block에 BF16 masked score(0..n8)와 floor(n8..A)를 쓰고, 그 block들을 slice t로 옮긴다. 확률 DMA는 slice → head의 KV block을 축 `[fragment, group head, KV, token]`으로 한 번에 쓴다. 다른 KV block의 +0은 token마다 쓰는 probability row 저장이 맡는다. score·mask 적재 DMA의 SCM destination line은 DMA 게시 지점 앞에서 `DC CIVAC`로 cache에서 내보낸다. 같은 stack 영역을 쓴 다른 본문의 dirty line은 DMA 완료 지점 다음의 write-back으로 적재한 score·mask를 덮으므로, 이 순서가 첫 token들의 확률을 지킨다(core 경로와 vector 경로 공통).

## 하드웨어 수치 (npu:0:0-3, 고정 VM, official module, CPU 값과 비교)

| 본문                   | 크기                       | vector unit | core 본문 | 차이 원소 |
| ---------------------- | -------------------------- | ----------- | --------- | --------- |
| `mul_bf16`             | 238336                     | 21.7 µs     | 609.6 µs  | 0         |
| `add_f32_bf16_to_bf16` | 238336                     | 24.7 µs     | 663.0 µs  | 0         |
| `silu_f32_to_bf16`     | 238336                     | 22.6 µs     |           | 2 (1 ulp) |
| `rms_norm_rows`        | 28×896                     | 56.5 µs     | 106.9 µs  | 0         |
| `rms_norm_rows`        | 49×896                     | 102.8 µs    | 190.4 µs  | 0         |
| `softmax_rows`         | 49 token × 14 head × A 128 | 377.5 µs    | 549.7 µs  | 0         |
| `softmax_rows`         | 16 token × 14 head × A 128 | 105.4 µs    | 119.8 µs  | 0         |

실행 경로: official module에서 furiosa-torch HAL `pert.load_inst`로 task image를 instruction memory에 싣고 `pert.let_in(var(0), slice(tensor…))`·`pert.launch`로 operand table을 넘긴다. task wrapper가 operand table(X0)에서 tensor 주소를 읽어 본문의 인자 word를 만들고 status·CNTVCT tick을 결과 tensor에 쓴다. `benchmarks/rngd-vector-units-*`가 이 경로를 실행한다. softmax_rows의 vector 경로는 token마다 score 적재 DMA가 지배하고(token당 약 7 µs), 나머지 시간은 core의 scale·mask pass다.

## 공급 softmax Main (prefill attention image)

| Main            | runtime SETSFR                                 | 설정                                                                                                                                                 |
| --------------- | ---------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| mask `0x8340`   | fetch·commit base, `+0x230=0x1000000000000003` | branch mode 3, `+0x236=0x1000`; Logic route `0x100006`, mode `0x11000231`, scalar `0xff7f0000`; cast `0x16`; 1024 flit                               |
| max `0xb4d8`    | fetch base                                     | Main route 2, reduce `0x0000000100440125`, seed `0xff800000`, accumulator limits `[256,8,1]`; EXEC `0x20b`                                           |
| exp·합 `0x8868` | fetch base, `+0x458=0x1fe0`                    | FP route `0x00300106`(IO→FMA→Exp→IO), FMA `0x00f0000000010002`, Exp `0xf0000101`, reduce `0x0000000100330125`; reader0 FpFma op `0x25`; EXEC `0x20b` |
| 확률 `0x8d90`   | fetch·commit base, `+0x458=0x1fc01fe0`         | FP route `0x00200136`, FPU `0x00f0000000010001`(나눗셈), reader0 FpFma·reader1 FpFpu op `0x25`, cast `0x16`                                          |

공급 softmax는 flit의 8 lane에 query row 8개를 두고 위치를 시간 축(1024 flit)에 둔다. EXEC mask `0x200`의 결과는 vector register file row로 간다: Sub `+0x80..+0xbf` 조각의 `+0x90`이 row 번호(255, 254, …), `+0x92`가 row 수 1이다. RF base는 row × 32B(`0x1fe0` = row 255)다. Main i+1이 그 row를 op `0x25`(BroadcastRead)로 flit마다 읽어 lane별 max·합을 쓴다. 공급 mid image의 O projection은 Sub fetch(EXEC `0x241`, Sub route `0x20`, `+0x90=0x20`, `+0x92=4`)로 SRAM의 residual을 VRF row에 싣는다.

## 공급 mid RMSNorm Main

| Main     | 설정                                                                                                                         |
| -------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `0xcc18` | BF16 두 run 28 flit 교대(branch `0x1c000002`), Clip Add, compaction `0x8821`, cast `0x16`                                    |
| `0xd1a0` | Mul0 제곱 `0xf0000111`, VRU `0x1543`·group 5, reduce `0x1c330105`, Div `0xf0000101`·896, Clip Add eps/32 → FP32 partial 32개 |
| `0xd788` | FPU mode 2, Div `0xf0000121`·1.0, EXEC `0x20b`(VRF)                                                                          |
| `0xdcf0` | Mul0 × RF contiguous(gamma, base `0x380`), Mul1 × RF broadcast(역수, base `0x400`), cast `0x16`                              |

공급 RMSNorm은 `bf16(x·gamma·inverse)` 한 번 반올림이다. 자체 source(`rms_norm_rows`)도 FP32 곱 두 개를 거쳐 한 번 반올림한다.

## Reduce word, slice group, transpose engine

route 10 Main의 reduce는 4-lane unit(widen된 FP32 flit 하나에 둘) 단위다. `+0x3b0` u32의 byte 0이 방식, byte 3·`+0x3b4`가 누산 step 수, `+0x3c0` u16[8]이 accumulator limits, `+0x3d0..` u8이 차원별 accumulator stride(0이 누산 축)다.

| `+0x3b0` byte 0 | 동작 (자체 source 산술과 bit 단위 비교)                                                                                      |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `0x25`          | unit의 네 lane을 `(x0+x3)+(x1+x2)`로 접고 접은 값을 step 순서로 FP32 합: 연속 56열 mirror4 합 64/64, 8 row × 16 구간 128/128 |
| `0x05`          | lane마다 step 순서 FP32 합: lane 열 합 16/16, transpose 뒤 연속 224열 순차 합 32/32                                          |

FPU Div(`+0x3d8=0xf0000101`, `+0x3e0` 제수)는 IEEE 나눗셈이다. Clip Add(`+0x3f8=0x1004`, `+0x400=0xf0000103`)는 `+0x408` 값과 무관하게 모든 결과에 2^-20을 더해 source의 `+ epsilon/구간` 대신 core가 이 항을 더한다.

`+0x160=0x1543`의 VRU는 `+0x165`(log2 slice 수) group의 결과를 더해 group의 모든 slice에 commit한다: `+0x165=4`는 slice 16개 합, `+0x165=0`은 batch를 status 37로 멈춘다. `+0x165=1`과 0인 홀수 slice가 짝수 slice의 결과를 그대로 둔다.

route 12 Main의 `+0xf8..+0xfb = 10 04 10 02`(입력 열 16, 입력 row 4, 출력 row 16, 16-bit)는 16-bit 원소 4 row × 16 열 block을 열마다 4원소 entry(8 B commit)로 바꾼다(EXEC mask `0x33`): 8 row × 896 열이 열 entry 896개로 7168/7168 원소 일치. 수치: `benchmarks/rngd-vector-reduce-*`, `rngd-vector-norm-*`, `rngd-vector-groups-*`.

## 구간 `rms_norm_rows`의 vector 제곱합

`emit_rms_norm_ranged`는 폭 1024 이하, 구간이 같은 폭(mirror4는 4열 block 단위)인 호출을 vector 제곱합으로 돈다. 짝수 lead slice 하나가 연속 row 8개를 SRAM `0x0`에 두고 홀수 slice는 0 row를 둔다. mirror4는 Main 하나(reduce `0x25`, step `span/4`, accumulator `[span/4, 8G]`), 순차는 transpose Main(열 entry `0x8000`)과 reduce `0x05` Main(step `span`, accumulator `[2, span, G]`, strides `[1,0,2]`)이 `fp32(합/폭)` partial을 `0x1_0000`에 commit한다. core는 partial에 `epsilon/G`를 더해 구간 순서로 접고 네 row씩 vector FSQRT·FDIV로 역수 run을 쓴다. 이어 확장·FP32 곱·gamma 확장·BF16 곱 Main이 8 row를 제자리에서 처리한다. 128 row batch 하나가 batch 두 개(제곱합, scale)로 끝난다.

```sh
rg -n 'fn pair_main|fn widen_main|BRANCH_COUNT16|pub fn emit_rms_norm|fn slice_descriptor' contrib/polytime-machine-npu/src/compiler/native_stream.rs
```
