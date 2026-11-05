# Slice 간 K 누산 행렬 (K group)

K가 slice TRF의 1024 column을 넘는 행렬 곱(Qwen down, K=4864)은 slice G개가 K를 나누고 vector route의 group accumulator가 slice partial을 더한다. 공급 mid T128 image의 down이 이 경로를 쓰고, `contrib/polytime-machine-npu/src/compiler/native_matmul/cross_slice.rs`가 같은 경로를 weight-stationary 배치로 구현한다. Layout `stationary_forms` 기본값 11이 이 경로를 고르고, bit 4는 split-K core fold([STATIONARY_MATMUL.md](STATIONARY_MATMUL.md))를 고른다. 한 row bucket(decode T=1)의 K>1024 호출은 [STREAMED_MATMUL.md](STREAMED_MATMUL.md)의 weight 흐름 형식이 맡는다. 여러 row bucket은 K가 1024(G 8 × 128)의 배수인 폭(K=1024 포함, `cross_slice::whole_groups`)도 K group으로 돈다.

128-column unit 사이에 끝나는 flit(16 column) 배수 폭(GPT K=2880)도 K group으로 돈다. `Chunks::of`가 slice chunk를 u unit(128u column)로 두고, 앞 `hi = ⌊K/128u⌋` slice가 chunk 전체, 나머지 `lo` slice가 `short = (K − hi·128u)/lo` column과 zero column(`zero_fragments`, 256·128·64·32 B fragment)을 받는다. 입력·weight fragment는 chunk 전체와 short chunk byte의 최대공약수(32 B 배수 run, 8 KiB 이하)다. 정적 schedule(`schedule::groups`)의 0 채움은 stage linear 상수의 0 8 KiB(`dpe::gemm`의 `zero`)를 stride 0으로 읽어 fused PE마다 자기 엔진이 HBM의 0을 가져간다. Text block의 0은 네 엔진이 lead PE 메모리 하나를 함께 읽어 K 2880 Q panel(PE마다 1.47 MB)의 첫 weight 대기가 38.5 µs다. GPT-OSS-20B-v2026.3 ITL은 text block의 0에서 16.26 ms, HBM의 0에서 15.63 ms이고 id·logprob bit는 8/8 같다. weight transfer는 chunk 축을 channel 축 안에 두어 channel row 하나의 chunk들을 source 순서로 읽는다(GPT-OSS DecoderLayer ITL 20.2 → 19.2 ms, compaction 묶음 배치와 함께). K=2880(G 8, u 3, hi 7, short 192, fragment 384 B)의 장치 값은 float64 곱과 최대 상대오차 1.3e-7(FP32 출력), BF16 출력 LM head(N 201088)는 3.0e-3(BF16 반올림)이다. 1×4096 201 µs, 128×4096 417 µs, 1×201088 9.83 ms(`benchmarks/rngd-gpt-bodies-*`).

## 공급 mid image의 TUC 명령열

공급 `binary_bundle.zip`의 mid T128 member `b0377e65585f5c0f9658b0978b5ddf50.edf`는 PE image를 EDF byte 2672에 둔다(87040 B, entry `b 0x4088`). Image는 C로 만든 AArch64 program이고 TUC cell(`0x0c000100+4s`, operand `0x0c000200+8r`)에 명령을 직접 쓴다. AArch64 emulator(unicorn)가 image를 주소 0에 싣고 아래 환경을 주면 program 전체가 완주한다: 명령 570개, EXEC 77개.

| 주소                                     | emulator 값                                                         |
| ---------------------------------------- | ------------------------------------------------------------------- |
| X0                                       | EDF slot table(u64 HBM offset 배열)                                 |
| `0x0c000020` read                        | 마지막 tail 값(모든 명령 완료)                                      |
| `0x0c000028` write                       | 다음 cell을 decode한다                                              |
| INTERRUPT(opcode 18)                     | `[0xff120] += 1`(완료 block 수)                                     |
| `[0xff110]`·`[0xff148]`·`[0xff100]` read | `[0xff118]`·`[0xff150]`·`[0xff108]`(게시한 command·operand·tail 수) |
| `0xfffc0`·`0xffff8`·`0xfff88`·`0xfff90`  | `ret` stub 주소                                                     |
| `0xfffb8`                                | 오류 보고 stub(abort)                                               |

LOADSFR operand는 `(SFR<<32)|((len/8)<<24)|SPM`이고 Main image는 LOADSFR 실행 지점의 SPM byte로 읽는다. Program이 일부 필드(Sub image limit 등)를 실행 경로에서 채우므로 trace의 byte가 실제 값이다.

## 공급 down의 단계

| 명령 n   | 동작                                                                                                                                 |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| 264·265  | W_down DMA: slice `8j+g`에 channel 28개 × K 640(1280 B 행, 256 B fragment 5개). Slice 56..63은 K 4480..4864                          |
| 296·300  | SiLU·up 곱(slice당 19 channel × 128 token)을 DRAM으로 내보내고 K 80 묶음으로 slice에 재배치한다                                      |
| 302·347  | Route 12 tensor Main(`+0xf8 = 10 04 10 02`)이 `[224×80]`↔`[80×224]` 배치를 바꾼다                                                    |
| 354..359 | TRF Sub: base `0x18c00`, limits `[4,2,5,4,2,8]`, strides `[8,2560,32,5120,1280,160]`, MAC 8 × row 80 → token 128개 × K 80 activation |
| 360      | Down Main `0x114a8`을 Main1에 싣고 fetch base `0x20000`, commit base `0x18000`                                                       |
| 365..369 | VRF Sub(base `0x8500`, route `0x20`)와 EXEC ctx1 `0x241`: residual 적재                                                              |
| 372      | EXEC ctx0 Main1 mask `0x2f`(fetch·DPE·vector·commit)                                                                                 |

Down Main은 slice마다 weight 224 channel × K 80을 SRAM에서 흘리고(fetch limits `[1,2,5,4,4,2,28]`, strides `[32,4480,32,0,8960,0,160]`) TRF의 activation과 곱한다. 64 slice가 K를 나누어(76 + 0 4개) G=64 group을 이룬다.

| Main field                    | down 값                                  | 의미                                            |
| ----------------------------- | ---------------------------------------- | ----------------------------------------------- |
| `+0x80`                       | 11                                       | DPE 출력이 vector route를 거쳐 Commit에 닿는다  |
| `+0x160`                      | `0x0143`                                 | IO←DistributeChannel, GACC←VRU, Reduce←DataPath |
| `+0x164/+0x165`               | `0x3f`/6                                 | group mask G−1, `log2 G`                        |
| `+0x168/+0x178`               | `[2,8,4,56]`/`[8,1,16,0]`                | packet n의 group ordinal `8i0+i1+16i2`          |
| `+0x1c8`                      | `0x00010005`                             | VRD Add←cluster IO, cluster IO←Add              |
| `+0x1e8`                      | `0x00f0000000010002`                     | Add operation mode                              |
| `+0x250/+0x2d0/+0x338/+0x3f8` | `0x600000`/`0x50000`/`0x600000`/`0x4000` | Logic·FXP·FP·Clip 통과                          |
| `+0x110/+0x120`               | `[56]`/`[16]`                            | 받은 packet P=I/G개를 BF16 16 B씩 commit        |

Slice 하나의 DPE 출력 packet 수는 `I = C·D/L`(acc column C, DPE iteration 곱 D, acc limit L)이다. Group의 G slice가 같은 packet index n을 더하고, 합은 ordinal(n) slice로 가서 그 slice의 Commit limits·strides 순서로 기록된다. 각 slice는 `P = I/G` packet을 받는다. UP(`0xef00`, G=4, limits `[4,4,38]`/`[0,1,0]`)은 같은 vector 설정의 순수 K축 합이다(VRF 적재 0회).

SRAM page 표(`0xff0200+p`, IMM2SFR)는 Main 주소의 page를 물리 page에 잇는다. 공급 program은 단계마다 `0x80|page` 값을 다시 쓴다(n=2·3·10·11·117·225·226·262·263·293).

## 자체 K-group 배치

`cross_slice.rs`는 weight를 TRF에 두는 stationary DPE walk에 공급 down의 vector route를 붙인다. 묶음의 transfer마다 고유 DMA tag와 WAIT를 둔다([TUC_DMA.md](TUC_DMA.md)). Tag 하나와 WAIT 하나를 여러 transfer가 함께 쓰는 묶음은 Y를 채움값으로 남기거나 panel 사이 row를 섞는다(K ≥ 4096, N 896, M 49).

| 항목              | 값                                                                                                                                                                                                                                                                                                                         |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Group             | G = 8(chunk ≤ 1024 column), 그 밖은 16. `u = ceil(K/128/G)` unit                                                                                                                                                                                                                                                           |
| K chunk           | Slice `0..hi`는 u unit, 나머지 `G−hi`는 u−1 unit과 0 unit 하나(`hi = K/128 − G(u−1)`). Down: hi 6, chunk 640 column 정사각 곱(N = K)은 공급 mid O Main `0xbc70`의 leaf처럼 slice 8개가 K/8 column(whole flit만)씩 받는다(`Chunks::leaf`, K 896: 112 column, `acc_info` L 7).                                               |
| Entry             | E = 2..8, `E·u ≤ 16`(TRF 32 KiB). 실행 인자로 PE channel 몫을 나누는 가장 큰 E를 고른다. Slice channel 8E. Channel이 `8E·pes`의 배수 밖이면 fused PE 수를 반씩 줄여 맞춘다(router N 32: PE 2).                                                                                                                             |
| Main              | stationary Main + route 11, VRU `0x0143`, mask G−1, `log2 G`, limits `[E,G,R/G]`, strides `[0,1,0]`, VRD Add `0x00010005`, mode `0x00f0000000010002`, Commit `[E,R/G]`                                                                                                                                                     |
| Row               | block row R(≤128)을 G의 배수로 채운다. Row t의 합은 slice `Gg + t mod G`의 `COMMIT + piece·(t/G)`에 놓인다(piece = E × packet). 채운 row는 자기 packet에 더해지고 gather 범위 밖에 놓인다                                                                                                                                  |
| Panel             | PE마다 channel `(64/G)·8E`개. Down N=896(E 2): panel 128 + 96 channel                                                                                                                                                                                                                                                      |
| Gather            | slice `Gg+d`의 piece → slice d의 `GATHER + RB·(t/G) + piece·g`                                                                                                                                                                                                                                                             |
| Y                 | slice d의 row를 `Y[t]`에 RB·Y pitch·주소를 나누는 가장 넓은 fragment로 쓴다. R mod G row는 둘째 descriptor가 쓴다                                                                                                                                                                                                          |
| 0 채움            | stage linear의 0을 stride 0으로 짧은 chunk의 0 unit(weight·input 모두)에 복제한다. 8 KiB 이하 run은 fragment 하나다                                                                                                                                                                                                        |
| Weight buffer     | panel이 SRAM weight buffer A `0x0`·B `0x8000`(TRF image 둘)을 번갈아 쓴다                                                                                                                                                                                                                                                  |
| 전송 순서         | row block마다 buffer A에서 시작한다. PE마다 DMA queue 순서는 첫 panel bias run, block 입력, 첫 panel weight(w0), 둘째 panel weight(w1, buffer B)다. panel batch는 자기 weight tag와 입력 tag를 기다리고, 셋째 panel부터 다음 panel weight를 비운 buffer에 게시한다. 상주 panel도 같다                                      |
| Bias run          | panel의 bias run(tag 12): 첫 panel 몫은 preamble 바로 뒤(ring은 0 채움 앞)에, 다음 panel 몫은 앞 panel의 DPE pass 뒤에 게시해 엔진에서 그 panel weight 뒤에 선다. panel batch는 bias tag를 기다려 register file에 싣는다                                                                                                   |
| Tag               | 입력 0..2, buffer A weight 3..5, buffer B weight 6..8, bias run 12                                                                                                                                                                                                                                                         |
| Weight descriptor | buffer별 SRAM·table·slot·tag offset을 frame word로 받는 routine 하나(`weight_routine`, `bl`로 진입)가 두 buffer를 맡는다                                                                                                                                                                                                   |

Bit 5..7은 Main 변형이다: 1 fetch network geometry `+0x59=8`, 2 VRD cluster IO←입력, 3 route 9, 4 route 11 group 1, 5 row `Q·d..Q·d+Q` → ordinal d, 7 K ≤ 1024 width도 K group으로 돈다.

## 하드웨어 수치

단일 본문: official module, furiosa-torch HAL `load_inst`·`launch`, `npu:0:0-3`, float64 CPU 값과 비교(`benchmarks/rngd-qwen-k-group-*`). K 2048..5120, M 1..128, N 512·896에서 FP32 출력 max rel ≤ 2.2e-7, BF16 출력은 반올림 한 단위 안이다.

| Down N 896 K 4864 (µs) | M 1  | M 8   | M 49  | M 128  | M 200                |
| ---------------------- | ---- | ----- | ----- | ------ | -------------------- |
| K group G8·E2          | 54.4 | 62.3  | 124.8 | 249.8  | 410.8 (row block 둘) |
| split-K core fold      | 74.4 | 137.0 | 510.9 | 1304.4 |                      |

| 구성                      | 성질                                                                                                       |
| ------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Down G16·E4               | HBM weight run이 짧아 G8·E2보다 느리다                                                                     |
| K 896, 변형 7(E 8)        | stationary가 빠르다: N 4864 M 49 stationary 109.3 / K group 140.4 µs, N 896 40.5 / 58.4 µs                 |
| 64 row, N 896 K 1024 BF16 | K group이 빠르다: K group 26.5 / stationary 39.0 µs (`benchmarks/rngd-matmul-bodies-*`)                    |
| Group 0 SRAM 복제         | input을 group 0에 싣고 SRAM에서 group 1..7로 복제하는 배치는 HBM 반복 적재와 같은 시간이다(M 49 약 150 µs) |

다섯 range(1024·768 column)를 한 호출의 K group step으로 잇고 다음 step weight와 다음 range 입력을 계산 중인 slice의 다른 buffer로 옮기는 배치는 112·80·48 row에서 203·161·114 µs로, range마다 shared 본문을 부르는 186·152·112 µs보다 느리다: 같은 slice로 흐르는 DMA와 DPE가 서로를 늦추고, range 호출은 고정 11.5 µs와 row·range당 0.228 µs(복제 입력 DMA 0.14, DPE 0.096)다(`benchmarks/rngd-range-products-*`).

Serving(own module, profile build, 48 token prompt, 16 token 생성)에서 K group은 prefill mid T=128 stage 1324 µs(split-K fold 1713 µs), decode mid T=1 stage 304.4 µs(split-K fold 324.5 µs)이고, 16 token id가 공식 서빙과 같다.

```sh
rg -n 'fn of|fn admits|fn main_template|fn input_descriptors|fn panel_descriptors|FOLD|NARROW' contrib/polytime-machine-npu/src/compiler/native_matmul/cross_slice.rs
```
