# Slice 간 K 누산 행렬 (K group)

K가 slice TRF의 1024 column을 넘는 contraction(Qwen down, K=4864)은 slice G개가 K를 나누고 vector route의 group accumulator가 slice partial을 더한다. 공급 mid T128 image의 down이 이 경로를 쓰고, `contrib/polytime-fxb-compiler/src/native_matmul/cross_slice.rs`가 같은 경로를 weight-stationary 배치로 구현한다. Layout `stationary_forms` 기본값 11이 이 경로를 쓰고, bit 4는 split-K core fold([STATIONARY_MATMUL.md](STATIONARY_MATMUL.md))를 고른다. 한 row bucket(decode T=1)의 K>1024 호출은 [STREAMED_MATMUL.md](STREAMED_MATMUL.md)의 weight 흐름 형식이 맡는다. 여러 row bucket은 K가 1024(G 8 × 128)의 배수인 폭(K=1024 포함, `cross_slice::whole_groups`)도 K group으로 돈다.

## 공급 mid image의 TUC 명령열

공급 `binary_bundle.zip`의 mid T128 member `b0377e65585f5c0f9658b0978b5ddf50.edf`는 PE image를 EDF byte 2672에 둔다(87040 B, entry `b 0x4088`). Image는 C로 만든 AArch64 program이고 TUC cell(`0x0c000100+4s`, operand `0x0c000200+8r`)에 명령을 직접 쓴다. AArch64 emulator(unicorn)로 image를 주소 0에 싣고 아래 환경을 주면 program 전체가 완주한다: 명령 570개, EXEC 77개.

| 주소 | emulator 값 |
|---|---|
| X0 | EDF slot table(u64 HBM offset 배열) |
| `0x0c000020` read | 마지막 tail 값(모든 명령 완료) |
| `0x0c000028` write | 새 cell을 decode한다 |
| INTERRUPT(opcode 18) | `[0xff120] += 1`(완료 block 수) |
| `[0xff110]`·`[0xff148]`·`[0xff100]` read | `[0xff118]`·`[0xff150]`·`[0xff108]`(게시한 command·operand·tail 수) |
| `0xfffc0`·`0xffff8`·`0xfff88`·`0xfff90` | `ret` stub 주소 |
| `0xfffb8` | 오류 보고 stub(abort) |

LOADSFR operand는 `(SFR<<32)|((len/8)<<24)|SPM`이고 Main image는 LOADSFR 실행 지점의 SPM byte로 읽는다. Program이 일부 필드(Sub image limit 등)를 실행 경로에서 채우므로 trace의 byte가 실제 값이다.

## 공급 down의 단계

| 명령 n | 동작 |
|---|---|
| 264·265 | W_down DMA: slice `8j+g`에 channel 28개 × K 640(1280 B 행, 256 B fragment 5개). Slice 56..63은 K 4480..4864 |
| 296·300 | SiLU·up 곱(slice당 19 channel × 128 token)을 DRAM으로 내보내고 K 80 묶음으로 slice에 재배치한다 |
| 302·347 | Route 12 tensor Main(`+0xf8 = 10 04 10 02`)이 `[224×80]`↔`[80×224]` 배치를 바꾼다 |
| 354..359 | TRF Sub: base `0x18c00`, limits `[4,2,5,4,2,8]`, strides `[8,2560,32,5120,1280,160]`, MAC 8 × row 80 → token 128개 × K 80 activation |
| 360 | Down Main `0x114a8`을 Main1에 싣고 fetch base `0x20000`, commit base `0x18000` |
| 365..369 | VRF Sub(base `0x8500`, route `0x20`)와 EXEC ctx1 `0x241`: residual 적재 |
| 372 | EXEC ctx0 Main1 mask `0x2f`(fetch·DPE·vector·commit) |

Down Main은 slice마다 weight 224 channel × K 80을 SRAM에서 흘리고(fetch limits `[1,2,5,4,4,2,28]`, strides `[32,4480,32,0,8960,0,160]`) TRF의 activation과 곱한다. 64 slice가 K를 나누어(76 + 0 4개) G=64 group을 이룬다.

| Main field | down 값 | 의미 |
|---|---|---|
| `+0x80` | 11 | DPE 출력이 vector route를 거쳐 Commit에 닿는다 |
| `+0x160` | `0x0143` | IO←DistributeChannel, GACC←VRU, Reduce←DataPath |
| `+0x164/+0x165` | `0x3f`/6 | group mask G−1, `log2 G` |
| `+0x168/+0x178` | `[2,8,4,56]`/`[8,1,16,0]` | packet n의 group ordinal `8i0+i1+16i2` |
| `+0x1c8` | `0x00010005` | VRD Add←cluster IO, cluster IO←Add |
| `+0x1e8` | `0x00f0000000010002` | Add operation mode |
| `+0x250/+0x2d0/+0x338/+0x3f8` | `0x600000`/`0x50000`/`0x600000`/`0x4000` | Logic·FXP·FP·Clip 통과 |
| `+0x110/+0x120` | `[56]`/`[16]` | 받은 packet P=I/G개를 BF16 16 B씩 commit |

Slice 하나의 DPE 출력 packet 수는 `I = C·D/L`(acc column C, DPE iteration 곱 D, acc limit L)이다. Group의 G slice가 같은 packet index n을 더하고, 합은 ordinal(n) slice로 가서 그 slice의 Commit limits·strides 순서로 기록된다. 각 slice는 `P = I/G` packet을 받는다. UP(`0xef00`, G=4, limits `[4,4,38]`/`[0,1,0]`)은 같은 vector 설정의 순수 contraction이다(VRF 적재 0회).

SRAM page 표(`0xff0200+p`, IMM2SFR)는 Main 주소의 page를 물리 page에 잇는다. 공급 program은 `0x80|page` 값을 단계마다 바꾼다(n=2·3·10·11·117·225·226·262·263·293).

## 자체 K-group 배치

`cross_slice.rs`는 weight를 TRF에 두는 stationary DPE walk에 공급 down의 vector route를 붙인다. 묶음의 transfer마다 고유 DMA tag와 WAIT를 둔다([TUC_DMA.md](TUC_DMA.md)).

| 항목 | 값 |
|---|---|
| Group | G = 8(chunk ≤ 1024 column), 그 밖은 16. `u = ceil(K/128/G)` unit |
| K chunk | Slice `0..hi`는 u unit, 나머지 `G−hi`는 u−1 unit과 0 unit 하나(`hi = K/128 − G(u−1)`). Down: hi 6, chunk 640 column |
| Entry | E = 2..8, `E·u ≤ 16`(TRF 32 KiB). 실행 인자로 PE channel 몫을 나누는 가장 큰 E를 고른다. Slice channel 8E |
| Main | stationary Main + route 11, VRU `0x0143`, mask G−1, `log2 G`, limits `[E,G,R/G]`, strides `[0,1,0]`, VRD Add `0x00010005`, mode `0x00f0000000010002`, Commit `[E,R/G]` |
| Row | block row R(≤128)을 G의 배수로 채운다. Row t의 합은 slice `Gg + t mod G`의 `COMMIT + piece·(t/G)`에 놓인다(piece = E × packet). 채운 row는 자기 packet에 더해지고 gather 범위 밖에 놓인다 |
| Panel | PE마다 channel `(64/G)·8E`개. Down N=896(E 2): panel 128 + 96 channel |
| Gather | slice `Gg+d`의 piece → slice d의 `GATHER + RB·(t/G) + piece·g` |
| Y | slice d의 row를 `Y[t]`에 RB·Y pitch·주소를 나누는 가장 넓은 fragment로 쓴다. R mod G row는 둘째 descriptor가 쓴다 |
| 0 채움 | lead SCM의 0 256 B를 stride 0으로 짧은 chunk의 0 unit(weight·input 모두)에 복제한다 |
| 전송 순서 | row block마다 buffer A에서 시작한다. 첫 panel weight descriptor를 쓰면 곧바로 그 weight를 게시하고, 이어 block 입력과 둘째 panel weight(buffer B)를 한 묶음으로 게시한다: PE마다 DMA queue 순서는 w0, 입력, w1이다. panel batch는 자기 weight tag와 입력 tag를 기다리고, 셋째 panel부터 다음 panel weight를 비운 buffer에 게시한다 |
| Tag | 입력 0..2, buffer A weight 3..5, buffer B weight 6..8 |
| Weight descriptor | buffer별 SRAM·table·slot·tag offset을 frame word로 받는 routine 하나(`weight_routine`, `bl`로 진입)가 두 buffer를 맡는다 |

Bit 5..7은 Main 변형이다: 1 fetch network geometry `+0x59=8`, 2 VRD cluster IO←입력, 3 route 9, 4 route 11 group 1, 5 row `Q·d..Q·d+Q` → ordinal d, 7 K ≤ 1024 width도 K group으로 돈다.

## 하드웨어 결과

단일 본문: official module, furiosa-torch HAL `load_inst`·`launch`, `npu:0:0-3`, float64 CPU 값과 비교(`benchmarks/rngd-qwen-k-group-*`).

| 구성 | 결과 |
|---|---|
| tag 하나·WAIT 하나인 묶음 | Y가 채움값 그대로이거나 panel 사이 row가 섞인다(K ≥ 4096, N 896, M 49) |
| transfer별 tag | K 2048..5120, M 1..128, N 512·896, FP32·BF16 출력 모두 max rel ≤ 2.2e-7 |
| Down N 896, split-K fold / G8·E2 | M 1 74.4/70.5, M 8 137.0/79.6, M 16 206.8/92.6, M 49 510.9/151.1, M 128 1304.4/279.5 µs |
| weight 선행 전송 | panel이 SRAM weight buffer `0x0`·`0x8000`을 번갈아 쓰고(TRF image 둘), 첫 panel weight는 row block 입력 묶음에, panel p+1 weight는 panel p 묶음에 tag 3..5로 실린다: M 1 60.6, M 8 69.5, M 49 132.6, M 128 257.4 µs |
| 전송 순서 w0·입력·w1 | M 1 54.4, M 8 62.3, M 49 124.8, M 128 249.8, M 200(row block 둘) 410.8 µs. FP32 출력 max rel ≤ 2.1e-7, BF16 출력은 반올림 한 단위 안 |
| Down, G16·E4 | M 49 246.6 µs, M 1 140.7 µs: HBM weight run이 짧아져 G8보다 느리다 |
| K 896, 변형 7(E 8) | N 4864 M 49 140.4 µs(stationary 109.3), N 896 58.4 µs(40.5): stationary가 빠르다 |
| 64 row, N 896 K 1024 BF16 (`benchmarks/rngd-matmul-bodies-20261003T021853`) | K group 26.5 µs, stationary 39.0 µs |
| Group 0 SRAM 복제 | input을 group 0에 싣고 SRAM에서 group 1..7로 복제: 151.1 µs, HBM 반복 적재 147.8 µs와 같다 |

Serving(48 → 16 token, own module, profile build), split-K fold / K group: prefill mid T=128 1713/1324 µs, decode mid T=1 324.5/304.4 µs, 16 token id가 공식과 같다.

```sh
rg -n 'fn of|fn admits|fn main_template|fn input_descriptors|fn panel_descriptors|FOLD|NARROW' contrib/polytime-fxb-compiler/src/native_matmul/cross_slice.rs
```
