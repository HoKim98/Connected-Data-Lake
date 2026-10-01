# Slice 간 K 누산 행렬

K가 slice TRF 32 KiB를 넘는 contraction(Qwen down, K=4864)은 slice 여럿이 K를 나누고 vector route의 group accumulator가 slice partial을 더한다. 공급 mid T128 image의 down이 이 경로를 쓰고, `contrib/polytime-fxb-compiler/src/native_matmul/cross_slice.rs`가 같은 경로를 weight-stationary 배치로 구현한다.

## 공급 mid image의 TUC 명령열

공급 `binary_bundle.zip`의 mid T128 member `b0377e65585f5c0f9658b0978b5ddf50.edf`는 PE image를 EDF byte 2672에 둔다(87040 B, entry `b 0x4088`). Image는 C로 만든 AArch64 program이고 TUC cell(`0x0c000100+4s`, operand `0x0c000200+8r`)에 명령을 직접 쓴다. AArch64 emulator(unicorn)로 image를 주소 0에 싣고 아래 환경을 주면 program 전체가 끝까지 돈다: 명령 570개, EXEC 77개.

| 주소 | emulator 값 |
|---|---|
| X0 | EDF slot table(u64 HBM offset 배열) |
| `0x0c000020` read | 마지막 tail 값(모든 명령 완료) |
| `0x0c000028` write | 새 cell을 decode한다 |
| INTERRUPT(opcode 18) | `[0xff120] += 1`(완료 block 수) |
| `[0xff110]`·`[0xff148]`·`[0xff100]` read | `[0xff118]`·`[0xff150]`·`[0xff108]`(게시한 command·operand·tail 수) |
| `0xfffc0`·`0xffff8`·`0xfff88`·`0xfff90` | `ret` stub 주소 |
| `0xfffb8` | 오류 보고 stub(abort) |

LOADSFR operand는 `(SFR<<32)|((len/8)<<24)|SPM`이고 Main image는 그 순간의 SPM byte로 읽는다. Program이 일부 필드(Sub image limit 등)를 실행 중에 채우므로 정적 image보다 trace의 byte가 실제 값이다.

## 공급 down의 단계

| 명령 n | 동작 |
|---|---|
| 264·265 | W_down DMA: slice `8j+g`에 channel 28개 × K 640(1280 B 행, 256 B fragment 5개). Slice 56..63은 K 4480..4864 |
| 296·300 | SiLU·up 곱(slice당 19 channel × 128 token)을 DRAM으로 내보내고 K 80 묶음으로 다시 slice에 싣는다 |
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

Slice 하나의 DPE 출력 packet 수는 `I = C·D/L`(acc column C, DPE iteration 곱 D, acc limit L)이다. Group의 G slice가 같은 packet index n을 더하고, 합은 ordinal(n) slice로 가서 그 slice의 Commit limits·strides 순서로 기록된다. 각 slice는 `P = I/G` packet을 받는다. UP(`0xef00`, G=4, limits `[4,4,38]`/`[0,1,0]`)은 VRF 적재 없이 같은 vector 설정으로 순수 contraction을 낸다.

SRAM page 표(`0xff0200+p`, IMM2SFR)는 Main 주소의 page를 물리 page에 다시 잇는다. 공급 program은 `0x80|page` 값을 단계마다 바꾼다(n=2·3·10·11·117·225·226·262·263·293).

## 자체 cross-slice 배치

`cross_slice.rs`는 weight를 TRF에 두는 stationary DPE walk([STATIONARY_MATMUL.md](STATIONARY_MATMUL.md))에 공급 down의 vector route를 붙인다.

| 항목 | 값 |
|---|---|
| K chunk | `u = ceil(K/128/8)` unit(128 column), chunk `128u` ≤ 1024. Slice `0..full`은 chunk 전체, slice `full`은 남은 unit과 0 column |
| Slice 배치 | slice `8g+j` = channel group g(16 channel: MAC row 8 × entry 2), K chunk j |
| TRF | channel 16개 × `128u` column(down: 20 KiB) |
| Main | stationary Main + route 11, VRU `0x0143`, mask 7, log 3, limits `[2,8,R/8]`, strides `[0,1,0]`, Commit `[2,R/8]` |
| Row | block row R(≤128)을 8의 배수로 채운다. Row t의 합은 slice `8g + t mod 8`의 `COMMIT + 64·(t/8)`에 놓인다 |
| Panel | PE마다 channel 128개(group 8개). Down N=896: panel 512 + 384 channel |
| Gather | slice `8g+d`의 64 B piece → slice d의 `GATHER + RB·(t/8) + 64g` |
| Y | slice d의 row를 `Y[t]`에 RB·Y pitch·주소를 나누는 가장 넓은 fragment로 쓴다. R mod 8 row는 둘째 descriptor가 쓴다 |
| 0 채움 | lead SCM의 0 256 B를 stride 0으로 slice `full`의 K 밖 column(weight·input 모두)과 block 뒤 row 8개(64 slice)에 복제한다 |

Input DMA는 row block마다 chunk j를 slice `8g+j`에 싣는다(down: 256 B fragment 5개 × row × chunk 7 × group 8, 나머지 chunk 3 fragment). Weight DMA는 panel마다 같은 축으로 channel 16 × chunk를 싣는다. PE core는 descriptor와 Main row 수만 쓰고, partial 합은 vector route가 끝낸다.

Layout `stationary_forms` bit 3이 넓은 K FP32를 split-K core fold([STATIONARY_MATMUL.md](STATIONARY_MATMUL.md))로 켜고, bit 4가 그 자리에 cross-slice를 쓴다. Bit 5..7은 Main 변형이다: 1 fetch network geometry `+0x59=8`, 2 VRD cluster IO←입력, 3 route 9(slice별 partial commit), 4 route 11 group 1, 5 row `Q·d..Q·d+Q` → ordinal d. 기본값 11은 split-K fold다.

## 하드웨어 기록

고정 VM, `npu:0:0-3`, 48-token prefill, CPU 기준은 checkpoint의 PyTorch FP32 logprob이다.

| 구성 | 결과 |
|---|---|
| split-K fold (bit 3) | token 16, top-5 순서 CPU와 같음, logprob 차 ≤0.22, prefill 120.3 ms |
| cross-slice 변형 0·1·2·5 | TUC 정지 없이 끝나고 prefill 94..111 ms, logprob 전부 NaN |
| 0 column·padding row 0 채움 | 같은 NaN |

Down 호출 시간은 fold 경로 150 + 318 µs(fold), cross-slice 경로 약 18 µs(input) + panel 2개 × 29 µs다. NaN의 출처는 route 9 변형(3)과 group 1 변형(4)이 가른다: 3이 유한값이면 DMA 배치가 맞고 vector route가 NaN을 만든다. 공급 GAT Main은 모두 Commit conversion 1(BF16, in 32·out 16)을 쓰고 C=2..4 acc column을 쓴다. 자체 Main은 FP32 Commit(in·out 32)과 C=1이다.

```sh
rg -n 'fn admits|fn main_template|fn input_descriptors|fn panel_descriptors|CROSS' contrib/polytime-fxb-compiler/src/native_matmul/cross_slice.rs
```
