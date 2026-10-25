# MXFP4 dequant 명령열 (공급·자체)

공급 RC5 `mid_tokenwise_moe_tw4` 칩 0 cluster 0 PE text를 AArch64 emulator(unicorn)가 주소 0에서 끝까지 실행하면 TUC 명령 2206개가 나온다. 환경: X0 = slot table(slot i → HBM `0x10000000·(i+1)`), `0xfff80..0xffff8` callback은 `ret`, `0xfffc0` 양보는 대기 INTERRUPT 수만큼 image가 `0xffff8`에 등록한 hook(X0=0)을 부른다, `0xfc808`·queue 대기 포인터(`0x1a304`의 `[x0]`)는 완료 값을 읽는다, 미할당 page는 0으로 연다.

| 명령 n      | 동작                                                                                                                                                                                |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 859..882    | scale Main(`+0x0c` `0x00040080` Int8→Int32, FxpAdd `0x10000204`·`0x7f`, Clip `0x1004`)을 Main1에 싣고 fetch `0x400`, commit `0x1800`, `+0x230` ← `0x201`, EXEC ctx0 id1 mask `0x2b` |
| 887..895    | Main0(`0x20358`): fetch·commit `0x1800`, Logic Lshift 23(`0x2a0` `0xf0000101`·`0x17`) → `(e−127)<<23` int32, EXEC id0 `0x2b`                                                        |
| 896..902    | 352 B Main1 image(route 8): fetch `0x1800` limits `[4,72]` strides `[32,128]` → commit `0x3c00` limits `[4,3,24]` strides `[32,0xc00,0x80]`, EXEC id1 `0x23`                        |
| 906·914·975 | opcode 13(VRF 적재) operand `0xc_0000_3c00`·`0x4_0000_0800`·`0x60_00a0`(·`0x60_0040`)                                                                                               |
| 937..941    | dequant Main(`+0x0c` `0x00060080`)을 Main1에 싣고 fetch `0x20000`, commit `0x10000`, `+0x230` ← `0x2111`, RF index base `+0x458` ← `0x1400`(다음 pass `0x800`)                      |
| 944·951·991 | opcode 12 operand `0x8000_0400`(pass마다 +0x80)·`0x1_0106_0208_02`·`0x1_0001_1040_0000`·`0x2111`                                                                                    |
| 964         | EXEC ctx0 id1 mask `0x2b`                                                                                                                                                           |

## VRF 적재(opcode 13) operand

| operand | 필드                     |
| ------- | ------------------------ |
| 0       | `(256 B 단위 수) << 32 \ |
| 1       | `4 << 32 \               |
| 2       | `(row 수) << 16 \        |

공급 묶음은 96 row를 row 160·64에 싣고 dequant Main reader base `+0x458`를 `row·32`(`0x1400`·`0x800`)로 둔다. 적재 뒤 WAIT ctx1(Sub context)이 Main reader 앞에 온다.

## 자체 vector dequant (`native_matmul::schedule`의 dequant pass)

| 단계         | 설정                                                                                                                                                                                                           |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DMA          | code row 하나·exponent span 하나·BF16 row 하나가 fragment 하나                                                                                                                                                 |
| 지수 Main    | Int8→Int32, Logic route `0x00401006`(AND ← ClusterIo, Lshift ← AND, ClusterIo ← Lshift), AND `0xff`, Lshift 23, commit 32/32 B → slice SRAM `0xa000`                                                           |
| VRF          | opcode 13 operand 위 표, row 0부터 최대 192 row(1536 word)                                                                                                                                                     |
| dequant Main | fetch mode `0x900042000002`, E4M3→FP32, Logic AND `0x7fffffff`, FXP Add ← reader0 FxpAdd(op `0x25` broadcast), indexer `[4,1,B,R]`·`[0,0,4,stride·4]`, Clip(부호·0·최대), BF16 cast `0x26`, 32 B Commit packet |
| pair 표      | byte b → E4M3(low code), E4M3(high code): table fetch는 entry byte 순서로 낸다                                                                                                                                 |

Pass p의 지수 Main과 dequant Main은 context 1 − p mod 2에, shift Main은 다른 context에 싣는다: 첫 pass는 공급 묶음처럼 Main1이다(LOADSFR `0xff1800`, SETSFR `0xff1a30` ← `0x201`·`0x2111`, EXEC `0x2001002b`). 첫 image 뒤의 image는 앞 EXEC가 도는 동안 싣고 그 EXEC의 WAIT는 다음 EXEC 바로 앞에 선다. GEMV image는 마지막 dequant Main이 비운 context에 먼저 싣고 EXEC 쌍도 그 context부터 번갈아 돈다: 같은 Main의 이웃 image가 0개이고 GPT-OSS-20B-v2026.3 ITL이 14.90 ms다(id·logprob bit 8/8 같음). fused GEMV는 stage cluster의 첫 product가 pair 표 DMA와 TAB를 내고, 한 층의 product 사이 step(fused MXFP4 product, vector chain, dma 행)만 지난 product는 table register의 표를 쓴다(공급 mid task의 TAB 하나가 그 층의 모든 dequant Main 앞에 선다). 그 밖의 program(attention, norm, TopK, softmax, reduce)이나 skip·repeat·landing 뒤 첫 product는 TAB를 다시 낸다: 24층 GptOssModel stage에서 둘째 층의 product가 첫 층의 TAB 표를 읽는 형태는 gate_up 값이 1e36대로 벗어나 down 출력이 NaN이고, 층마다 TAB를 내는 형태는 공식 token 7/7이다(`benchmarks/rngd-npu-identity-*`의 gpt.json). 모든 pass의 지수 span과 code row가 `SCALE_BYTES`·`CODE_BYTES`에 들면(pass `G_STAGED_PASSES`개 이하) pass p는 지수 span을 앞 span들 뒤(`SCALE_SRAM`부터 `G_SPAN_ALIGN` 단위)에, code row를 `CODE_SRAM + r0·K/2`에 둔다. Pair 표는 제 DMA_W와 그 tag의 WAIT로 먼저 홀로 도착한다(공급 mid task의 표 DMA_W 123, WAIT 127, TAB 129 순서). TAB은 context 1에서 table register를 채우고, 바로 뒤의 WAIT ctx1(`0x23000000`)이 그 뒤의 모든 SFR 쓰기 앞에 선다(공급 mid task의 TAB 129, WAIT `0x23000000` 132·133): command 순서에서 지수 Main image가 DMA WAIT를 지나 TAB 쪽에 서도 그 image는 표 적재 뒤에 실린다. WAIT 0개로 image 쓰기가 도는 표 적재와 겹치는 형태에서는 GPT-OSS-20B-v2026.3 행 7/8의 임의 위치 token이 공식과 갈리고, WAIT를 둔 형태에서는 공식 token 7/7과 id·logprob bit 8/8이 같다. 이어 모든 pass의 지수 span·code row와 첫 입력 row의 전송이 자기 tag(지수 1 + 2p, code 2 + 2p, 입력 row는 그 뒤)로 한꺼번에 시작한다. 공급 mid task도 expert 지수·code DMA(DMA_W 566·575)를 지수 Main 앞에 게시한다. Pass p는 지수 Main 앞에서 지수 tag를, dequant Main 앞에서 code tag를 기다린다(GPT-OSS-20B-v2026.3 id·logprob bit 8/8 같음, ITL 15.63 ms). Logic route 단어의 nibble i는 unit i의 입력이다(unit u = u+1, ClusterIo = 6). 장치 W'는 E2M1·2^(e−127)과 원소마다 같다(pitch 1·2). 2880×2880은 258 µs이고 시간은 W' 쓰기 대역(약 94 GB/s)을 따른다. 지수·dequant Main image와 pair 표는 `native_mxfp4::{scale_main, dequant_main, pair_table}`, 같은 pass로 BF16 row를 slice SRAM에 두고 grouped GEMV Main(`native_mxfp4::gemv_block`)이 그 row를 TRF의 입력 row와 곱하는 형식은 [DPE_SCHEDULES](DPE_SCHEDULES.md)의 fused MXFP4 GEMV다. 수치: `benchmarks/rngd-gpt-dequant-*`.

fused product는 다음 fused product(`rows::early_product`: 4 step 안에서 64 KiB 이하 operand의 elementwise row만 사이에 두고, 주소가 세는 정수를 앞서 쓴 product)의 exponent span과 code row를 제 span·code row와 첫 입력 row 바로 뒤에, 제 것과 다른 early tag 묶음(tag 28부터 `G_EARLY_TAG`, tag 24부터 `G_BESIDE_TAG`, pass 2개까지)으로 싣는다. 제 것이 `SCALE_SRAM`·`CODE_SRAM`에 서면 다음 product의 것은 두 product가 dequant하는 모든 row 너머 slice SRAM 위쪽 영역(code row는 `G_FAR_SRAM` 0x6_0000부터, span은 `G_FAR_SPANS` 0x7_8000부터)에 서고, 제 것이 위쪽 영역에 서면 `SCALE_SRAM`·`CODE_SRAM`에 선다. 그래서 다음 product의 전송은 이 product의 pass와 GEMV 내내 엔진을 탄다: 공급 mid task가 다음 product의 code를 slice SRAM의 다른 128 KiB 영역(0x18000 옆 0x38000)에 현재 dequant 옆으로 싣는 순서다(682). 두 영역을 넘는 다음 product는 첫 GEMV EXEC 뒤에 싣는다. 다음 product는 제 pass에서 그 tag를 기다린다(`schedule::Staging::Posted`). 층의 첫 product는 제 주소가 세는 정수를 쓴 행 다음 행이 제 명령 뒤에 그 product의 pair 표(`G_TABLE_TAG`)를 먼저, 이어 exponent span과 code row를 위쪽 영역에 early tag로 싣는다(`rows::first_product`: `FIRST_STEPS` 안, 사이에 `Gemm`·`Attend` 밖의 `EARLY_ROW_BYTES` 이하 행만, `schedule::mxfp4_table`·`schedule::mxfp4_post`). 그 product는 TAB 바로 앞에서 표 tag를 기다리고, posted product로 돌며 다음 product를 아래쪽 영역에 싣는다: 공급 mid task가 표 DMA_W(123)와 expert 지수·code DMA_W(566·575)를 지수 Main 앞에 게시하는 순서다(GPT-OSS-20B-v2026.3 공식 id 8/8, id·logprob bit 8/8 같음, ITL 중앙값 10.85 ms, 장치 시간 합 654.1 ms). 층의 첫 product 앞 `TABLE_STEPS` 안의 BF16 `Gemm`(router)은 사이에 `Gemm`·`Attend` 밖의 행만 둘 때 제 명령 뒤에 그 product의 pair 표를 싣고(`rows::table_product`, `dpe::table_post`), 첫 product 앞 행은 span과 code row만 싣는다: 공급 mid task가 router GEMV(EXEC 121) 바로 뒤에 표 DMA_W(123)를 게시하는 순서다(GPT-OSS-20B-v2026.3 공식 id 8/8, id·logprob bit 8/8 같음, ITL 중앙값 10.71 ms, 장치 시간 합 637.7 ms). fused GEMV는 연속 channel의 code row를 pass를 나누는 가장 많은 row씩 (`FRAGMENT_BYTES` 안) fragment 하나로 옮긴다.

## 공급 GEMV Main 필드

GPT-OSS-20B `mid_tokenwise_moe_tw1` cluster 0의 GEMV EXEC 앞 Main image(PE text emulation에서 LOADSFR·SETSFR를 차례로 적용한 352 B)와 자체 fused GEMV Main(`native_mxfp4::gemv_block`, K 2880)이다. 공급 GEMV는 K 1/3(960 원소)씩 row 24개를 EXEC 하나로 돌고, 입력 K 1/3을 opcode 12로 TRF에 싣는다.

| 필드                           | gate(711, EXEC `0x20000037`) | up(972·983, EXEC `0x2001/0x20000027`) | 자체                |
| ------------------------------ | ---------------------------- | ------------------------------------- | ------------------- |
| route `+0x80`                  | 13                           | 9                                     | 9                   |
| fetch limits·strides           | `[2,720]`·`[32,64]`          | `[1,2,60,12]`·`[32,1920,32,3840]`     | `[2,F]`·`[2K,32]`   |
| `+0x50` flit                   | 1440                         | 1440                                  | 2F                  |
| DPE limits·register strides    | `[30,24]`·`[32,0]`           | `[60,12]`·`[16,0]`                    | `[2,F]`·`[0,16]`    |
| `acc_info`                     | `0x1001001e`                 | `0x0002003c`                          | `0x10020000` + F    |
| depth·read log `+0xe9`·`+0xf1` | 5·5                          | 4·4                                   | 4·4                 |
| feed `+0x90`                   | `[2,0,8,1,0,0,0,3]`          | `[2,0,8,1,0,0,0,3]`                   | `[2,0,8,1,1,1,0,3]` |
| commit 폭·limits               | 8/8·`[12]`                   | 8/8·`[12]`                            | 16/16·`[2]`         |
| network `+0x59`                | 8                            | 8                                     | 6                   |
