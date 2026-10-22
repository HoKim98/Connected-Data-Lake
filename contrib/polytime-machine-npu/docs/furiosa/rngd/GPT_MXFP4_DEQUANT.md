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

지수 Main과 dequant Main은 공급 묶음처럼 Main1에 싣고(LOADSFR `0xff1800`, SETSFR `0xff1a30` ← `0x201`·`0x2111`) EXEC `0x2001002b`로 돌린다. fused GEMV는 stage cluster의 첫 product가 pair 표 DMA와 TAB를 내고, 한 층의 product 사이 step(fused MXFP4 product, vector chain, dma 행)만 지난 product는 table register의 표를 쓴다(공급 mid task의 TAB 하나가 그 층의 모든 dequant Main 앞에 선다). 그 밖의 program(attention, norm, TopK, softmax, reduce)이나 skip·repeat·landing 뒤 첫 product는 TAB를 다시 낸다: 24층 GptOssModel stage에서 둘째 층의 product가 첫 층의 TAB 표를 읽는 형태는 gate_up 값이 1e36대로 벗어나 down 출력이 NaN이고, 층마다 TAB를 내는 형태는 공식 token 7/7이다(`benchmarks/rngd-npu-identity-*`의 gpt.json). Logic route 단어의 nibble i는 unit i의 입력이다(unit u = u+1, ClusterIo = 6). 장치 W'는 E2M1·2^(e−127)과 원소마다 같다(pitch 1·2). 2880×2880은 258 µs이고 시간은 W' 쓰기 대역(약 94 GB/s)을 따른다. 지수·dequant Main image와 pair 표는 `native_mxfp4::{scale_main, dequant_main, pair_table}`, 같은 pass로 BF16 row를 slice SRAM에 두고 grouped GEMV Main(`native_mxfp4::gemv_block`)이 그 row를 TRF의 입력 row와 곱하는 형식은 [DPE_SCHEDULES](DPE_SCHEDULES.md)의 fused MXFP4 GEMV다. 수치: `benchmarks/rngd-gpt-dequant-*`.
