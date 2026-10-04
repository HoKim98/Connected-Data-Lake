# 공급 GPT MXFP4 dequant 명령열

공급 RC5 `mid_tokenwise_moe_tw4` 칩 0 cluster 0 PE text를 AArch64 emulator(unicorn)가 주소 0에서 끝까지 실행하면 TUC 명령 2206개가 나온다. 환경: X0 = slot table(slot i → HBM `0x10000000·(i+1)`), `0xfff80..0xffff8` callback은 `ret`, `0xfffc0` 양보는 대기 INTERRUPT 수만큼 image가 `0xffff8`에 등록한 hook(X0=0)을 부른다, `0xfc808`·queue 대기 포인터(`0x1a304`의 `[x0]`)는 완료 값을 읽는다, 미할당 page는 0으로 연다.

| 명령 n | 동작 |
|---|---|
| 859..882 | scale Main(`+0x0c` `0x00040080` Int8→Int32, FxpAdd `0x10000204`·`0x7f`, Clip `0x1004`)을 Main1에 싣고 fetch `0x400`, commit `0x1800`, `+0x230` ← `0x201`, EXEC ctx0 id1 mask `0x2b` |
| 887..895 | Main0(`0x20358`): fetch·commit `0x1800`, Logic Lshift 23(`0x2a0` `0xf0000101`·`0x17`) → `(e−127)<<23` int32, EXEC id0 `0x2b` |
| 896..902 | 352 B Main1 image(route 8): fetch `0x1800` limits `[4,72]` strides `[32,128]` → commit `0x3c00` limits `[4,3,24]` strides `[32,0xc00,0x80]`, EXEC id1 `0x23` |
| 906·914·975 | opcode 13 operand `0xc_0000_3c00`(배치한 scale SRAM)·`0x4_0000_0800`·`0x60_00a0`(·`0x60_0040`) |
| 937..941 | dequant Main(`+0x0c` `0x00060080`)을 Main1에 싣고 fetch `0x20000`, commit `0x10000`, `+0x230` ← `0x2111`, RF index base `+0x458` ← `0x1400`(다음 pass `0x800`) |
| 944·951·991 | opcode 12 operand `0x8000_0400`(pass마다 +0x80)·`0x1_0106_0208_02`·`0x1_0001_1040_0000`·`0x2111` |
| 964 | EXEC ctx0 id1 mask `0x2b` |

Dequant Main 단계: Logic AND `0x7fffffff`, FXP route `0x00030105`(IO→Add→Mul→IO, Add는 RF reader0 module 6 FxpAdd, indexer limits `[4,576]` strides `[0,4]`), FxpMul `0x11000202`, Clip `0x1432`(ClipAdd `0x22000201`·`0x80000000`, Max·Min `0xf0000101`, `0x7f7f0000`), cast `+0x1c2` `0x0026`. Scale 값은 Main 결과의 commit 영역을 거쳐 RF index `0x1400`·`0x800`에서 읽힌다.

자체 `native_mxfp4::emit_dequantize_vector`의 scale Main commit 필드는 0이고, dequant Main의 FMA RF 피연산자는 0을 읽어 장치 W'가 부호만 남은 ±0이 된다. `native_mxfp4::emit_dequantize`는 lead PE Advanced SIMD 형식이다([GPT_DEVICE_LEAVES](GPT_DEVICE_LEAVES.md)).
