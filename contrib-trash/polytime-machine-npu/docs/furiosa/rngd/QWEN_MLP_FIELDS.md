# Qwen MLP의 weight·BF16 경계

Qwen mid-tokenwise EDF member `b0377e65585f5c0f9658b0978b5ddf50.edf`의 PE image는 EDF byte 2672에서 시작하며 크기는 87040 B다. 이 문서의 SPM offset은 그 PE image를 기준으로 한다. 일반 함수는 source 함수 `post_attention`이다. RF module과 Main image 필드는 [QWEN_MLP_RF.md](QWEN_MLP_RF.md)에 있다.

## 일반 함수의 값

```text
residual  = BF16(O_dot_FP32 + hidden_BF16)
norm      = RMSNorm(residual)
up        = BF16(UP_dot_FP32)
gate      = GATE_dot_FP32
silu      = BF16(gate / (1 + exp(-gate)))
activated = BF16(silu_BF16 * up_BF16)
output    = BF16(DOWN_dot_FP32 + residual_BF16)
```

`post_attention`는 O·GATE·DOWN의 projection에 FP32 공간을, UP·SiLU·activated에 BF16 공간을 사용한다. O와 DOWN의 residual 합은 FP32 덧셈과 BF16 저장을 하나의 경계로 묶는다.

## Weight 포트와 panel

공개 mid 입력 5의 UP weight는 private I/O block4와 X0+64, 입력 4의 GATE weight는 block10과 X0+112, 입력 6의 DOWN weight는 block15와 X0+152에 연결된다. Hidden 폭 896과 intermediate 4864의 BF16 weight 행렬 하나는 8,716,288 B다. UP panel은 SRAM physical `0x10000000`, GATE panel은 `0x10020000`을 사용한다. FC Main SPM `0xab10`은 limits [14,76], byte strides [32,448]의 입력을 virtual SRAM `0x10000`의 DPE panel로 재배치한다. UP DPE Main은 SPM `0xef00/0xf4e8`다.

## GATE·SiLU pass의 명령열

GATE는 activation을 TRF에 두고 weight를 fetch로 흘린다. Slice 4개가 K group(G=4, `+0x165 = 2`)을 이루고 slice 하나가 K chunk 224 column을 맡는다. 명령 번호는 cluster 0 명령열의 순번이다([CROSS_SLICE_MATMUL.md](CROSS_SLICE_MATMUL.md)의 emulator).

| 명령 n   | 동작                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 224      | Route 12 tensor Main(EXEC `0x33`, `+0xf8 = 10 04 10 02`)이 RMS 출력(SRAM `0x8000`, 16 B flit 224개)을 TRF 배치(`0x9a00`, commit limits `[16,14,2]`, strides `[128,8,2048]`)로 옮긴다                                                                                                                                                                                                                                                                         |
| 227      | GATE weight DMA: PE마다 channel 1216개, slice `32h+s`에 channel 19개의 K 896 행(1792 B 행 19개, 연속 34048 B, 256 B fragment)을 SRAM `0x20000`에 싣는다                                                                                                                                                                                                                                                                                                      |
| 239·248  | TRF Sub(EXEC ctx1 `0x141`): base `0x9a00`·`0xa200`, limits `[2,2,7,8]`, strides `[8,1024,16,128]`, writer MAC 8 × row 112 → token 64개 × K 224 activation(Main1·Main0 몫)                                                                                                                                                                                                                                                                                    |
| 261      | FC Main `0xab10`(route 8, EXEC `0x20010023`): fetch `0x20000` limits `[14,76]` strides `[32,448]` → commit `0x10000` limits `[14,4,19]` strides `[32,8512,448]`. Group의 slice j가 네 slice의 channel 19개씩, channel 76개의 K chunk j(448 B 행)를 받는다                                                                                                                                                                                                    |
| 266..273 | GATE Main0 `0xfb50`(EXEC `0x2000002f`): fetch `0x10000` 폭 16 B, limits `[1,4,28,19]`, strides `[16,448,16,1792]`; DPE iteration `[4,2,7,4,19]`, register stride `[16,8,256,64,0]`, `acc_info` `0x1004001c`(limit 28, column 4), depth 3, read log 3; VRU `0x3145`, group mask 3; FPU sigmoid `0xf0000106`, Mul0 `0xf0000000010021`, reader4·writer5 ring(RF base `0x480`, indexer `[64,10]`); commit `0xaa00` limits `[4,2,19]` strides `[64,16,256]`, BF16 |
| 274..280 | GATE Main1 `0x10078`(EXEC `0x2001002f`): 나머지 token 64개, ring RF base `0x880`, commit `0xaa20`                                                                                                                                                                                                                                                                                                                                                            |
| 281..287 | SiLU × up pair Main(EXEC `0x2000002b`): fetch `0xaa00`, FMA `0x88000000020023`, BF16                                                                                                                                                                                                                                                                                                                                                                         |

GATE pass 하나는 16 B fetch flit 2128개와 DPE iteration 4256개를 쓴다. Tree는 G=4 part, leaf 224, root 8 product, K 순 FP32 누산 28단이다. Fetch input 하나는 16 B vector 네 개(32 B flit 둘, channel 네 개의 K flit 하나)이고, DPE step 하나는 accumulator entry `2·i0+i1`의 register 원소 8개를 vector 네 개 각각과 곱해 root 8 product 네 개를 acc column 넷에 더한다. Entry는 마지막 누산이 도는 순서로 column packet 넷을 함께 내보내므로 entry `2h+p`가 `(h+4p)`번째로 나가고, VRU route `[4,4,38]`/`[0,1,0]`이 packet n을 ordinal `⌊n/4⌋ mod 4`에 보낸다. 같은 field를 weight를 TRF에 두고 input row 넷을 vector 넷으로 흘리는 quads pass(`schedule::quads`, [DPE_SCHEDULES.md](DPE_SCHEDULES.md))에 옮긴 decode gate·SiLU와 UP은 공식 id 8/8을 답한다. 같은 tree를 K-group walk의 acc column 하나에 옮긴 구성은 depth 3·read log 4에서 다른 합을, fetch 폭 16 B·두 배 step·register stride 8·limit 28·read log 3에서 stage 정지를 낸다([DPE_SCHEDULES.md](DPE_SCHEDULES.md)).
