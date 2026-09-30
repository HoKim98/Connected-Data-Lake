# DPE K 분할과 FP32 부분 합산

원형 Qwen EDF의 Main SFR은 같은 K896에도 서로 다른 K 분할을 지정한다.
K의 BF16 곱을 각 slice에서 처리하고 GAT가 여러 slice의 FP32 부분 합을 모은다.
아래 주소는 ZIP member의 PE 시작을 기준으로 한 SPM 좌표다.

| stage·Main | K | read log·tree depth | temporal limit | GAT raw | K groups | logical leaf | padded leaf |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| first QKV `0xabb8` | 896 | 3·3 | 7 | 4 | 16 | 56 | 56 |
| mid O `0xbc70` | 896 | 4·4 | 7 | 3 | 8 | 112 | 112 |
| mid UP `0xef00` | 896 | 3·3 | 28 | 2 | 4 | 224 | 224 |
| mid down `0x114a8` | 4864 | 4·4 | 5 | 6 | 64 | 76 | 80 |
| last LM head `0x117c0` | 896 | 3·3 | 28 | 2 | 4 | 224 | 224 |

Main `+0xe0` low16은 accumulator temporal limit이며 `+0xe9`는 tree depth다.
Main `+0xf1`은 register read log size, `+0x165`는 route group size다.
따라서 leaf의 물리 폭은 `2^read_log × temporal_limit`이다.
down은 각 logical76개 뒤에 BF16 zero4개를 채워 물리80개를 만든다.
BF16 zero는 FP32 partial sum을 그대로 이어 준다.

GAT flattened instruction의 `+0x30`에는 수축 크기가 들어간다.
ELF `0x3af05cb`의 `tzcnt`가 이 크기를 log 값으로 바꾸고,
`0x3af05d1`이 context `+0x4ad`에 기록한다.
kind16의 `0x3af0189`는 routing mask를 context `+0x4ac`에 기록한다.
이에 따라 수축16·8·4·64를 raw4·3·2·6으로 쓴다.

논리 IR node `+0x190` 이름은 `contraction_size`다.
serializer `0x484dd5f..0x484dd75`는 이 주소와 RO `0x51e820`의 16B 이름을 연결한다.
node `+0x198`은 `routing_mask`이며 serializer `0x484dd7f..0x484dd95`가 같은 흐름을 만든다.
helper `0x792b7d0`은 axis3을 contraction_size로 나누고,
`0x792b990`은 `(contraction_size−1) XOR routing_mask`로 axis broadcast를 만든다.

소프트웨어 GAT FP32 계산기 `0x6c0cc4d..0x6c0cf78`은 부분 합0을 먼저 복사한다.
부분 합1부터 마지막까지 `addss`와 FP32 store를 순서대로 반복한다.
G4의 계산 순서는 `(((p0+p1)+p2)+p3)`이며 G16도 같은 증가 순서를 쓴다.
입출력 exponent0은 signed zero로 정리하고 NaN은 RO `0x5d7858`의 값으로 모은다.
MAC8·MAC16 내부의 정수 mantissa 계산 순서는 `MAC_FP32.md`에 기록한다.

현재 자체 resident panel은 128개 output을 처리한다.
각 K leaf는 MAC rows1·read4·physical64·Time2 배치로 실행한다.
leaf의 FP32 결과를 group0부터 groupG−1까지 독립적으로 생성한다.
weight layout은 `[N][G][P]`이며 P는 leaf의 물리 BF16 폭이다.
G16·G4는 논리8개마다 `[active8,zero8]`를 쓰며 `P=16×ceil(L/8)`이다.
G8·G64·G1은16개 root를 쓰며 `P=16×ceil(L/16)`이다.
K896의 G16은 L56/P112/F7, G4는 L224/P448/F28을 만든다.
zero8의 exponent·mantissa suppression과 active8의 정수 합은 `MAC_FP32.md`의 주소로 이어진다.
입력 layout은 `[G][P]`이며 각 leaf의 끝에 BF16 zero를 채운다.
Main DMA의 source row stride는 `2×G×P`, 다음 physical panel stride는 `128×G×P`다.
runtime의 group index는 weight·input source에 `2×P×g`를 더한다.
output source는 `4096×g` 좌표에 각 leaf의 128개 FP32 packet을 담는다.
이 배치는 leaf의 temporal FP32 합과 group 사이의 FP32 합을 차례로 수행한다.
software MAC `7e0fa93..9a`는 BF16 start=`root_index<<tree_depth`를 사용한다.
외부 `6c666dd..717`은 반환 FP32 root 배열을 오름차순으로 복사한다.
VRU index 수 `acc_cols×product(iterations)/acc_limit`는 GAT routing 경계와 함께 읽는다.
결과 DMA는 `[G][128][32B packet]`을 만들며 packet 첫 FP32 word가 열의 부분 합이다.
`native_matmul/group_sum.rs`는 이 결과를 VPU Binary Add에 전달한다.
각 physical slice는 열 s와 s+64의 부분 합을 packet의 FP32 lane0·1에 담는다.
입력 layout은 `[G][64][32B]`이며 packet마다 두 출력 열의 부분 합을 담는다.
group0을 복사하고 VPU FMA Add가 group1부터 groupG−1까지 순서대로 합산한다.
앞 합은 StoVRF preload로 전달하며, 각 fold의 FP32 결과를 다음 fold에 보존한다.
마지막 Commit은 호출 결과 dtype에 따라 FP32 또는 BF16로 저장한다.
DMA 후 정수 load/store가 128개 결과 packet을 원래 순서로 배치한다.
부분 합산의 부동소수점 계산은 Tensor Unit과 VPU에서 수행한다.

`native_matmul`의 runtime 분기는 public input 포인터와 weight 포인터를 먼저 연결한다.
일치하는 read-only port의 byte 범위에 `N×weight_stride×2`가 들어가면 배포 weight를 선택한다.
N1은 먼저 G1을 선택한다. 이후 stride>K→G16, N>K→G4, K>N→G64, N=K→G8을 쓴다.
원형 last `0x117c0+0x160` bytes `43 01 00 00 03 02 00 00`은 G4를 지정한다.
LM head는 큰 N을 처리하며 같은 G4·K224 leaf를 반복한다.
source가 만든 임시 weight는 G1이며 모든 leaf는 physical64·Time2·read4를 쓴다.
각 형상은 output128개를 유지한다. Main `+0x94/+0x95`는 pop_dim·shift_dim이다.
원형 QKV·UP는 K temporal axis2에2/2, O·down은 axis1에1/1을 쓴다.
원형 read3의 cache mode는0, read4의 cache mode는1이다.
자체 leaf는 기존 read4 Tensor config의 pop·shift·cache 배치를 유지한다.
packed weight HBM 뒤에 `64×G×32+2048`B의 fold workspace를 배치한다.
input 행 반복은 packed weight를 다시 SRAM에 전달하며 fold workspace는 weight 범위 뒤에 머문다.
이 분기는 Rust source의 행렬·포인터·dtype 정보로 장치 배치를 선택한다.

```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 status=none | od -Ax -tx1 -j $((0xabb8+0xe0)) -N $((0x90))
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=2672 count=87040 status=none | od -Ax -tx1 -j $((0xef00+0xe0)) -N $((0x90))
objdump -d --start-address=0x3af00cf --stop-address=0x3af05f7 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x484dd5f --stop-address=0x484dd96 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x6c0cc4d --stop-address=0x6c0cf78 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

ELF text 주소에서 `0x1000`을 빼면 file offset을 얻는다.
위 Main 값과 producer 주소를 함께 읽으면 K 분할·GAT 크기·합산 순서를 재현한다.
현재 실행의 workspace·packet 좌표는 `DPE_PARTIAL_SUM.md`에 기록한다.
