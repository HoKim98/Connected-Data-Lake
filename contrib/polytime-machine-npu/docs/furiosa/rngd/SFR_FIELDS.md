# RNGD main·TRF SFR 필드

관측 기준은 Qwen 공식 EDF의 PE 명령열과 자체 작성기의 실제 바이트다.
관측은 오프셋·폭·값·주소 이동을 확정한다. 해석은 연산 의미와 배열 단위를 설명한다.
원형은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`이다.
first128 member `7482236ed330efa3c9df12377cc7f3a5.edf`의 PE 배열 시작은1753B다.
last128 member `3aa4aab44071be8cb22388260eee3ea3.edf`의 시작은1364B다.

## 1. main 두 문맥과 공통 주소

main 문맥 m의 SFR 기준은 `0xff1000 + m*0x800`; 관측 m=0,1이다.
LOADSFR target 0x10과 0x18은 각각 이 두 기준에 대응한다.
main 이미지 352B는 fetch·DPE·commit 부분을 싣고, 1320B는 vector 부분까지 싣는다.
TRF sub 문맥은 `0xff0100..0xff01ff`, SRAM page 표는 `0xff0200..0xff027f`다.
필드 정수는 little endian이다. 아래 main 오프셋은 각 main 이미지 기준이다.

| main 오프셋 | 폭 | 관측 구조·자체 작성 값 |
|---|---|---|
| 0x00 | 8 | fetch mode |
| 0x08 | 8 | last dimension 정보; 원형 `00 00 00 00 80 00 00 00` |
| 0x10 | 8 | rightmost valid count; 원형 ff 8개 |
| 0x18 | 4 | fetch base, SRAM slice 안 바이트 변위 |
| 0x1c | 1 | fetch size; 공식 8·16·32 |
| 0x20 | 8×2 | fetch limits |
| 0x30 | 8×4 | fetch signed byte strides |
| 0x50 | 4 | fetch flit count |
| 0x54 | 2 | words per packet |
| 0x58 | 8 | fetch network geometry |
| 0x80 | 1 | main data path route; 자체 DPE 9, vector 10 |
| 0x84 | 1 | channel route |
| 0x88 | 0x70 | DPE 구조 |
| 0x100 | 1 | commit conversion; 공식 BF16 출력 1 |
| 0x108 | 4 | commit base, SRAM slice 안 바이트 변위 |
| 0x10c/0x10d | 1/1 | commit 입력/출력 폭 |
| 0x110 | 8×2 | commit limits |
| 0x120 | 8×4 | commit signed byte strides |
| 0x140 | 32 | commit mask |

공식 mid PE0x4b18/0x4c44는 main SPM0xef00/0xf4e8을 두 문맥에 적재한다.
mid member `b0377e65585f5c0f9658b0978b5ddf50.edf`의 PE 배열 시작은2672B다.
main1 commit은 `0xff1908`, main0 commit은 `0xff1108` 주소를 사용한다.
PE0x4b40/0x4c70 뒤 SETSFR 기술자는 fetch 주소0xff1818/0xff1018에0x10000을 쓴다.

## 2. TRF sub 이미지

아래 오프셋은0xff0100 기준이다. 원형 PE는 sub 이미지를 여러 LOADSFR 조각으로 싣는다.
first SRAM0x5600 TRF의 fetch 조각은 SPM0x9f38, network 조각은0x9ef8, write 조각은0x9eb8이다.

| sub 오프셋 | 폭 | 관측 구조·자체 작성 값 |
|---|---|---|
| 0x00 | 4 | SRAM fetch base; first raw SPM0x9f38=0x5600 |
| 0x08 | 4 | fetch size; 원형·자체 raw0 |
| 0x10 | 8×2 | fetch limits; 현재 자체 `[4,8,R,1,...]` |
| 0x20 | 8×4 | fetch signed byte strides; 현재 `[8,0,32,0,...]` |
| 0x40 | 4 | fetch flit count; 현재 `8*R` |
| 0x44 | 2 | words per packet; 현재 `32*R` |
| 0x48 | 8 | network geometry; 자체 byte0x49=6, byte0x4c=1 |
| 0x70 | 1 | sub data path route; 원형·자체 raw0x10 |
| 0x78 | 4 | write_interleaving_flit_count, low10비트; 원형·자체0 |
| 0x80 | 8 | register-file write geometry |

F는 `ceil(K/16)`이다. 앞선 단일 MAC 행 write geometry는
`0x0010010000000004 | ((2*F)<<28)`이다.
first SPM0x9eb8의 sub0x80 word는 `0x0010010380000020`, SPM0xb3e0은 `0x0010010100000020`이다.
SPM0x9f38 fetch 조각의 limits는 `[2,4,7,8,1,1,1,1]`,
strides는 `[8,1024,16,128,0,0,0,0]`; base=0x5600이다.
SPM0xb360은 limits `[14,8,1,1,1,1,1,1]`, strides `[8,128,0,0,0,0,0,0]`, base=0x2800이다.

### TRF write packed 필드 확정

정적 대상은 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
ELF formatter `0x82f8180..0x82f8362`가 8바이트 word를 아래 필드로 분해한다.
필드 이름은 ELF rodata `0x9ea9e8..0x9eaa5d`, `0x9ea4b1..0x9ea4e3`에 있다.

| sub0x80 word의 bit | 폭 | 필드 | 자체 값 | first SRAM0x5600 값 |
|---|---|---|---|---|
| 0 | 2 | write_mode | 0 | 0 |
| 2 | 4 | write_mac_rows | 8개 동일 입력행 | 8 |
| 6 | 10 | write_skip_flit_count | 0 | 0 |
| 16 | 11 | write_row_base | 0 | 0 |
| 27 | 1 | write_mac_row_interleaving | 0 | 0 |
| 28 | 12 | write_row_count | R=Time*F*2^(read_log+1)/32 | 56 |
| 40 | 12 | write_flits_per_period | 1 | 1 |
| 52 | 12 | write_valid_flits_per_period | 1 | 1 |

주소0x82f82ae는 byte3의 상위4비트와 byte4를 결합해 write_row_count를 얻는다.
0x82f82e0은 byte5와 byte6의 하위4비트, 0x82f8318은 byte6의 상위4비트와 byte7을 결합한다.
따라서 `2*F`는 12비트 row_count다. 설정값4096부터 bit40의 다음 필드까지 영향을 준다.
직접 작성식의 범위는 `R<=4095`다. 현재8개 bank는 각각 row_count=R을 쓴다.
sub route 이름은 `0x82f3cff`의 +0x70 읽기와 `0x82f3de2`의 문자열0x9ea3f9로 연결한다.
interleaving raw word는 `0x82f3d18`의 +0x78 읽기로 연결한다.
formatter `0x82f7f80..0x82f7ff0`은 byte0과 byte1 low2비트를 결합한다.
필드 이름은 rodata0x9ea913 `write_interleaving_flit_count`다.

## 3. DPE/TRF read 주소 필드 확정

ELF formatter는 `0x82f3670..0x82f3b86`, DPE 구조는 main+0x88이다.
`0x82f3755..0x82f377d`는 구조+0x68..0x6b 포인터를 출력 필드에 각각 연결한다.
필드 이름 문자열은 `0x9ea3bf..0x9ea3f9`다.

| main 오프셋 | 폭 | 필드 | 자체 값 |
|---|---|---|---|
| 0x88 | 4 | reg_indexer_base | 0 |
| 0x8c | 4 | acc_indexer_base | 0 |
| 0x90 | 1 | flits_per_input | 2 |
| 0x91 | 1 | feed_input_transpose | 0 |
| 0x92 | 1 | initial_shift_dim | 8 |
| 0x93 | 1 | shift_stride | 1 |
| 0x94 | 1 | pop_dim | K leaf 축1 |
| 0x95 | 1 | shift_dim | K leaf 축1 |
| 0x96 | 1 | channel_config | 0 |
| 0x97 | 1 | feed_data_type | 3 |
| 0xa0 | 8×2 | iter_seq_limits | [2,F,1,1,1,1,1,1] |
| 0xb0 | 8×4 | reg_indexer_strides | [0,16,0,0,0,0,0,0] |
| 0xd0 | 8×2 | acc_indexer_strides | [1,0,0,0,0,0,0,0] |
| 0xe0 | 4 | acc_info | 0x10000000 OR Time<<16 OR F |
| 0xeb | 1 | mac_rows | 순차 K leaf core1 |
| 0xf0 | 1 | reg_types | 3 |
| 0xf1 | 1 | reg_read_log_size | 4 |
| 0xf2 | 1 | reg_read_mode | 0 |
| 0xf3 | 1 | reg_read_cache_mode | 1 |

위 base·stride는 register/accumulator index 영역이다. SRAM fetch/commit byte stride와
각각 구분해 읽는다. register index 16의 BF16 byte 변위 환산은 연산 의미 연구에 둔다.
공식 first main SPM0xabb8 DPE `reg_indexer_strides`는 `[32,8,128,...]`다.
같은 main0xf0..f3 raw03030000은 BF16 type3, read_log3, read/cache raw0/0을 담는다.
main0xeb 이름은82f3731의DPE+63 포인터→82f3aa3..abd→rodata5d8a10 `mac_rows`로 확정한다.

캐시 설정의 symbolic enum parser는 `0x7b0c050..0x7b0c1b1`이다.
rodata0x9c38f7/0x9c390d/0x9c3923/0x9c3939 이름에
Normal=0, Bypass=1, Random=2, Auto=3의 ordinal을 저장한다.
각 저장값은 코드0x7b0c080/0x7b0c161/0x7b0c17d/0x7b0c199에서 직접 읽는다.
이 enum은 모델 컴파일 설정 자료형이며 main0xf3는 하드웨어 SFR byte다.
두 자료형의 숫자 연결은 lowering의 SFR 작성 지점으로 확정한다.

## 4. 자체 K 분할의 주소와 실행

소스: `contrib/polytime-fxb-compiler/src/native_matmul/device.rs`와 `native_matmul.rs`.
가중치는 SRAM slice offset0x10000, 결과는 offset0x20000, 입력은 offset0에 둔다.
컴파일 core는 runtime weight 포인터와 공개 read-only 포트 주소를 연결한다.
정적 weight는 stride>K에서 G16, N>K에서 G4,
K>N에서 G64, 정사각 행렬에서 G8을 선택한다. source-created weight는 G1이다.
N1은G1을우선선택하며모든K leaf는baseline MAC1·read/tree4·Time2를쓴다.
각leaf의64slice·Time2는128개의출력열을생성한다.
L=`ceil(K/G)`, A=G16/G4에서8·그외16, P=`16*ceil(L/A)`, F=`P/16`, B=`2P`다.
HBM weight panel은 `[128][G][P]` BF16이며실제rowstride는2GP B다.
PE packer는G16/G4의8개제품마다active8/zero8을넣고다른G는16개단위tail을채운다.
X/W의같은zero패킹은tree4의한root에서원형tree3의8제품을합하고한번FP32로반올림한다.
ELF7e10794..7e107ca→7e0f14b..15a는exp0제품의가수·지수를0으로억제한다.
정상finite제품E>=2와zeroE0에서최대E·i64합·8361d60 FP32RNE가같다.
PE의leaf loop g가DMA sourceW=panel+Bg、X=row+Bg、destination=partial+4096g를기록한다.
weight DMA `[1,64,2,F]`·source stride `[32,2GP,64*2GP,32]`가각leaf를배포한다.
input DMA는같은leaf를64slice의Time2에배치하며Main/TRF는기존G1이미지를생성한다.
TRF fetch limits `[8F]`·stride8、flits2F·words8F·MACrows1·rowcount2F를쓴다.
Main0xeb1、tree/read4、cache1、DPE[2,F]·cols2·limitF를기록한다.
현재 Main80=9·EXEC27이 각 K leaf의 FP32 결과를 직접 Commit한다.
Commit16/16은 `[2]`·stride32로각leaf를저장하며DMA가 `[G][128][32B]`로모은다.
G1 BF16출력은기존Commitconversion1을쓰고G>1은FP32부분합을유지한다.
group_sum의 VPU BinaryAddF32 순차 합산이 최종 BF16 또는 FP32 packet을 만든다.
staging은packed weight끝에64×G×32B+2048B를확보하고최종128packet을부분합앞에둔다.
PE는 각 cell의 첫 BF16 또는 FP32 scalar를 source Y행에 저장한다.
packed HBM weight panel은모든M행에유지하며각행의g순서로SRAMleaf를적재한다.
Main SFR LOAD는1320B, DPE EXEC mask는0x27이다.
이 형상은 자체 core 생성값이며 실제 token과 시간은 같은 VM 실행으로 기록한다.
공식 RF 배열과 단위 해석은 `TRF_DPE_ROWS.md`에 상세히 기록한다.

## 5. 원본 바이트 재현

```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=42385 count=192 status=none | xxd -g8
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=45713 count=352 status=none | xxd -g8
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=63856 count=352 status=none | xxd -g8
objdump -d --start-address=0x82f8180 --stop-address=0x82f8362 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f3670 --stop-address=0x82f3b86 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

## 6. 해석 과제와 적용 범위
