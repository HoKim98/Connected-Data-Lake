# RNGD TUC·DMA 명령 필드

2026-09-28, 공식 Qwen EDF의 PE 명령과 제출 시점의 기술자 바이트를 읽어 작성했다.
수치 관측과 비트 배치는 아래 원시 기록으로 재현한다. 연산 의미의 추정은 따로 표시한다.

## 재현 자료와 명령

```sh
cd /mnt/build/claude-npu
python3 root-trace/decode.py root-trace/pe/first128_pe0/commands.jsonl
python3 review-sfr-fields/others.py
python3 review-sfr-fields/op5.py
```

원시 기록은 `root-trace/pe/first128_pe0/commands.jsonl`,
`root-trace/{first1024,first2048,mid1024}/commands.jsonl`에 둔다.
EDF 추출·에뮬레이션 절차와 주소 공간은 `PE_EMULATION.md`를 따른다.
표의 `n`은 원시 기록의 명령 번호다. 모든 다중 바이트 필드는 little endian이다.
에뮬레이션의 입력 슬롯 주소·즉시 완료 설정은 주소 배치와 명령 발행 순서를 보여준다.
실제 입력 인덱스에 따른 결과는 NPU 실행 기록과 함께 다룬다.

## TUC 링과 피연산자

| 위치 | 형식 | 용도 |
|---|---|---|
| `0x0c000020` | u64 | 소비 head |
| `0x0c000028` | u64 | 발행 tail, 64칸 순환 |
| `0x0c000100+4*s` | u32 | 명령 칸, s=0..63 |
| `0x0c000200+8*r` | u64 | 피연산자 칸, r=0..63 |

공통 word: opcode=`word>>25`; 피연산자 번호는 bits24..19,18..13,12..7,6..1;
bit0은 명령별 옵션이다. EXEC/WAIT는 자체 즉시 필드를 쓴다.

| opcode | 필드 | 관측 |
|---|---|---|
| 1 IMM2SFR | operand0 번호 bits24..19, literal bits18..0 | n0: 주소 `0xff0030`, 폭1, 값1 |
| 2 SETSFR | operand0=값, operand1=`폭<<32\|SFR주소` | n16: 값`0x200`, 주소`0xff1908`, 폭4 |
| 4 LOADSFR | operand0 아래 표 | n6: 1320B를 `0xff1000`에 적재 |
| 16 EXEC | ctx bit24, main bits23..16, submask bits15..0 | n8: ctx0, main0, `0x2b` |
| 17 WAIT | ctx bit24, selector bits23..16, id bits15..0 | n37: selector1, tag1 |
| 18 INTERRUPT | opcode 자체 | n29,49,65 등의 완료 알림 |
| 22 DMA_W | 기술자 주소를 담은 피연산자 최대4개 | n34: embedding 조각4개 |

LOADSFR operand0=`(SFR주소<<32)\|(길이/8<<24)\|이미지주소`.
SFR주소는 상위 u32 전체다. 기존 target·offset 표기는 이 주소의 하위 두 바이트다.
n6의 `0x00ff1000a50077b0`는 주소`0xff1000`, 길이`0xa5*8=1320`, 이미지`0x77b0`이다.
n15의 `0x00ff18002c007df8`는 주소`0xff1800`, 길이352, 이미지`0x7df8`이다.
`0xff1000`과 `0xff1800`은 main0·main1이며 간격은 `0x800`이다.

WAIT selector0은 실행, selector1은 DMA 완료를 기다린다.
n34 DMA tag1 뒤 n37 WAIT(selector1,id1), n39 EXEC 순서가 직접 나타난다.
같은 링에 미소비 명령이 남으면 피연산자 값을 보존한다.
자체 작성기는 `src/isa.rs::submit_tuc_batch*`에서 각 값에 별도 칸을 배정한다.

## DMA_W 피연산자와 PE 창

| 비트 | 범위 | 자체 작성기·관측 |
|---|---|---|
| 39..0 | 기술자 주소 | 256B 정렬, PE 로컬 또는 전역 창 주소 |
| 44..40 | 완료 tag | n33 tag2, n34 tag1, n40 tag0 |
| 47 | 프로파일 enable | 자체 `DmaWideOperand`의 인코딩 |
| 63..48 | 프로파일 id | 자체 `DmaWideOperand`의 인코딩 |

`0xffffffff`는 빈 기술자 칸이다. n3은 유효 기술자1개와 빈 칸3개를 발행한다.
공식 프로그램의 PE 창 기준은
`((([0xfffe0]+0x80)<<3)+(PE번호&3))<<29`이며 `0xffed8`에 저장한다.
에뮬레이터는 기술자 주소에서 하위29비트를 꺼내 PE 로컬 이미지를 읽는다.
예: n33의 `0x200000ecc00`은 tag2·로컬`0xecc00`;
다음 `0x80000ecd00`은 tag0·전역 창 기준`0x8000000000`·로컬`0xecd00`이다.
프로파일 비트의 하드웨어 효과는 별도 실행 범위로 둔다.

## 256B DMA 기술자

| offset | 형식 | 내용 |
|---|---|---|
| `0x00` | u64 | metadata bits1:0: direct=0, source indirect=1, destination indirect=2 |
| `0x04` | u32 | metadata 상위 word, 관측0 |
| `0x08` | u16 | bits2:0=축 번호; bit8=목록 주소 형식1·직접 주소 형식0 |
| `0x0a` | u16 | `_reserved`, 관측0 |
| `0x0c` | u32 | `indirect_descriptor_access_count`, 아래 q 수식 |
| `0x10` | u64 | source base |
| `0x18` | u64 | destination base |
| `0x20` | u16[8] | source limits |
| `0x30` | i32[8] | source strides, 바이트 단위 |
| `0x50` | u16[8] | destination limits |
| `0x60` | i32[8] | destination strides, 바이트 단위 |
| `0x80` | i32[32] | 목록 형식의 인덱스 자료 주소; 직접 형식의 byte delta |

axis0의 stride는 한 조각의 바이트 폭이며 limit0=1로 관측한다.
나머지 축은 limit번 순회하며 해당 stride만큼 주소를 이동한다.
stride0 곱 나머지 source limits가 발행 바이트 수를 준다.
n40 norm DMA: 224×2×8×2=7168B; stride0=224이며 두 축의 stride0은 복제를 표현한다.
n74 Q weight DMA: 조각당401408B, 네 원본 base는 `0x7000` 간격이다.

## 간접 축·목록 형식·접근 횟수

원형 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
내장 선언 file offset`0x7a12bb..0x7a159f`의 `dma_desc_t`는 metadata의 opcode와
`indirect_access` bits2:0 dimension·bit8 entry type을 명시한다.
bit8=1은 tail 항목을 인덱스 목록 주소로 읽고, bit8=0은 tail 항목 자체를 주소 가산값으로 쓴다.
gather는 source의 축, scatter는 destination의 축을 선택한다.
따라서 `0x102`는 source 축2 목록, `0x101`은 opcode에 따라 source/destination 축1 목록,
`0x104`는 source 축4 목록이다. byte0의 opcode와 selector를 함께 해석한다.

원형 ELF의 직렬화 함수 VA`0x7770750`는 `TensorDmaDescriptor`를 다룬다.
VA`0x777098e`가 rodata`0x5dfac0`의 32자 이름 `indirect_descriptor_access_count`를 쓰며,
VA`0x7770a10`의 `mov eax,DWORD PTR [r14+0xc]`가 해당 u32를 읽는다.
선택축 d와 선택측 limits L을 사용하는 생성 함수는 VA`0x830ab60`이다.
목록 형식의 접근 횟수는 다음 식으로 직접 생성한다.

`q = ((L[d]+63)>>6) × L[d+1] × ... × L[7]`

즉 64개 인덱스 묶음의 수에 선택축 바깥 반복 수를 곱한다.
직접 주소 형식은 q=1을 저장한다. 목록 형식은 선택축 limit≤2048을 요구하며,
바깥 축 곱을 적용한 q는 `0x1000000` 미만이다.
VA`0x830ab8d..0x830abaa`는 metadata1의 source limits`+0x20`,
metadata2의 destination limits`+0x50`를 선택한다.
VA`0x830abbc..0x830abc2`는 63을 더한 뒤6비트 이동하고,
VA`0x830ac30..0x830ac45`는 바깥 limits를 곱한 뒤 descriptor`+0x0c`에 저장한다.

원형 `set_indirect_list_address` 문자열 file`0x78bf1c..0x78c09d`는
`tail[i]=i*64*sizeof(uint32_t)+shared->dma_indirect_indices`를 작성한다.
내장 shared 구조의 `dma_indirect_indices[2048]`는32×64개 u32 자료를 담는다.
공식 PE PC`0x1de4..0x1dfc`는 descriptor`+0x80+4*i`에 `0xfcd00+256*i`를32회 쓴다.
PC`0x1e00`의 `mov x1,#0x102`, `0x1e08`의 `movk x1,#2,lsl#32`,
`0x1e10`의 `str x1,[x0,#8]`은 `0x0000000200000102`를 그대로 저장한다.
마지막 embedding 기술자의 PC`0x1ed8..0x1ee4`는 selector를`0x101`로 바꾸고 q=2를 유지한다.

## embedding·RoPE·attention 관측

first128 n33은 512B 인덱스 자료를 PE 로컬`0xfcd00`으로 옮긴다.
n34는 이를 사용하는 embedding DMA 네 개를 함께 발행한다.
기술자0..2: header=`[1,0,0x102,2]`, source limits=`[1,2,128,1,1,1,1,1]`,
source strides=`[256,256,0,0,0,0,0,0]`.
기술자3: header=`[1,0,0x101,2]`, source limits=`[1,128,1,1,1,1,1,1]`,
source strides=`[256,0,0,0,0,0,0,0]`.
각 기술자 tail의 u32 32개는 정확히 `0xfcd00+256*i`, i=0..31이다.
source base는 embedding 시작에서0,512,1024,1536B만큼 이동한다.
destination의 `0x8000000` stride는 두 시간 그룹, `0x400000` stride는 32 SRAM 조각을 나눈다.
앞 세 DMA는 각65536B, 마지막은32768B로 총229376B=128×896×2B를 옮긴다.

| 기록·명령 | 선택측·축·limit | 바깥 limits 곱 | q | 직전 인덱스 적재/PE |
|---|---|---|---|---|
| first128 n34 앞3개 | source2,128 | 1 | 2 | n33:512B=128u32 |
| first128 n34 마지막 | source1,128 | 1 | 2 | 같은512B |
| first1024 n77 | source2,256 | 1 | 4 | n76:1024B=256u32 |
| first2048 n80 | source2,512 | 1 | 8 | n79:2048B=512u32 |
| first128 n120 RoPE | source2,32 | 1 | 1 | n119:128B=32u32 |
| first1024 n244 RoPE | source1,256 | 1 | 4 | n243:1024B |
| first2048 n240 RoPE | source1,512 | 1 | 8 | n239:2048B |
| attn1024 n82·96 scatter | destination1,256 | 1 | 4 | n81·95:1024B |
| datt n21·25 gather | source4,2 | 4 | 4 | n20·24:8B=2u32 |
| datt n23·27 gather | source4,2 | 2 | 2 | n22·26:8B=2u32 |

first1024/2048는 네 PE가 각각256/512개 인덱스를 가져오고 embedding 행 전체1792B를 읽는다.
first128는 같은128개 인덱스를 네 PE에 보내며 embedding 열을512·512·512·256B로 나눈다.
따라서 동일한 q 수식이 bucket별 PE 분할과 함께2·4·8을 생성한다.
attention의 8B 목록은 선택축2개를 바깥 축4/2회 재사용해서 q=4/2를 생성한다.
이 경우 q는 적재 바이트 수보다 목록 접근의 반복 구조를 표현한다.
해당 수식은 원형 ELF의 생성 동작이며, 목록의 실제 인덱스 값과 최종 HBM 주소는 NPU 기록으로 다룬다.

다음 명령은 원형 바이트·축 수식·공식 관측을 다시 읽는다.

```sh
cd /mnt/build/claude-npu
jq -r 'select(.n==34) | .desc[0]' root-trace/pe/first128_pe0/commands.jsonl | xxd -r -p | od -An -tx4 -N16
od -An -tx4 -j $((0x1de4)) -N60 own-diagnosis/dis/off_7482236e.bin
dd if=b7/llm_native.cpython-312-x86_64-linux-gnu.so bs=1 skip=$((0x7a12bb)) count=$((0x2e4)) status=none
objdump -d -Mintel --start-address=0x777098e --stop-address=0x7770a46 b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x830ab60 --stop-address=0x830ac50 b7/llm_native.cpython-312-x86_64-linux-gnu.so
jq -c '.recs[] | select(.kind=="DMA" and .desc[0].h[0]>0) | [.n,.desc[0].h,.desc[0].sl,.desc[0].dl]' segmentation/listing/first128.json segmentation/listing/first1024.json segmentation/listing/first2048.json segmentation/listing/dattn1024.json
```

## 자체 컴파일러 연결

`contrib/polytime-fxb-compiler/src/isa.rs`의 `TucCommand`, `DmaWideOperand`,
`DirectDmaDescriptor`가 공통 word·direct 기술자를 직접 작성한다.
`native_matmul.rs`는 task 전용 기술자에 실제 HBM 주소를 채운 뒤 명령을 발행한다.
SFR 본체 필드와 TRF 배열은 `SFR_FIELDS.md`, 드라이버 IPC는 `IPC_COMPLETION.md`를 따른다.
