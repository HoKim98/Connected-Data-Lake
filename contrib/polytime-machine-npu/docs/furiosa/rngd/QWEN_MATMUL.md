# Qwen 행 묶음·projection 출력 배치

2026-09-28. 공식 EDF의 AArch64 명령 발행과 SFR·DMA 원시 바이트를 함께 읽었다.
관측은 주소·폭·바이트·반복 횟수를 확정한다. 해석은 배열 단위와 연산 축을 설명한다.
자체 구현은 portable source와 자체 명령 작성기를 따른다.

## 1. 재현 자료

모델 경로는 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct`다.
공식 `binary_bundle.zip`의 T128 EDF stem은 first `7482236e`, mid `b0377e65`, last `3aa4aab4`다.
전체 이름과 EDF CBOR 위치는 `QWEN2_5_0_5B_FXB.md`, `FXB_FORMAT.md`를 따른다.
EDF의8B 길이 header 뒤 CBOR `Edf.nodes[].Npu.task_binaries_map.binaries`가 PE byte arena를 담는다.
first/mid/last EDF 안 PE 시작·길이는 각각1753/51712,2672/87040,1364/75264B다.
아래 SPM 변위는 이 PE byte arena의 시작을 기준으로 읽는다. 명령 번호는 연산 연결을 표시하는 표기다.
직접 좌표는 first TRF0x9e38→Qmain0xabb8, TRF0xb360→Kmain0xb420,
mid TRF0xf3e8→MLPmain0xf4e8, last headmain0x117c0/0x11d28, downmain0x10b90다.
실행 시간은 지정한 NPU VM의 HTTP 결과로 별도 산출한다.

```sh
QWEN_ZIP=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip
unzip -p "$QWEN_ZIP" 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 of=/tmp/qwen-first.pe status=none
unzip -p "$QWEN_ZIP" b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=2672 count=87040 of=/tmp/qwen-mid.pe status=none
unzip -p "$QWEN_ZIP" 3aa4aab44071be8cb22388260eee3ea3.edf | dd bs=1 skip=1364 count=75264 of=/tmp/qwen-last.pe status=none
aarch64-linux-gnu-objdump -D -b binary -m aarch64 /tmp/qwen-last.pe
objdump -d --start-address=0x82f2a40 --stop-address=0x82f2b2e /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

## 2. 공통 배열과 자체 기준

X는 `[M,K]`, W는 `[N,K]`, Y는 `[M,N]`의 row-major BF16 배열이다.
main·TRF 기준 주소와 필드 폭은 `SFR_FIELDS.md`, 기술자 배열은 `TUC_DMA.md`를 따른다.
자체 `NativeGroupedBf16Gemv`의 기본N128과64slices에 `Tile`이K-leafgroups `[16,4,64,8,1]`을 결합한다.
현재M1에동일입력8MACbank를복제하며 group별Kleaf를독립패딩한다. read_log3/4에따라Time4/2, F=`Kleaf/(1<<read_log)`다.
mainDPE limits=`[Time,F,outer]`, regstride=`[0,1<<read_log,0]`, acc_cols=Time,acc_limit=F다.
mainfetch는resident weightpanel을읽고각input행의TRF/DPE EXEC를발행한다. VRU관계는 `QWEN_GAT_FIELDS.md`를따른다.
group별출력은FP32첫값을갖는32Bcell128개4096B다. `group_sum`이group축ascending FP32fold뒤출력dtype로저장한다.
`submit_input`은inputDMA·TRF EXEC0x141·DPE EXEC0x27·partialoutputDMA와완료알림을제출한다. MAC8후보는TRF `[4,8,R]`/strides`[8,0,32]`와DPE mac_rows8을함께쓴다.
`publish_tile`은DMA/main/TRF형상을게시한다. 원형M8과자체M4 MACbank지식은 `TRF_DPE_ROWS.md`를따른다.

## 3. 공식 TRF 입력과 DPE 반복 축

다음 표의 배열은 사용 축만 적었다. 남은 limits는1, strides는0이다.

| 연결 | TRF fetch limits / byte strides | flits / wpp | write word0x80 | DPE limits / reg strides |
|---|---|---|---|---|
| first104→172 Q | `[2,4,7,8]` / `[8,1024,16,128]` | 448 / 8 | `0x0010010380000020` | `[4,4,7,14]` / `[32,8,128,0]` |
| first190→213 K | `[14,8]` / `[8,128]` | 128 / 14 | `0x0010010100000020` | `[4,56]` / `[64,1]` |
| mid239→242 MLP | `[2,2,7,8]` / `[8,1024,16,128]` | 896 / 4 | `0x0010010700000021` | `[4,2,7,4,19]` / `[16,8,256,64,0]` |
| last337→351 head | 同上 | 896 / 4 | `0x0010010700000020` | `[4,2,7,4,32]` / `[16,8,256,64,0]` |
| last347→358 head | 同上, fetch base+0x800 | 896 / 4 | `0x0010010700000021` | 同上 |
| last265→272 down | `[4,2,5,8,8]` / `[8,10240,32,1280,160]` | 640 / 4 | `0x0010010500000021` | `[2,5,16,8,7]` / `[16,32,0,160,0]` |

write word의 `mac_rows=(word>>2)&15`, `row_count=(word>>28)&4095`다.
위 mac_rows는 모두8이고 row_count는 순서대로56,16,112,112,112,80이다.
sub0x78은 모두0이다. first104가 적재한 register RF는 first172까지 잔류한다.
중간 first169의 `submask0x241`은 vector RF를 적재하고, 다음 register RF 적재는190이다.
TRF network raw0x48은 first104 `0208040601000000`, last337/347 `0908040601000000`이다.
last265는 `0008000001000000`다. network topology와 축이 입력 모으기·재배치를 함께 지정한다.

first172의 DPE0x90..97=`0200080102020003`, acc strides=`[4,1]`, acc_info=`0x10040007`다.
last351/358도 같은 feed bytes를 쓰며 acc strides=`[2,1]`, acc_info=`0x1004001c`다.
first172의 main0xf0..f3=`03030000`; last351=`03030000`, last358=`03030100`이다.
따라서 reg_types3, read_log_size3, read_mode0/1, cache_mode0을 관측한다.
자체 단일행 값은 `03040001`이다. 캐시 열거 값은 `SFR_FIELDS.md`의 ELF 분해를 따른다.

## 4. register index 단위의 배열 해석

first172에서 index=`32*i0+8*i1+128*i2`, limits=`[4,4,7]`이고 read 길이는8 BF16다.
세 index와 lane0..7은0..895를 정확히 한 번 덮는다.
BF16 element 단위 해석에서 bank당896값, MAC bank8개는14336B다.
TRF104 `row_count56*mac_rows8*32B`도14336B다.
last351에서 index=`16*i0+8*i1+256*i2+64*i3`, limits=`[4,2,7,4]`다.
index와 lane0..7은0..1791을 정확히 한 번 덮는다.
BF16 단위 해석에서 bank당1792값, bank8개는28672B다.
TRF337 `row_count112*mac_rows8*32B`도28672B다.
관측 확정은 위 index, read 길이, TRF 크기다. BF16 element 단위는 두 배열의 일치에서 얻은 해석이다.
한 행을 단순히 M배 복제하는 구성과 공식의 MAC bank8개·index 다축 구성은 별도 배치다.
공식 bank·slice 간 input token 연결은 network topology와 RF read_mode를 함께 해석한다.

## 5. LM head 가중치 스트리밍

last128은 head 가중치 panel19개, DPE EXEC38개, 두 입력 half의 TRF EXEC2개를 발행한다.
한 panel은 출력8192채널의 dense W를 담는다. K896에서19개 panel은155648 physical rows다.
logical N151936의 마지막 panel은4480채널을 출력한다. publiclast128출력은Host id56,Bfloat16[128,151936]이다. `od -Ax -tx1 -j80250 -N240 /mnt/build/polytime-goal2-qwen/target-contracts/last128.edf`의CBOR sizes와dtype를읽는다.
가중치 DMA76개 기술자의 합은278921216B다. logical checkpoint는272269312B다.
초기 DMA241은 W+0xfc00000, 이후292·361·384 등이 다음 panel을 미리 적재한다.
한 panel의 기술자 p=0..3은 W base에서 p*0x380000 간격으로 시작한다.
기술자 하나의 source limits=`[1,2,32,224,1,...]`, strides=`[256,1835008,57344,256,0,...]`다.
이는 PE별2048개의896열 행, 총3670016B를 정확히 나눈다.
destination strides=`[256,0x8000000,0x400000,256,0,...]`는 시간 그룹·SRAM slice·256B 조각을 나눈다.
일반 W 주소식은 `panel_base+p*2048*K*2+group*1024*K*2+slice*32*K*2+fragment*256`이다.
입력 byte stream의 Kpad와 tail은 source 배열 extents에서 산출한다.

main336의 FC는 fetch `[14,128]` strides`[32,448]`를
commit `[14,4,32]` strides`[32,14336,448]`로 재배치한다.
network raw=`060800020e000000`, route8이다. 이후 DPE는 재배치된 S0x30000을 읽는다.
head 계산의 입력 두 half는 RF에 상주하고, panel이 바뀌는 동안 같은 TRF를 재사용한다.
main0/main1과 SRAM0x0·0x10000·0x18000·0x20000·0x40000을 번갈아 쓰며 다음 가중치를 미리 읽는다.

## 6. 조밀한 projection 출력 패킷

last351의 route15와 submask0x3f는 Fetch·DPE·Vector·Transpose·Commit을 함께 실행한다.
main TPE0xf8..ff=`0804080200000000`이다.
ELF formatter0x82f2a40의 pointer+0..4는 아래 u8 필드다.

| main offset | 필드 | 값 |
|---|---|---|
| 0xf8 | fetch_in_cols | 8 |
| 0xf9 | fetch_in_rows | 4 |
| 0xfa | fetch_out_rows | 8 |
| 0xfb | data_type | 2 |
| 0xfc | fetch_in_width_shift | 0 |

필드 문자열은 ELF rodata0x9ea169..0x9ea1af에 있다. TPE는 source 산술 결과를 packet 배열로 재배치한다.
last351 commit width8/8B, limits=`[16,32,1,...]`, strides=`[256,8,0,...]`다.
last358은 같은 구조에서 commit base를0x3e000→0x3f000으로4096B 옮긴다.
각 EXEC의 slice span4096B는 BF16 값2048개다. 두 EXEC의 합은 slice span8192B다.
아래 output DMA가 이 배열을 토큰128행의 dense Y로 직접 보낸다.

last468의 source limits=`[1,2,32,32,1,...]`, strides=`[256,0x8000000,0x400000,256,0,...]`다.
destination limits=`[1,2,4,8,32,1,...]`, strides=`[256,2048,9723904,256,303872,0,...]`다.
9723904=`32*151936*2`, 303872=`151936*2`; 행·채널 축이 public Y의 row-major stride와 맞는다.
기술자 p=0..3의 destination base는 Y+0x44000+p*4096B다.
source fragment q=0..31, time g=0..1, slice s=0..31의 dense 주소는
`base+g*2048+floor(s/8)*32*N*2+(s%8)*256+q*N*2`다.
256B 조각은 contiguous BF16 output channel128개다.
두 commit half의 q0..15·16..31과 slice 상위2비트가 전체 token128행을 덮는다.
하위 slice3비트·time·PE·fragment 내부 channel이8192개의 output channel을 나눈다.
각 EXEC의 token 범위는 64행이며 두 EXEC의 결과가 같은 panel의128행 출력으로 합쳐진다.
75개 output 기술자의 합은38895616B=`128*151936*2`다.
마지막 DMA592는 기술자2개524288B씩과98304B짜리 기술자 하나로4480채널 tail을 쓴다.

## 7. 현재 자체 경로의 비용과 다음 작성 규칙

N151936은 자체 panel1187개다. 현재 M1 구성의 M128 완료 수는1187*(1+128)=153123이다.
DPE·TRF는 각각151936 EXEC다. 동일 trailing 입력행을 묶은 M49에서는 완료59350, 각각58163 EXEC다.
M49 head output DMA는238235648B, 조밀한 결과는14889728B다. packet 배율은16이다.
M128 packet은622329856B, 조밀한 결과38895616B의16배다. BF16 값2B가32B cell을 쓴다.
`native_matmul.rs`의 unpack loop는7444864개의 결과를 PE Half load·store로 옮긴다.
source의남은79행복사는24005888B를publiclogits배열에쓴다. 원형29ef100→278ef60은request실제행을분할하고26e93e1..940a가2B행Tactual−1을선택한다. 273daf0의BF16store→samplingview→u16orderkeyargmax이며EDF출력dtype는BF16이다.
공식과 자체의 resident weight 재사용은 공통이고, input bank 배치·실행 수·출력 배열이 처리량을 가른다.
자체 컴파일러의 다음 core는 넓은 N panel, RF reuse의 DPE M/N/K index, TPE dense packing, direct Y DMA다.
각 축은 source의 M/N/K와 dtype에서 산출하고, public 포트와 invocation ABI는 `QWEN_CALL_ABI.md`를 따른다.
가중치 panel을 고정한 동안 입력행 묶음을 진행하며 DMA producer와 EXEC/WAIT dependency를 함께 만든다.
Q/K/V source는 normalized 행을 먼저 만들고 세 ordinary matrix call 뒤 RoPE·cache writes를 진행한다.
explicit bias는 FP32 dot 종료 뒤 더하고 BF16로 한 번 반올림한다.
affine weight의 H열 BF16 bias는 FP32 dot 종료 뒤 더한다. source는 K와 input/weight row stride를 독립 차원으로 받는다.

## 8. source 행수와 실행 시간의 읽는 법

`last_tokenwise`는 weighted_v·hidden의 trailing bit-identical pair를 한 행만 계산하고 결과를 복사한다.
48개의 활성행과80개의 같은 padding행은 computed_tokens49를 만든다.
`DescriptorLowering`은 source root 전체를 AArch64로 내리고 scalar matrix 함수만 자료 흐름으로 치환한다.
`native_matmul.rs`는 `arguments.rows`의 runtime register 값을 읽는다. computed_tokens가 그 인자에 연결된다.
포트 extents128은 loader allocation 크기이며 source matrix의 runtime M과 함께 존재한다.
VM의 행별 DMA 묶음은79.472089s·token8420(`Here`), 앞선 실행은81.195755s다.
M4 MAC bank 생성 실행은74.643320s·token0(`!`)를 기록했다.
2026-09-28 동일b7·동일VM의 원형 artifact 두 실행은 token16(`1`)이며 본체 비교의 기준값이다.
두 결과의 차이가 MAC bank·TRF·commit row ordinal 연결 연구의 출발점이다.
위 DMA·명령 수는 소스와 공식 명령 발행에서 얻은 수치이며 구간별 latency는 VM의 실제 실행으로 산출한다.

## 9. 넓은 N panel과 누산 필드

acc_info의 packed 분해는 ELF formatter `0x82f72d0..0x82f73ca`에서 직접 읽는다.
bit0..15는 acc_limit, bit16..21은 acc_cols, bit24는 acc_reset, bit28은 acc_major다.
각 getter는 u16 load, byte2&0x3f, byte3&1, `(byte3>>4)&1`을 쓴다.
자체 `0x10020000 OR F`는 limitF·cols2·reset0·major1이다.
공식 last351/358의 `0x1004001c`는 limit28·cols4·reset0·major1이다.
공식 reg stride0의 마지막 output 축32는 같은 TRF 주소를 weight마다 다시 읽는다.
공식 cache_mode0과 자체 cache_mode1은 `SFR_FIELDS.md`의 Normal·Bypass 값이다.
공식 outer output 축과 RF reuse를 넓은 panel 생성의 기준으로 삼는다.

현재128채널=`64 slices*2 groups`;8192채널은 같은 slice수에서128개의 weight rows per slice다.
K896의 W span은 slice당`128*896*2=229376B`다.
weight base0x10000이면 끝은0x48000이다. output base0x50000은 이 span 뒤에 놓인다.
물리 slice512KiB=`16*32768B`에서 input·weight·output의 lifetimes를 배치한다.
TRF row_count12bit·acc_cols6bit는 각각4095·63까지 담는다. N8192는 resident RF를 outer N축에서 재사용한다.
ELF rodata0x9ed698 renegade YAML의 SRAM524288B/physical_pages16, virtual span4194304B/pages128은 모두32768B/page다.
UParg64 DMA의 SPMaab0 source limits[1,2,32,133],strides[256,0x10a000,0x8500,256]는 slice당34048B를 S0에 싣는다.
mid PE30cc가 mainab10을 FF1000에 LOAD하고3414 EXEC20000023을 발행한다. FC fetch[14,76]/[32,448]→commit[14,4,19]/[32,8512,448],base10000이다.
main fetch10000은 virtual page2이고 PE3010의 table[2]=82가 physical10010000을 가리킨다. EF00/F4E8 DPE가 같은34048B의 UP panel을 읽는다.
Gatearg112 DMA는 S20000을 쓴다. PE4d84..4dd4가 같은FC main을 bank1에 싣고 fetch20000→commit10000, EXEC20010023을 발행한다.
UP→Gate의 packed panel 교체는 같은 S10000을 재사용한다. 위 page·DMA·FC 순서는 primary byte 주소로 재현한다.

```sh
objdump -d --start-address=0x82f72d0 --stop-address=0x82f73cb /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

## 10. 물리 stride와 bias 경계

`matmul_strided_f32(X,W,Y,M,N,K,input_stride,weight_stride)`의 여덟 인자는 일반 BF16 행렬 의미를 쓴다.
source QKV는 K896, input/weight stride1024를 전달하고 FP32 dot 뒤 W[channel*1024+896]의 BF16 bias를 FP32로 더한다.
`native_codegen/matmul.rs`는143개 typed instruction·분기·frame slots를 연결하고 stride를 Some(parameter6/7)로 생성한다.
`native_matmul.rs`는 원본 row 주소에 stride*2B를 쓰고 앞 K요소를 SRAM의 조밀한 row로 옮긴다.
first word27/mid word35의 FP32 projection4*T*max(Q,KV)B를 Q/K/V가 차례로 재사용한다.
RMS Poly8406779B의 `Xmov(width);Xshr64UU6(aux4)`는16연속부분의길이를파생한다. H896은BF16square_sum56×16→각FP32sum/H+eps/16→Sum16→sqrt/reciprocal→FP32scale/gamma→BF16다.
O/down은FP32dot+BF16residual→BF16다. activated앞2TI는UPBF16또는SiLUBF16,뒤4Tmax(I,H)는FP32projection이다.
원형 mid main0xbc70/0x114a8의 VRD0x10005·RFAdd0xf0000000010002·commit1,width32/16B가 이 경계를 담는다.
EF00/F4E8 UP→BF16; FB50/10078 DPE·FPU6·Mul0→AA00BF16;105a0 FMA3 MulF→BF16다. 현재qwen-final-bf16-whole-dpe.poly8403353B/build15.83s는wholeDPE RMS·SiLUBF16×UPBF16을쓴다. RF factor 연결은 `QWEN_MLP_FIELDS.md`를 따른다.
SigmoidIR6→family14/3ac7520→83081c0→RO9eb2f8[5]=FPU6다. source39step203B는FP32sigmoid→gate곱→BF16다. RoPEc188/c448는두항합→commit1,width32/16이다. last117c0/11d28의LMhead는cast16→commit0,width8/8로publicBF16[T,151936]를쓴다.
