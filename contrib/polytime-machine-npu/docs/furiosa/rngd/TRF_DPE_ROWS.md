# TRF·DPE 다중행 배치

자료는 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`의 EDF bytes다.
first128 member는 `7482236ed330efa3c9df12377cc7f3a5.edf`, last128은 `3aa4aab44071be8cb22388260eee3ea3.edf`다.
각 PE 배열 시작은1753B/1364B다. SFR 필드 폭은 `SFR_FIELDS.md`에 둔다.
이 문서는 원본 수치, 배열 해석, 자체 생성 배치를 각각 구분한다.

## 공식 TRF 조각과 DPE 이미지

first SPM0x9eb8의 sub write word는 `0x0010010380000020`이다.
write_mac_rows=8, write_row_count=56, write_mode=0, row_interleaving=0이다.
SPM0x9ef8은 sub0x40 network 조각이며 sub0x78=0, topology=`0208040601000000`이다.
SPM0x9f38은 sub0 fetch 조각, base0x5600/limits[2,4,7,8]/strides[8,1024,16,128]이다.
first DPE main SPM0xabb8의 main0xf0..f3는 `03030000`, reg strides `[32,8,128,...]`, acc strides `[4,1,...]`다.
last main SPM0x117c0와0xc480은 같은 배열 시작1364B에 해당 SPM 변위를 더해 읽는다.
SPM0xc480의 main0xf0..f3=`03040001`, main0xe8..eb=`00040408`, TPE=0이다.
공식 배치도 read_log4와 raw0xeb8을 함께 쓴다. read_log4 해석은 이 배치를 함께 따른다.

last SPM0xee30/0xe608의 sub write word는 각각 `0x0010010700000020`/`0x0010010700000021`이다.
둘 다 mac_rows=8, row_count=112이고 write_mode는 각각0/1이다.
SPM0xe5c8은 network 조각이며 topology=`0908040601000000`, sub0x78=0이다.
SPM0xe588/0xee70 fetch base는0x8000/0x8800이다. 같은112row format을 여러 main이 재사용한다.
last head main0x117c0의 main0xf0..f3는 `03030000`이다. 다음 context의 read mode 전환은 PE SETSFR로 잇는다.
reg strides는 `[16,8,256,64,0,0,0,0]`, iter limits는 `[4,2,7,4,32,1,1,1]`이다.
acc strides의 앞 두 값은 `[2,1]`이다. 마지막 축32의 reg stride는0이다.

## RF 인덱스의 단위: 배열 크기에 기초한 해석

last head main0x117c0의 read 주소는 `16*i0 + 8*i1 + 256*i2 + 64*i3 + lane`이다.
`i0<4, i1<2, i2<7, i3<4, lane<8`; read_log_size=3으로 lane 폭8을 쓴다.
다섯 인덱스가 RF 인덱스0..1791을 한 번씩 덮는다.
BF16 element 단위로 읽으면 `1792*2B*8 MAC banks=28672B`다.
같은 TRF의 저장 크기는 `112 rows*8 MAC banks*32B=28672B`다.
두 크기를 연결하면 reg stride16은 BF16 element16, 즉32B 변위다.
이 단위 연결은 실제 limits·stride·datatype·write 크기에서 도출한 해석이다.

last head main0x117c0 commit은 입력8B/출력8B, limits `[16,32,1,...]`, strides `[256,8,0,...]`다.
SRAM slice당16 tokens×128 channels×2B=4096B를 쓴다.
다음16 tokens의 조밀한 출력은 이4096B span과 runtime commit base 이동을 연결한다.
TPE main0xf8 raw `0804080200000000`은 cols8, rows4, out_rows8, data_type2, width_shift0이다.
TPE formatter는 ELF `0x82f2a40..0x82f2b2e`, 이름은 rodata `0x9ea169..0x9ea1ae`다.

main0xe0 acc_info의 bit0..15는 acc_limit, bit16..21은 acc_cols다.
bit24는 acc_reset, bit28은 acc_major다. 나머지 자리는 각각 별도 영역이다.
ELF formatter `0x82f72d0..0x82f73ca`가 이 네 필드를 출력한다.
코드0x82f732c는 byte2&0x3f, 0x82f7365는 byte3&1,
0x82f738b는 `(byte3>>4)&1`을 직접 계산한다.
자체 `0x10020000 OR F`는 limitF, cols2, reset0, major1이다.
M개 MAC bank는 각각 두 Time group accumulator를 같은 형식으로 쓴다.

## 자체 M행의 생성 배치

K는 입력 BF16 열 수, P=`16*ceil(K/16)`, F=`P/16`, B=`2*P` 바이트다.
물리 SRAM slice는64개, Time groups는2개다. 가중치 panel은128개 출력 열을 담는다.
입력 DMA 목적은 SRAM slice마다 `[M][2 groups][P bf16]` 배열이다.
행 r, group g, packet k, word w의 SRAM 주소는
`r*(2*B) + g*B + k*32 + w*8`; `w<4, k<F, g<2, r<M`이다.
TRF fetch limits `[4,M,F,2,1,1,1,1]`, strides `[8,2*B,32,B,0,0,0,0]`를 쓴다.
이 생성 배치는32B flit 안16 BF16 유지와 M개 MAC bank 순환을 가정한다.
TRF row_count는2*F, write_mac_rows=M, flit_count=2*F*M, words_per_packet=8*F*M이다.
bank별 저장 크기는2*F*32B이고 전체 저장 크기는2*F*M*32B다.
공식 mac_rows8과 row_count112의32B bank 구조를 기준으로 이 순서를 구성했다.

DPE main0xeb raw=M, iter limits `[2,F,1,...]`, reg strides `[0,16,0,...]`를 쓴다.
ELF formatter82f3731은DPE+63 포인터를 만들고82f3aa3..abd가이름을 출력한다.
rodata5d8a10의8B `mac_rows`가main0xeb의이름과 MAC 수를 직접 연결한다.
자체 구성은 각 MAC bank가 한 입력행과 같은 weight flit을 읽는 배치를 가정한다.
공식 mac_rows8×read lane8은64 BF16 slots이고, 자체 M4×read lane16도64 slots다.
K4864의 M3은48 slots를 쓴다. 이 slot 비교는 필드 수치에서 도출한 배치 해석이다.
commit은 group별32B cell을 유지하며, cell 앞 M개 FP32 또는 BF16을 입력행 결과로 해석한다.
출력 DMA는 slice64×group2×32B=4096B를 HBM으로 옮긴다.
PE는 cell의 `r*4` FP32 또는 `r*2` BF16 위치를 Y의 해당 행·출력 열에 쓴다.
출력 packet의 cell stride32와 group stride2048을 유지한다.

## 원본 수치 재현

```sh
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=42385 count=192 status=none | xxd -g8
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 3aa4aab44071be8cb22388260eee3ea3.edf | dd bs=1 skip=72980 count=352 status=none | xxd -g8
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 3aa4aab44071be8cb22388260eee3ea3.edf | dd bs=1 skip=60124 count=144 status=none | xxd -g8
objdump -d --start-address=0x82f2a40 --stop-address=0x82f2b2f /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

자체 구현 파일은 `native_matmul/device.rs`와 `native_matmul.rs`다.
실측 항목: 실제 token, 같은 VM 요청 시간, BF16/F32 결과와 tail 행 처리.

## K 누적의 물리 분할

원형 DPE formatter `0x82f3701..0x82f374d`는 main+0xe4의 acc_init_value와
main+0xe8 operation, +0xe9 depth, +0xea types, +0xeb mac_rows,
+0xec fp_ieee_nan_multiplication, +0xed fxp_shift_rounding_mode를 연결한다.
원형 BF16 read3/tree depth3은8개 곱의 tree와 temporal accumulator를 연결한다.
자체 M1의 read4/tree depth4는16개 곱의 tree를 쓴다. 두 tree 깊이는 실제 작성값이다.

| 원형 main SPM | fetch limits의 활성 축 | DPE iter 활성 축 | tree/read log | acc_limit | VRU group raw |
|---|---|---|---|---|---|
| first0xabb8 QKV | [1,4,7,14] | [4,4,7,14] | 3/3 | 7 | 4 |
| mid0xbc70 O | [1,2,7,8,14] | [2,7,4,2,14] | 4/4 | 7 | 3 |
| mid0xef00 UP | [1,4,28,19] | [4,2,7,4,19] | 3/3 | 28 | 2 |
| mid0x114a8 down | [1,2,5,4,4,2,28] | [2,5,4,4,2,28] | 4/4 | 5 | 6 |

VRU group은 main+0x165, acc_limit은 main+0xe0 low16이다.
QKV의 reg strides [32,8,128,0]와 acc strides [4,1,0,0]는
4×4개의 서로 다른 accumulator와7회 temporal 누적을 함께 표현한다.
first weight fetch strides [16,112,16,448]는112B=56BF16 구간을 분리한다.
이 배열의4축을 K224로 읽는 중간 해석은 token/output 축과 GAT group을 함께 연결한다.

group raw의 log2 연결은 QKV56×16, O112×8, UP224×4,
down80×64의 물리 K 범위를 만든다. down의 logical4864와5120 물리 범위 차이는256개 padding 원소다.
ELF3af05cb는 flattened contraction_size에tzcnt를 수행하고3af05d1은main165에 결과를 쓴다.
3af0189는routing_mask를main164에 쓴다. raw4/3/2/6은contraction16/8/4/64다.
소프트웨어 GAT6c0cc4d..6c0cf78은첫 partial을copy하고ascending index로addss/store한다.
앞선 자체 M1 경로의K896은 read16×56을 한 slice의 accumulator로 보낸다.
따라서 같은 BF16 입력과 FP32 출력에서도 tree 깊이·부분합 길이·GAT 합산 경계가 달라진다.
새 tiler의 입력은 공개 포트 physical shape와 dtype, resident panel 크기, SRAM/TRF 용량이다.
128개 출력 panel은 leader slice×Time group×outer output 축으로 유지한다.

원형 수치는 EDF payload 시작1753/2672B에 표의 SPM 변위를 더해 직접 읽는다.
예: first QKV DPE는 `dd skip=45849 count=112`, mid UP DPE는 `dd skip=63992 count=112`다.
ELF field 이름은 rodata `0x9ea360..0x9ea3bf`, formatter는 `0x82f3670..0x82f3b85`다.

## 일반 K 분할 core

`native_matmul.rs`는 공개 read-only 포트의 base·extent와 source W포인터를 연결한다.
정적 weight의 stride>K, N>K, K>N, square 조건은각각G16/G4/G64/G8을 고른다.
N1과동적attention weight는G1을선택하며모든leaf는baseline read4를쓴다.
A=G16/G4에서8·그외16, leaf=`16*ceil(ceil(K/G)/A)`, Time2·64slice를쓴다.
HBM `[128][G][leaf]` BF16panel이128N출력과각K부분합을유지한다.
각g는기존MAC1vector configuration으로leaf를순차실행한다.
Kgroup의8제품은active8/zero8로패킹하고다른G는16제품블록과tail을쓴다.
현재DPE[2,F]·pop_dim/shift_dim1·tree/read4·cache1은기존G1배치다.
pop getter79b1750/shift79b1600→writer3aff770/77f가main94/95를쓴다.
Main1320B·Main80=9·EXEC27이 FP32 leaf를 직접 Commit한다.
DMA는 group별128개의32B cell을 `[G][128][32B]`로 옮긴다.
VPU BinaryAddF32 합산은 group0을 먼저 넣고 group1..G−1의 FP32를 순서대로 더한다.
최종 Commit이 BF16/F32 결과를128packet으로 만들어 기존 source Y 저장 경로에 잇는다.
weight scratch는 `weight_bytes+64*G*32+2048`를확보하고부분합출력은4096G B다.
tree4는G16/G4에서8active+8zero제품을합하고다른G는16제품을합한뒤g순서로FP32를더한다.
ELF7e10794..ca/7e0f14b..15a의exp0억제와8361d60RNE가8제품root의수치경계를유지한다.
leaf sourceW/X는2leaf*g, weight rowstride는2Gleaf, 출력은4096g로이동한다.
각M행의순차leaf뒤BinaryAddfold는별도staging을사용하여packed weight를유지한다.

## GAT 인덱스와 직접 부분합 경로

앞선GAT 실행은同VM HTTP500·60.028941s·IPC deadline ids77..112를 기록했다.
원형 VRU mode0은 index_limits/strides를 쓰며 lowered_limit/stride는0이다.
firstABB8은 limits[4,4,56],strides[4,1,0]으로ID0..15를 만든다.
midEF00은[4,4,38]/[0,1,0]으로ID0..3, BC70은[2,8,28]/[0,1,0]으로ID0..7을 만든다.
down114A8은[2,8,4,56]/[8,1,16,0]으로ID0..63을 만든다.
원형 식은 `VRU index_count=acc_cols*product(DPE iterations)/acc_limit`다.
ABB8은4×224=896, EF00은4×152=608, O는2×224=448, down은2×1792=3584다.
자체 `[Time,F,outer]`·colsTime·limitF는Time²×outer개의VRU index를 요구한다.
앞선Time×outer 설정과의 비는read3에서4, read4에서2다.
logical M1의 padded lane과 VRU index cadence는 이 원형 크기 관계에서 계속 풀어낸다.
직접 부분합 Commit과 VPU temporal 합산은 MAC leaf와 FP32 증가 순서의 경계를 유지한다.
원형 좌표는first1753+ABB8+160,mid2672+EF00/BC70/114A8+160을 ZIP bytes에서 읽는다.
ELF3af019f→GOTa8e6bd8→792bf00은 VRU index producer와 연결된다.

## MAC8 직접 출력의 연구 배치

2026-09-28 17:58UTC K분할 core는 동일 입력8행과 원형 main0xeb8을 함께 생성한다.
Time=`32>>read_log`, wordB=`2^(read_log+1)`, R=`Time*F*wordB/32`다.
TRF fetch `[4,8,R]`·strides `[8,0,32]`가 입력의 각32B flit을8회 읽는다.
G16/K896은 원래 입력 SRAM448B에서3584B를 읽고8banks×14rows×32B를 쓴다.
network Direct raw0, flit_count8R, words_per_packet32R, mac_rows8·row_countR이다.
원형 writer 식3afff40..85의 `rf_size/(mac_rows*32)`와 이 byte 합이 맞는다.
Main Time4×fetch16B 또는 Time2×fetch32B는 flits_per_input2×32B와 맞는다.
pop_dim/shift_dim1은 Time축 순환 뒤 K leaf tick에서 새 입력64B를 선택하는 해석이다.
원형 mainABB8+90..97=`0200080102020003`, 현재값은`0200080101010003`다.
MAC calculator7e0fa1b..20의 root 수는32>>depth, root당8/16 BF16 product다.
8행은 root마다32B FP32를 만든다는 생성 배치 해석이며Commit32/32·BF16conversion1은후보다.
앞선 Commit `[Time,outer]`·strides `[32,32Time]`는D/L=Time×outer개32B packet후보를생성했다.
G1/read4의 실동작 baseline은DPE[2,F]·C2·LF·Commit[2]로D/L2 packet을 생성한다.
DMA source byteoffset=`4MiB*(g+G*l)+32*t+32Time*o`에서 root t·MAC행0을 고른다.
HBM destination=`4096g+32*(l+leader*t+leader*Time*o)`가 `[G][128][32B]`를 유지한다.
앞선 MAC1 directpartial+VPU의 같은 VM 실행은 HTTP500·60.039866s를 기록했다.
MAC8 core release build는6.53s·exit0이며 실제 token과 요청 시간은 동일 VM 실행에 기록한다.
MAC weight 입력64B는 fetch fastTime축의서로다른N행16/32B 조각을 순서대로 담는다.
7e0fa93..9a는root j의product시작을j<<depth로 계산하므로root j가weight Time j를 읽는다.
softwarecaller6c666d4→6a96100→7e0e690→7e10090과root배열copy6c666eb..717이 순서를 유지한다.
root copy6c666eb/717의byte수는root_count×4다. VRU I=C×D/L과32B Commit packet의단위를분리한다.
앞선MAC8 extraC Commit同VM HTTP50060.035263s 후Time×outer와DMA Outer32Time을생성한다.
RNGD YAML RO9ed698/1105B는mac_width64B,mac_height8,fp_acc_width32를저장한다.
같은payload의fetch_network_width32·gat_data_width8·accumulator_size4는각경로폭을분리한다.
DpeArgs formatter5bfd140의mac_rows포인터+38,mac_height+60,acc_limit+30은software인수다.
GAT index I와Commit32B의연결은bank/root묶음·feed재사용을포함하며Time×outer는현재생성후보다.
그후보release7.12s exit0·同VM HTTP50060.040151s를기록하고현재core는순차G1leaf를쓴다.
