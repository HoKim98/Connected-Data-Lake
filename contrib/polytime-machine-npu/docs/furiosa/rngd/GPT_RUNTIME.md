# GPT-OSS 공개 포트·PE 인자·PLDA 계약

2026-09-28 원형 FXB 메타데이터, PE AArch64, 설치 모델 소스와 자체 드라이버 소스에서 읽은 값이다.
원형 파일은 `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`이다.
해당 디렉터리의 `LICENSE`는 Apache-2.0이며 모델 구조·bucket 목록은 [GPT_OSS_120B_FXB.md](GPT_OSS_120B_FXB.md)에 있다.
설치 모델 소스 루트는 SSH `furiosa-npu-sandbox`의 `/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/models`이다.
아래 원형 드라이버 자료는 ABI 필드·주소·완료 조건을 기술한다. 자체 구현은 별도 Rust 소스를 따른다.

## 공개 포트

BF16=`Bfloat16`, I32=`RawInt32`, U8=`RawUint8`, F32=`Float32`; T=tokenwise bucket, N=sampler bucket이다.
공개 host placeholder를 `Copy` 노드로 장치 placeholder에 연결하면 아래 이름을 얻는다.
표의 번호는 0부터 시작하며 공개 배열과 `task_data.inputs`의 I/O block 번호가 같은 순서다.

| first 입력 | 이름 | dtype·논리 형상 |
|---|---|---|
| 0 | embedding_table | BF16[201088,2880] |
| 1 | input_ids | I32[T] |
| 2,3 | attn_q_proj_weight, attn_q_proj_bias | BF16[4096,2880], BF16[4096] |
| 4,5 | attn_k_proj_weight, attn_k_proj_bias | BF16[512,2880], BF16[512] |
| 6,7 | attn_v_proj_weight, attn_v_proj_bias | BF16[512,2880], BF16[512] |
| 8 | rope_table | BF16[131072,32,2,2] |
| 9 | position_ids | I32[T] |
| 10 | kv_scatter_index | I32[1,T] |
| 11,12 | k_cache, v_cache | mutable BF16[8192,1,8,64] |
| 13 | input_norm_weight | BF16[2880] |

first 출력 0=`query_flat` BF16[T,4096], 1=`hidden_states` BF16[T,2880]이다.

| mid 입력 | 이름 | dtype·논리 형상 |
|---|---|---|
| 0,1 | weighted_v, hidden_states | BF16[T,4096], BF16[T,2880] |
| 2,3 | attn_o_proj_weight, attn_o_proj_bias | BF16[2880,4096], BF16[2880] |
| 4 | post_attention_norm_weight | BF16[2880] |
| 5,6 | router_weight, router_bias | BF16[128,2880], BF16[128] |
| 7,8,9 | mlp_up_weight, mlp_up_scale, mlp_up_bias | U8[128,2880,90,16], U8[128,2880,90], BF16[128,2880] |
| 10,11,12 | mlp_gate_weight, mlp_gate_scale, mlp_gate_bias | up과 같은 형상 |
| 13,14,15 | mlp_down_weight, mlp_down_scale, mlp_down_bias | up과 같은 논리 형상 |
| 16…27 | Q/K/V weight·bias, rope, position, scatter, K/V cache, input norm | first 2…13과 같은 dtype·형상 |

mid 출력 0=`query_flat` BF16[T,4096], 1=`hidden_states_out_1` BF16[T,2880]이다.
last 입력 0…15는 mid 0…15와 같다. 16=`final_norm_weight` BF16[2880], 17=`lm_head_weight` BF16[201088,2880]이다.
last 출력 하나의 장치 이름은 빈 문자열이고 dtype·논리 형상은 BF16[T,201088]이다. source 공개 이름은 ordinal 0으로 연결한다.

| attention 입력 | 이름 | dtype·논리 형상 |
|---|---|---|
| 0 | query | BF16[B·q,4096] |
| 1 | kv_gather_index | I32[B,G] |
| 2,3 | k_cache, v_cache | BF16[8192,1,8,64] |
| 4 | attention_mask | Bool[B,q,M] |
| 5 | sinks | BF16[64] |

attention 출력=`output` BF16[B·q,4096]. full은 G=M=A, q=A−K이다.
sliding decode는 G=M=128; sliding prefill·chunked는 G=min(A,q+128), M=min(A,256)이다.
KV 쓰기는 tokenwise의 scatter와 mutable 입력이 수행하며 attention은 gather로 읽는다.

| sampler 입력 | 이름 | dtype·논리 형상 |
|---|---|---|
| 0 | logits | BF16[4096,201088] |
| 1 | logit_indices | I32[N] |
| 2 | noise | F32[N] |
| 3 | penalty | BF16[N,201088] |
| 4 | structured_mask | Bool[N,201088] |
| 5 | apply_min_length | I32[N] |
| 6 | temperature | F32[N] |
| 7 | top_k | I32[N] |
| 8,9 | top_p, min_p | F32[N] |

sampler 출력 0=`result` I32[N], 1=`log_probs` F32[N,201088]. logits의 4096행은 모든 N에서 같다.

## Copy 물리 형상과 mutable alias

원형은 TP32/PP1, `binary_shape=[4,2,1,image_stride]`이다. 칩·클러스터별 PE 이미지 8개와 Copy 배열을 유지한다.
T128에서 first의 query는 칩당 [128,1024] 262144B, hidden은 [32,2880] 184320B이다.
hidden은 T≤16에서 네 칩 복제, T≥32에서 T축 네 등분이다. KV cache는 칩당 [8192,1,2,64] 2097152B이다.

| MoE 공개 입력 | 칩당 장치 axes 크기 | 칩당 byte |
|---|---|---|
| up/gate weight | [128,96,768,16] | 150994944 |
| up/gate scale | [128,96,768] | 9437184 |
| up/gate bias | [128,768] | 196608 |
| down weight | [128,24,3072,16] | 150994944 |
| down scale | [128,3072,24] | 9437184 |
| down bias | [128,3072] | 786432 |

공개 weight의 마지막 16B는 MXFP4 값 32개를 포장한다. 논리 90블록은 H2880/32에서 나온다.
장치 Copy는 96블록/3072 패딩과 expert·K·출력축 재배열을 지정한다. `srcs_and_dsts`의 byte stride와 base를 함께 사용한다.
up/gate는 출력축을 칩 4개로 나누고 down은 K 블록축을 나눈다. scale의 down 배열 축도 weight와 개별 Copy를 따른다.
LM head는 칩당 [51200,2880], T128 logits는 [128,51200] 13107200B이다.
sampler4 penalty/structured mask/log_probs는 칩당 vocab204800, 각각 409600/204800/819200B이다.

first T128: 공개 KV 11/12의 장치 tensor75/76을 `copies={75:814,76:815}`로 갱신한다.
mid T128: 공개 KV 25/26의 tensor205/206을 `copies={205:2556,206:2557}`로 갱신한다.
갱신 placeholder와 task output binding은 같은 원래 I/O range를 사용한다. 공개 출력 수는 first·mid 모두 2다.
자체 `target_contract.rs::read_edf`는 공개·장치 tensor ID, Copy, physical axes, updated tensor ID와 전체 placeholder를 유지한다.

## PE 인자와 프레임

원형 sampled 역할은 모두 DRAM stack 2개다. X0는 u64 인자 표이며 slot0=weight block, slot1=reserved, slot2/3=stack0/1이다.
I/O block i는 slot4+i, byte offset32+8i다. 출력도 입력 뒤 I/O block 번호를 사용한다.
`task_data.io_block_map`의 offset과 `size_in_bytes`, 스택의 tensor→offset map이 해당 base에 더해진다.
칩별 weight offset은 `weight_block.host_shape` [chip4,inner]와 `dram_shape`에서 읽는다.

| T128 또는 지정 bucket | stack0/stack1 byte | SRAM stack byte | 입력/공개 출력 |
|---|---|---|---|
| first tw128 | 458752/737280 | 47284224 | 14/2 |
| mid moe tw128 | 16154624/737280 | 39944192 | 28/2 |
| last moe tw128 | 15732736/737280 | 39944192 | 18/1 |
| full b1 a128 kv0 | 4608/0 | 526592 | 6/1 |
| sampler4 | 2052096/409600 | 13231104 | 10/2 |

기계 주소는 EDF `binaries`의 chip0_cluster0 시작을 PC0으로 둔다.
first tw128의 PC0 분기는 0x5b74로 가며 0x5b90에서 X0를 X20에 보관한다.
PC0x6b64는 [X20+120] K cache, 0x68ec는 +128 V cache, 0x7000은 +144 query 출력, 0x61cc는 +152 hidden 출력이다.
full b1 a128 kv0의 entry=0xdb4, 0xdcc에서 X0→X19이다.
PC0x1144/0x109c/0x18d0/0x229c/0x1448/0x173c는 각각 [X19+32/40/48/56/64/72] query/gather/K/V/mask/sinks를 읽는다.
PC0xe98는 [X19+0] weight, 0x1288은 [X19+16] stack0을 읽는다.
mid tw128 entry=0x1b5a4, X19 인자 보관=0x1b5b4; sampler4 entry=0xa054, X20 인자 보관=0xa06c이다.
first image stride/actual은 69888/69640B, full image는 47872/47640B다. EDF bytes arena 시작은 파일 byte60이다.

## 설치 모델의 수식 설정

`architecture/gpt_oss.py:91…109`는 MoE top4→softmax, `swiglu_oai`, `early_gating=False`, renormalize를 설정한다.
`gpt_oss.py:333…346,465`의 RMSNorm은 eps1e-5와 `scale_in_fp32=True`를 사용한다.
Attention은 head64, scale1/8, NeoX RoPE split, head별 sinks64를 사용한다. layer0 sliding부터 full과 교대한다.
`core/layers/moe/load_utils.py:208…250`은 checkpoint gate_up의 dim1 even→gate/w1, odd→up/w2로 분리한다.
blocks·scales·bias가 같은 even/odd 규약을 따른다. down은 w3로 연결한다. EDF 공개 배열은 up7…9 뒤 gate10…12 순서다.

## PLDA 사용자 ABI와 완료

원형 드라이버 source 루트는 SSH `furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1`이다.
`include/npu_pdma_uapi.h`의 packed 크기: ioctl descriptor24B(srcu64,dstu64,sizeu32,flagsu32), scatter entry24B(srcu64,dstu64,lenu64).
scatter command header16B=(countu64,desc_addru64); DMABUF header16B=(fdi32,countu32,desc_addru64)이다.
ioctl 'N' 번호2/3=H2D/D2H, 번호4=PE firmware 복사; 'R' 번호1은 unsigned long 0/1 ATS 설정이다.
local uring opcode0/1/2=D2H/H2D/local copy, opcode3/4=DMABUF D2H/H2D; remote opcode0=local→peer다.
원형 `src/npu_pdma_uring_cmd.c:623…682`, `npu_pdma_remote.c:498…531`은 성공 CQE0과 음수 errno를 반환한다.
동기 readv/writev·ioctl DMA는 완료 byte 수를 반환한다. 원형 ioctl `npu_pdma_ioctl.c:32…65`가 src/dst/size를 그대로 전달한다.

자체 소스 루트 A=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module`이다.
`A/node.rs:706…759` local readv/writev는 ki_pos의 HBM 주소0xc000000000에 PF reservation0x10000000을 더한다.
`A/node.rs:762…819` remote iov_base는 peer DMA IOVA이며 ki_pos는 local HBM이다. remote IOVA는 그대로 사용한다.
`A/node.rs:1119…1210`는 uring scatter 주소를 해석하고 같은 local HBM 변환을 수행한다.
`A/node.rs:1379…1395`는 ATS 0/1, `A/transfer.rs:1061…1135`는 방향별 TLP parameter bits18:16=5를 연결한다.
PLDA BAR0 base0x40000000, channel c의 register block=base+0x400+0x40c; CONTROL+0x1c, STATUS+0x20이다.
start는 source/destination parameters→source/destination 주소 halves→length→CONTROL 순서다. CONTROL 게시 뒤 같은 register를 읽는다.
`A/transfer.rs:291…321` 성공 조건은 STATUS 정상 end와 CONTROL.START(bit0)=0의 결합이다.
`guest/src/transfer.rs::settle:1160`은 STATUS end(bit0 또는 bit2)에서 submitted 수를 반환한다. STATUS error는 음수 errno로 전달한다.
원형 `npu_pdma_pci.c:768…807`은 host end/error status 처리 결과에서 완료한다.
기존 `tools/official-2026.3.1-plda-vm.patch`는 host end 뒤 CONTROL.START 해제를 추가로 기다린다.
자체 Bridge의 START 해제 조건은 현재 Rust 경로에 들어 있다. GPT 동일 VM 배포는 공식 모델·FXB·venv를 유지하고 커널 모듈을 교체한다.
원형 드라이버 기준 수집은 배포 커널에 맞춰 원형 소스 모듈을 준비하고 같은 VM runner·모델·클라이언트 설정을 사용한다.

## 원형 읽기 재현

프로젝트 루트에서 기존 메타데이터 reader로 공개 port·Copy·task_data를 읽는다.
`python3 examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb --entry edfs/first_tokenwise_tw128.edf --depth 7`
동일 명령의 entry를 `edfs/mid_tokenwise_moe_tw128.edf`, `edfs/last_tokenwise_moe_with_lm_head_tw128.edf`, `edfs/full_attention_b1_a128_kv0.edf`, `edfs/random_sample_sampler4.edf`로 바꾼다.
EDF는 u64 little-endian payload 길이8B 다음 CBOR `Edf`다. `Npu.task_binaries_map.binaries` arena의 chip0 이미지 폭은 `binary_shape[-1]`이다.
첫 u32 B 명령의 `(word & 0x03ffffff)*4`가 entry PC다. 이 이미지의 위 PC 구간을 `aarch64-linux-gnu-objdump -D -b binary -m aarch64`로 읽는다.
설치 소스 읽기: `ssh furiosa-npu-sandbox 'sed -n "768,807p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'`.
현재 구현 읽기: `sed -n '291,321p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/transfer.rs`.

## 자체 source word ABI와 객체 연결

현재 Rust source는 `examples/ai-inference/gpt-oss-120b/serving/src/model.rs`, marker 호출은 같은 디렉터리 `lib.rs::invoke`에 있다.
다섯 source entry는 모두 `*const u64 words` 하나를 받으며 caller가 포인터·scratch·차원·FP32 상수를 표에 넣는다.
`/mnt/build/polytime-goal2-gpt/gpt-source.poly`의 marked records는 attention3057, first3058, last3059, mid3060, sampler3061이다.
실제 `/mnt/build/polytime-goal2-gpt/compiled-gpt.fxb`의 `extras.polytime_pe_object_link`는 아래 연결을 기록한다.

| source entry | stage 수 | 공개 입력/출력 | source words |
|---|---|---|---|
| gpt_first_tokenwise | 13 | 14/2 | 23 |
| gpt_mid_tokenwise_moe | 13 | 28/2 | 44 |
| gpt_last_tokenwise_moe | 13 | 18/1 | 33 |
| gpt_attention | 322 | 6/1 | 15 |
| gpt_random_sample | 11 | 10/2 | 17 |

source word 표와 원형 PE의 Weight/reserved/stacks/I/O 표는 각자의 호출 계약이다.
`pe_object.rs::lower:121…171`은 marked callable·공개 port ordinal·source word 사용·checkpoint shape를 연결한다.
`PeObject::ports:66…99`는 dtype·논리 shape·mutable 조건과 ordinal을 읽고 `link:28…62`가 원형 nodes·private task data·Copy·aliases를 사용한다.
compiled manifest는 format2, TP32/PP1, 원형 model 필드와 역할별13/13/13/161/161/11 bucket을 유지한다.
plain source sampler `model.rs:330`은 temperature0에서 strict-greater winner를 I32 output10에 저장한다.
b7 공통 frontend CPU 경로는 ELF0x2aae9de→0x278e880 BF16 view, 0x2aaea7b→0x2c37c90이다.
해당 sampler는 temperature<1e-5에서0x2cefa70→0x26f1840→0x2f99070 argmax를 선택한다. 요청별 행은 [SAMPLING_RUNTIME.md](SAMPLING_RUNTIME.md)를 따른다.
GPT 전용 active dispatch의 읽기 지점은 source-location RO0x58ec39와 gpt_oss.rs line368의 RELATIVE0xa55b430→xref0x2891ffd다.

## PLDA 시작 상태와 host event의 시간 순서

원형 probe `npu_pdma_pci.c:220…234`→`npu_dma_default_setting:185…204`는 ch0…3 AXI→PCI, ch4…7 PCI→AXI parameter를 쓴다.
`npu_setup_irqs:877…916`는 IMASK_HOST의 DMA end/error mask를0으로 둔다. event 소비는 `npu_dma_process_status:711…765`의 ISTATUS_HOST W1C다.
원형 worker `npu_pdma.c:423→371→359`는 start→poll→stop이다. stop은 CONTROL.START 자동 해제를 먼저 읽는다.
`npu_pdma_pci.c:398…412`는 STATUS1/START1을 software START0으로 종료한다. STATUS0/START1은 뒤의 busy-clear·false 경로를 따른다.
`npu_pdma.c:359…360`은 stop false를 요청 errno−EIO로 바꾼다. 자체 wait는 channel STATUS end와 START0을 함께 소비한다.
현재 팀의 원형6.8/b7 배포 관측은 첫311MB 전송의 BufferInUse와 ch4/5 STATUS0, CONTROL0x30023a9(START1), 별도 host end event다.
이 channel 값의 자체 `settle` 결과는0이며 host event는 별도의 latched end/error 상태다. 해당 조합에서 완료 선택 시점이 두 경로로 나뉜다.
BufferInUse는 b7 Rust error enum의 RO0x5e3797 등에 있는 host 상태 이름이다. hardware 진행도는 channel STATUS·CONTROL·processed byte 관측으로 기록한다.
CONTROL 각 비트·channel STATUS·HOST W1C·probe/transfer 경계는 [PDMA_FIELDS.md](PDMA_FIELDS.md)에 있다.
재현 source 읽기: `ssh furiosa-npu-sandbox 'sed -n "185,234p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'`.
