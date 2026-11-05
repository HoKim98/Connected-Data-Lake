# GPT-OSS stage, 공개 포트와 resident 메모리

공급 FXB의 role·bucket·파일 크기는 [GPT FXB](GPT_OSS_120B_FXB.md), 공개 port의 checkpoint byte 경계는 [GPT checkpoint](GPT_CHECKPOINT.md)에 있다.

## Role별 인자와 계산 경계

| Role                   | 공개 입력/출력 | source word | 계산 결과                                   |
| ---------------------- | -------------: | ----------: | ------------------------------------------- |
| first tokenwise        | 14/2           | 23 u64      | Query BF16[T,4096], hidden BF16[T,2880]     |
| middle MoE tokenwise   | 28/2           | 43 u64      | Query BF16[T,4096], hidden BF16[T,2880]     |
| last MoE tokenwise     | 18/1           | 33 u64      | logits BF16[T,201088]                       |
| full/sliding attention | 6/1            | 17 u64      | attended BF16[B*q,4096]                     |
| RC0 sampler            | 10/2           | role별      | IDs I32[N], log probabilities F32[N,201088] |

Segmented text window(`WINDOW_LIMIT` 640 KiB)는 LM head `Gemm` step의 622080 byte block을 담는다. 그래서 `GptOssForCausalLM::forward`와 그 위 step의 decode bucket은 window 판정 대신 bucket 규칙(token마다 달라지는 value word)으로 첫 trace 뒤 CPU 본문에 남고, 그 안의 model 호출과 LM head 호출이 각자의 stage를 받는다. 이 구성에서 GPT gateway의 준비는 2020 s다.

First stage는 embedding BF16[201088,2880], IDs I32[T], Q/K/V weight·bias, RoPE BF16[131072,32,2,2], positions I32[T], scatter I32[1,T], mutable K/V BF16[8192,1,8,64], gamma BF16[2880]을 읽는다. Q/K/V weight는 [4096,2880], [512,2880], [512,2880]이다. Middle stage는 attended BF16[T,4096]과 hidden, O weight·bias, postnorm gamma, router weight BF16[128,2880]·bias, MoE up/gate/down triplet 및 이웃 layer의 Q/K/V·RoPE·cache를 읽는다. Last stage는 O/MoE 입력과 final gamma BF16[2880], LM head BF16[201088,2880]을 읽는다. Q/K/V projection은 cache row를 scatter index로 갱신한다.

Attention은 Query BF16[B*q,4096], gather I32[B,G], mutable K/V, Bool mask [B,q,M], sinks BF16[64]을 읽는다. Full은 `G=M=A, q=A−K`, sliding decode는 `G=M=128`, sliding prefill/chunk는 `G=min(A,q+128), M=min(A,256)`이다. Source `Decode::run`은 IDs·position·scatter·causal mask를 active row와 cache position에서 만든다. 마지막 출력의 마지막 유효 row가 `Decode.logits`에 들어간다. Harmony mask와 BF16 선택은 [GPT Harmony](GPT_HARMONY_SAMPLING.md)에 연결된다.

원형 first 공개 K/V tensor 75/76은 device 814/815, middle 205/206은 2556/2557과 mutable Copy alias를 이룬다. 각 쌍은 같은 I/O block byte range를 공유한다. 칩당 장치 cache 형상은 BF16[8192,1,2,64], Rust source의 row는 8*64*2=1024B다. Source logical row 0은 physical row 1에 놓고, index 변환은 active 값에 1을 더하고 sentinel −1을 physical 0으로 매핑한다. First/middle/attention의 index input ordinal은 10/24/1, cache ordinal은 11·12/25·26/2·3이다. 이 배열 변환은 `offload.rs`의 공개 포트 결선에 들어간다.

## MXFP4 Copy와 물리 여백

Middle의 논리 packed up/gate weight는 U8[128,2880,90,16], scale은 U8[128,2880,90], bias는 BF16[128,2880]이다. 16B block에는 MXFP4 값 32개가 들어간다. 칩별 up/gate destination은 weight [128,96,768,16], scale [128,96,768], bias [128,768]이고, down destination은 weight [128,24,3072,16], scale [128,3072,24], bias [128,3072]이다. 아래 byte stride는 EDF Copy의 `srcs_and_dsts[chip]`에 기록된다.

| Operand        | host source axes `(size,stride B)`  | device axes `(size,stride B)`       | device bytes |
| -------------- | ----------------------------------- | ----------------------------------- | -----------: |
| up/gate packed | [128,4147200], [768,1440], [1440,1] | [128,1179648], [768,1536], [1440,1] | 150994944    |
| up/gate scale  | [128,259200], [768,90], [90,1]      | [128,73728], [768,96], [90,1]       | 9437184      |
| down packed    | [128,4147200], [2880,1440], [384,1] | [128,1179648], [2880,384], [384,1]  | 150994944    |
| down scale     | [128,259200], [2880,90], [24,1]     | [128,73728], [2880,24], [24,1]      | 9437184      |

Up/gate 장치 row는 Copy source 밖에 packed 96B와 scale 6B를 예약한다. `resident.rs::device_padding`은 목적지 조각 사이의 byte gap을 계산하고 `execute_inner`는 bounded HBM 복사로 0을 쓴다. `InputPort.identity`는 읽기 전용 weight allocation을 초기화된 gap과 함께 재사용한다.

## PE X0 표와 상주 할당

PE X0의 u64 slot 0은 EDF weight block, slot 1은 예약, slot 2/3은 두 DRAM stack이다. `task_data.io_block_map`의 I/O block `i`는 slot `4+i`, byte offset `32+8*i`에 들어간다. `task_data.inputs/outputs`는 tensor ID·block index·offset·byte 수를 제공한다. Stage PE array의 `binary_shape=[4,2,1,image_stride]`는 4칩×2클러스터의 image 간격을 나타내고 `binary_info.actual_binary_size`는 복사할 instruction 길이를 제공한다. 예시 EDF의 PE byte 배열은 EDF byte 60에 놓인다. First PE entry는 PC `0x5b74`에서 X0을 X20에 저장하고 `[X20+120/+128/+144/+152]`로 K, V, Query, hidden에 접근한다. Attention entry `0xdb4`는 `[X19+32/40/48/56/64/72]`로 Query, gather, K, V, mask, sinks에 접근한다. Middle entry는 `0x1b5a4`, sampler N4 entry는 `0xa054`이다.

| EDF 객체                  | private/shared DRAM stack B | SRAM stack B | 최대 image / 4KiB 할당 B |
| ------------------------- | --------------------------: | -----------: | -----------------------: |
| first tokenwise T128      | 458752 / 737280             | 47284224     | source EDF `binary_info` |
| middle MoE T128           | 16154624 / 737280           | 39944192     | source EDF `binary_info` |
| last MoE T128             | 15732736 / 737280           | 39944192     | source EDF `binary_info` |
| full attention B1 A128 K0 | 4608 / 0                    | 526592       | 50880 / 53248            |
| random sampler N4         | 2052096 / 409600            | 13231104     | source EDF `binary_info` |

공급 FXB `6317c7f93b`의 EDF 297개에서 stack ordinal 0의 최대 private block은 323485696B, ordinal 1의 최대 shared block은 3686400B다. `ResidentProgram::load`는 ordinal·memory kind별 최대 byte 수를 칩당 한 번 할당하고 4MiB zero source를 `copy_hbm_many`에 연결한다. `execute_inner`는 공개 Copy 조각, mutable alias와 `InputPort.identity`를 장치 주소에 결선한다. `download_result_spans`는 출력 Copy 좌표를 host byte span에 결선한다.

`pe_bootstrap.rs`의 image cache는 `[0x100000,0x200000)`과 `[0x300000,0x380000)`이고 4096B 올림 image를 배치한다. `STATE+0xd0`은 할당 cursor, `STATE+0xd8`은 cache 선택값, `CACHED_TASKS+4*task`는 task별 SPM entry다. Cache page 속성은 `0x407`이다. 공급 FXB `6317c7f93b` EDF의 image 최대 span/할당 byte 쌍은 first T4 71904/73728, mid T4 220144/221184, last T4 209840/212992, first T256 73968/77824, mid T256 391040/393216, last T256 379776/380928, full attention B1 A128 K0 50880/53248이다. [PE 상주 메모리](PE_LIVE_STATE.md)가 이 cache의 page·slot 주소를 정의한다.

## YaRN RoPE 계수

공급 `config.json`의 theta는 `150000`, head dimension은 `64`, YaRN factor는 `32`, 원 context는 `4096`, beta fast/slow는 `32/1`, truncate는 false다. `rotary_table`은 position(최대 131072)마다 pair 32개 × 2×2 coefficient를 BF16으로 보관한다. `bits`는 FP32 coefficient를 nearest-even BF16으로 바꾼다.

```text
c(r)=64*ln(4096/(r*2*pi))/(2*ln(150000))
low=max(c(32),0); high=min(c(1),63); low==high이면 high+=0.001
base(j)=150000^(2*j/64)
ramp(j)=clamp((j-low)/(high-low),0,1); mask(j)=1-ramp(j)
freq(j)=(1/(32*base(j)))*(1-mask(j))+(1/base(j))*mask(j)
magnitude=1+0.1*ln(32)
angle=position*freq(j)
matrix=BF16_RNE([cos(angle),−sin(angle),sin(angle),cos(angle)]*magnitude)
```

Position 0의 대각 coefficient는 BF16 `0x3fac`다. First/middle tokenwise stage는 이 table을 일반 source pointer 인수로 읽는다. `rotary_table`이 계수 생성식의 소스 위치다.

## Host logits와 D2H buffer 소유

공식 SDK3와 b7의 installed `llm_native.so`는 shared allocation의 signed i32 `[shared+0x10]`으로 CPU/IO lease를 구분한다. CPU access는 state≤0에서 CAS(state−1), IO access는 state≥0에서 CAS(state+1)을 쓴다. SDK3 CPU/IO gate ELF VA는 `0x7e253b0/0x7e25450`, b7 gate는 `0x84cbb80/0x84cba30`이다. IO guard는 shared pointer를 첫 u64에 보관하고 `lock dec DWORD PTR [shared+0x10]`으로 lease, 별도 `lock dec QWORD PTR [arc]`으로 allocation owner를 해제한다.

| b7 ELF 경로                                  | 객체·동작                                      |
| -------------------------------------------- | ---------------------------------------------- |
| `0x84f0159→0x8514460→0x85144e6→0x84d0cd0`    | D2H batch와 device element 생성                |
| `0x8508ca1→0x85256d0`, `0x85259fd→0x84cc070` | scatter descriptor와 IO guard 획득             |
| `0x84f0258→0x84ee1b0`                        | 수락된 batch의 enqueue                         |
| `0x8514507→0x8514546→0x84d8600`              | batch error 경로의 descriptor release          |
| `0x84fc2f0/0x84fc3e0`                        | closure/future release, future state `+0x1a18` |

Collected batch의 element는 최대 4개 × `0x498`B이고 count는 `+0x1260`에 있다. Element의 group은 최대 2개 × `0x248`B, group의 descriptor는 최대 4개 × `0x90`B다. Guard vector는 capacity `+0`, pointer `+8`, length `+0x10`을 갖는다. Descriptor는 offset·length·scatter 배열도 소유한다. b7 frontend `0x278e880→GOT 0xa8dbdf8→0x84cbcd0→0x84cbb80`은 BF16 logits host view를 가져오고, `0x2aaea7b→0x2c37c90`은 선택된 유효 마지막 row를 읽는다. Temperature-zero branch `0x2c37da3→0x2cefa70→0x26f1840→0x2f99070`은 CPU greedy token을 산출한다. 이 row·rank 규칙은 [NATIVE_SAMPLER.md](NATIVE_SAMPLER.md)에 있다.

SDK3 ELF `0x7e0c250`과 b7 ELF `0x851acd0`은 `io_uring_params.flags=2`(`IORING_SETUP_SQPOLL`)를 사용해 syscall 425를 호출한다. Flag write는 각각 `0x7e0c288/0x851ad0a`이며 queue entry 수는 builder `+0x80`에 놓인다. IO lease의 수명은 DMA descriptor·future의 host target 소유 구간과 같다. `contrib/polytime-machine-npu/src/runtime/resident.rs::download_result_spans`는 공개 출력의 host byte span을 선택한다.
