# Replay stage

exact-bucket stage는 그 call의 operator row 재생이다(`trace.rs` `ReplayEvent`, `lower/rngd/replay.rs`). 재생 stage는 static TUC command schedule 하나로 compile된다([LOWER_RNGD.md](LOWER_RNGD.md)).

## Trace 단계

- stepping walk: row 출력은 미지 byte, loop nest는 index map으로 대신한다. 제어·주소가 row 출력을 읽으면 deriving walk로 넘어간다.
- deriving walk: row는 자기 body로 출력을 계산하고 그 byte를 row-written으로 표시한다. code가 row-written 정수 `x`(4·8 byte, 그 place는 argument word 또는 allocation)를 읽으면 그 값은 형식 `add + scale·x`(`Derived::Linear`)를 갖고, 비교는 `x`의 구간 `low..=high` 또는 그 바깥(`Derived::Truth`)이 된다. Add·Sub·Mul·Shl·Shr·Neg·확장·32 bit 이상 truncation·Madd·Select가 형식을 잇고, 매 연산은 traced 값에서 같은 bit를 낸다.
- 제어(문장 predicate, loop 계속·exit, Select 조건)가 형식을 읽으면 traced 쪽이 `x`의 구간이 된다: 정수마다 `ReplayEvent::Guard {source, low, high, except}` 하나에 모인다. allocation 크기, copy·fill byte 수, 비주소 descriptor word, stage가 보는 곳에 저장된 값, nest의 trip·index map은 traced 값 하나로 고정된다(`pin`).
- argument buffer의 host byte에서 call 자신의 code가 읽는 정수(1·2·4·8 byte, argument structure field 밖; 층의 `bool` flag 같은 1 byte 정수 포함)도 deriving walk에서 형식 `x`를 갖는다(source는 그 argument word): 제어는 guard가 되고, 같은 폭 그대로 저장된 정수는 읽은 곳에서의 byte `Convert` row가 되며 저장된 byte는 row-written이 된다(`unchanged`). 이 저장 규칙은 row-written 정수에도 같다. stepping walk가 그런 읽기를 만나면 deriving walk가 이어 돈다(`host_read`).
- 선택·나눗셈(`chosen`): row-written 정수와 아는 값의 Min·Max는 traced 쪽 형식이고 그 쪽을 고르는 비교가 `x`를 좁힌다. 나누는 수가 scale(몫은 addend도)을 나누는 Div·Rem은 일차식·상수이고 unsigned 연산·나머지는 피제수 ≥ 0이 `x`를 좁힌다. 아는 값과의 unsigned 곱 상위 word(`MulHiU64`, overflow 검사)는 `x`가 곱이 64 bit에 드는 구간 밖에 놓일 때 참인 `Truth`다.
- 고정 operand: 두 정수의 Add·Sub·Mul·비교에서 host 정수는 row-written 정수 옆에서 traced 값에 고정되고, 고정 정수만 읽는 operand는 traced 상수가 되어 다른 쪽이 일차식·구간을 지킨다; 상수 0과의 And는 0이다.
- 형식 밖 연산의 결과가 형식 있는 operand 모두 한 정수 `x`만 읽으면 `Derived::Bound {source}`다: 제어·고정은 `x`를 traced 값에 고정(pin)한다.
- 형식 있는 operand가 여러 정수(8개까지)를 읽으면 `Derived::Bounds`다(두 extent의 곱, 그 signed overflow 검사 `MulHiS64`): 제어·고정은 정수마다 traced 값에 고정한다.
- 구간 판정끼리의 bit 결합은 진리값 `Derived::Ranges {parts}`(판정 `(x, low, high)` `RANGE_PARTS` 8개까지, 정수가 서로 달라도 된다)이다: Or는 모든 값에서, And·Xor는 양쪽 traced 값이 0·1일 때 성립하고, Eq·Ne 0과 Xor 1은 같은 판정을 읽는다. 진리값은 판정마다 traced 참·거짓이 서면 traced 값을 가지므로 제어·고정은 판정마다 traced 쪽 구간을 guard로 남긴다(분기 하나로 합친 `x ≠ 0 && y ≥ 0`, 그런 And 둘의 Or).
- field(고정 위치 load) 정수는 field-deriving walk(`with_data_fields`)에서 host byte처럼 형식을 갖는다. 고정(pin)·주소·포인터 저장에 닿은 field는 key word, 나머지는 data다: data뿐인 structure는 buffer port(token·prompt id), buffer는 고정된 field와 정수 밖 field가 key word다. 고정된 host 정수도 key word다. data walk가 고정한 field는 key로 다시 돈다(`DATA_ROUNDS`). 해제된 buffer 정수는 제 place를 지킨다.
- row-written byte에 저장된 형식은 bulk copy의 copy row가 옮긴다.
- 제어가 형식 밖 값을 읽으면 정지 사유가 node와 형식 밖 operand를 `EXPLAIN_DEPTH` 단계까지, statement record·pc를 담는다(`explain`).
- reallocation은 새 allocation, 두 buffer가 나누는 byte의 copy(copy 문장과 같은 row·store), 옛 buffer의 fresh 주소 이동이다.
- operand 주소 word가 `Linear` 형식이면 relocation은 `add`의 place, `ReplayIndex {source, scale}`가 run time 정수를 더한다. 형식 밖의 연산, 접근 주소가 된 형식, 포인터 저장은 재생에서 빠지고 reference walk가 CPU body를 남긴다.
- port 범위(`trace.rs` `extent`): address word의 port는 traced call이 그 word로 닿은 byte(`BufferTrace`의 `lo..hi`)다. 재생 row가 `ReplayIndex`로 닿는 file-backed word는 그 byte를 담은 file tensor 전체를 port로 갖는다: word 값은 call마다 같고 index가 접근을 tensor 안에서 옮기므로, traced 값과 다른 정수의 call도 port 안의 byte를 읽는다. index 없는 subview word(expert 하나의 slice)는 traced byte를 지킨다. GPT-OSS-20B DecoderLayer stage에서 expert 번호를 late index로 받는 가중치 port는 traced 18 expert의 byte에서 32 expert의 file tensor가 되고, 다른 expert로 routing된 serving call의 TRAPPED(33.8 s의 device 실행, NaN hidden state)가 사라진다.

## Plan 단계

- `at()`의 address가 `index`(`Count`: 정수 place, byte, scale)를 갖는다. guard·index가 읽는 place는 `counted`라 fold·dead row 제거의 대상 밖이다.
- `schedule`의 index rewrite(`taken`):
  - 원소마다 index인 `Gather`·`Scatter`의 index가 row 축에만 걸치면 take가 된다(`single_lists`).
  - broadcast 상수 source의 `Scatter`는 표의 encoding 상수를 읽는다(`scatter_constants`).
  - index 하나의 더하는 `Scatter` take는 `Gather` take, `MapBinary` Add, 대입 `Scatter` take가 된다(`single_adds`).
  - 정수 합, `Compact`, 원소별 take의 rewrite(`integer_sums`, `compactions`, `elementwise_takes`): [REPLAY_SELECTIONS.md](REPLAY_SELECTIONS.md).
  - X가 하나로 걷는 뒤쪽 축 여럿의 `Reduce`는 그 곱인 가장 안쪽 축 하나의 `Reduce`다(`merged_reductions`).
  - 폭이 8의 배수 밖인 행의 `Softmax`(mask·sink 밖)와 가장 안쪽 축 `Reduce` Max·Min·Sum·ArgMax·ArgMin은 그 연산의 항등값(최저·최고 유한값, 0)으로 다음 8의 배수까지 채운 행을 읽는다(ArgMax·ArgMin은 같은 값 중 앞 위치를 고르므로 원래 열이 이긴다): `Fill`, 행 `Convert`, 원래 row, softmax는 앞 열 `Convert`(`padded_rows`). X를 혼자 쓰는 앞 row가 있고 X를 이 row만 읽으면 `Fill`이 그 writer 앞에 서고 행 `Convert`는 writer로 옮긴다(`destination`). 채운 `Softmax`의 Y를 읽는 Sum `Reduce`는 그 채운 답 행을 읽는다(채운 열의 답 0이 합의 항등값).
  - 원소를 건너뛰는 index 목록(index 묶음 표의 한 열)의 take는 목록 encoding `Convert`의 dense 사본을 읽는다(`dense_lists`). index로 움직이는 주소는 그 arena allocation 구간(`rows::Index::bounds`) 안에 있고 DMA 겹침 판정이 그 구간을 쓴다.
- `Event::Guard`는 `rows::Step::Guard`, index는 late `rows::Index`가 된다.
  - segmented text의 window에 late field를 쓰는 store 앞에 `DC CIVAC`가 그 line을 PE cache에서 내보낸다(`rows::Compiled::resolve_fields`): segment load가 window byte를 cache 밑에서 바꾸므로 store는 적재된 byte에 field를 합치고 `DC CVAC`가 그 line을 memory에 쓴다. GPT-OSS model stage(callee 727, 층마다 late expert operand)는 이 규칙으로 한 cluster에서 돈다.
  - 한 command 위치의 barrier는 skip·landing처럼 그 위치의 gate record를 나눈다(`rows::Compiled::lower_in`의 `separators`): 그 위치의 header는 step 순서로 gate, barrier가 번갈아 서고, barrier 뒤 step의 guard와 late field는 만남 뒤에 읽는다. command 없는 step(barrier, guard)이 이어진 cluster에서 앞 epoch의 guard가 다른 cluster의 다음 epoch 쓰기 전에 읽으므로, GPT-OSS DecoderLayer stage(callee 696)가 두 cluster(PE 0-7)에서 돈다.
  - 여러 cluster stage에서 late field의 구간은 소비 step 앞 마지막 barrier 다음에서 시작한다(`late_span`): 다른 cluster가 그 정수를 쓰면 split이 소비 step 앞에 barrier를 두므로 gate는 그 만남 뒤에 읽는다. 이 규칙으로 GPT-OSS model stage(callee 727)가 두 cluster에서 네 bucket 모두 장치에서 돈다(그 barrier 앞에서 읽는 gate는 앞 층 expert slot을 읽고, 그 expert의 가중치·scale로 hidden state가 16번째 층 무렵 NaN이 된다).

- 주소: row descriptor의 address word는 port, arena, rewrite 상수에서 센다
- CPU: unit program이 모든 row를 받는 stage가 장치에서 돌고, 나머지는 CPU body로 돈다(`replay::schedulable`)
- 상수: arena와 rewrite 상수(BF16 단위 행렬)는 stage 이미지 뒤 linear memory에 놓인다. arena allocation은 저마다 제 byte를 받아, 한 cluster가 읽는 temporary의 byte는 뒤 temporary의 byte와 따로 선다

`plan`(layout `replay_folds`)의 rewrite는 descriptor만 읽는다.

- 정확한 Convert(복사·FP8 포함 확장)는 matrix factor·Convert reader로 접힌다.
- arena temporary 전체를 같은 encoding으로(writer가 모두 BF16 Convert인 BF16은 FP32로) 옮기는 Convert는 그 원소를 모두 쓰는 elementwise writer가 목적지에 바로 쓰고 빠진다(`destinations`). 원소 순서를 지키는 사본은 `Attend` row가 목적지에 바로 쓴다.
- arena temporary의 store는 row·guard·주소·포인터가 그 temporary를 읽을 때에만 남는다(`dead_stores`).
- 상수 곱 MapBinary는 matrix row의 FP32 후처리 scale이 된다.
- masked safe-softmax 사슬은 Bool8 mask·scale을 받는 Softmax 하나가 된다.
- 출력을 읽는 row가 없는 row는 빠진다.
- 깊이 2인 BF16 matrix row는 모든 plan에서 FP32 `Convert` 둘, 곱 둘과 그 합의 vector row다(`small_depth_products`). A가 한 행이고 B가 N을 단위 stride로 걷는 깊이 3..=`SMALL_DEPTH`(8)의 BF16 matrix row도 FP32 `Convert` 둘, 깊이마다 곱 하나, 양의 0에서 깊이 순서로 더하는 합의 vector row다. 합의 순서는 참조 `Gemm` 본문의 FP32 누적 순서다. GPT-OSS-20B-v2026.3 MoE 결합(깊이 4, N 1472)에서 identity 곱 23개의 Bᵀ 경로는 192.5 µs이고, 이 vector row의 DecoderLayer 장치 호출은 cluster 0에서 1.16-1.31 ms다.

attention rewrite(`planned`의 `attention`, `Planned::attention`)는 fold 뒤 attention 사슬을 `Attend` row 하나로 만든다.

- 사슬: `P·V` matrix row의 A가 읽는 확률은 float Convert만 거쳐 `Softmax`(mask·sink operand 0개, scale 1)에서 오고, softmax 입력은 행 최댓값 빼기(`Reduce` Max와 `MapBinary` Sub, softmax 바로 앞), float Convert, sink 열 하나를 붙이는 concatenation(sink 열의 Convert, 그리고 score 열의 Convert 또는 그 열을 바로 쓰는 앞 단계), 더하는 mask 하나(`MapBinary` Add), 상수 곱·나눗셈을 거쳐 `S = Q·Kᵀ` matrix row(BF16 factor)에서 온다. 사슬의 temporary는 사슬 안에서만 읽힌다.
- 대응: 두 view는 같은 place·offset에서 길이 1 축을 빼고 이어지는 축을 합친 (extent, stride) 목록이 같을 때 같은 원소를 같은 순서로 걷는다(`canonical`). `P·V`의 A는 softmax 행의 앞 `keys` 열을 읽는다.
- head: matrix row의 batch 축에서 A·B·Y가 걷는 축은 image·KV head, B가 broadcast하는 축은 group이고 query head `h = kv·G + g`다(`Heads`). Q·K·V·Y는 `[B, Q, H, D]`·`[B, A, KV, D]`·`[B, A, KV, DV]`·`[B, Q, H, DV]` view가 된다.
- mask는 image·head에 broadcast하는 `[Q, A]`, sink는 head마다 하나인 `[H]`이고 query마다 다른 BF16 mask는 여러 query의 FP32 행으로 Convert 한 번을 앞에 둔다. scale은 상수와 matrix row의 alpha·scale의 곱이다.
- 사슬의 첫 row부터 `P·V`까지 Q·K·V·mask·sink의 byte는 그대로다(그 사이 그곳을 쓰는 row와 store는 사슬의 row뿐이다). `Attend`는 FP32로 계산하고 확률을 BF16으로 한 번 반올림한다(장치 numerics).

`plans`가 stage schedule이 시도하는 plan 순서다: attending traced, attending rewritten(사슬이 있는 stage), traced, rewritten. 모든 row가 compile되고 text가 lower되는 첫 plan이 쓰인다(`descriptor.rs`, `schedulable`).

matrix-body rewrite(`plan_rows`의 `matrix`)는 B를 K 방향 unit stride로 읽는 matrix body용이다.

- B가 N 방향 연속인 BF16 matrix row는 `I · B`(단위 행렬 곱, 원소마다 곱 하나)로 Bᵀ를 얻는다.
- B가 broadcast하는 batch 축(GQA)은 M이 된다.
- K > 1024이고 행당 출력 128 이하인 FP32 matrix row는 K를 고른 부분으로 나누고 부분 합을 Add로 더한다.

`Planned::schedule`의 schedule 전용 rewrite:

- 깊이 1(K = 1)이고 bias·alpha·beta가 없는 FP32 matrix row는 원소곱 `y[.., m, n] = a[.., m, 0] · b[.., 0, n]`인 `MapBinary` Mul이 된다(a는 N 방향, b는 M 방향 broadcast; FP32 곱 하나의 반올림 한 번).
- index 하나를 call이 memory로 넘기는 `Scatter`는 entry index의 copy가 된다(`rows::Index`: entry에서 invocation word가 가리키는 정수 × 축 byte stride).
- FP64 temporary로 가는 `Reduce`를 FP32 Convert 하나만 읽으면 `Reduce`가 FP32를 바로 쓴다.
- `Softmax`의 FP32 temporary를 `Gemm` 하나만 factor A로 읽으면 `Softmax`가 BF16을 쓰고 `Gemm`이 BF16 A를 읽는다(`narrow_probabilities`): matrix row는 FP32 factor를 nearest-even BF16 row로 바꾼 뒤 곱하므로 곱하는 bit가 같고, 두 row는 같은 temporary 위에서 원소 stride를 지킨다.
- RMS 사슬 `bf16(γ · bf16(f32(x) · rsqrt(mean(f32(x)²) + ε)))`과 γ를 FP32로 곱하는 `bf16(γ · (f32(x) · rsqrt(…)))`은 `Normalize` row 하나가 된다.
- SiLU gating 사슬 `bf16(bf16(f32(g) · sigmoid(f32(g))) · u)`는 `Gated` row 하나가 된다.
- clamp gating 사슬 `(clamp(u, lo, hi) + c) · (g′ · sigmoid(α · g′))`, `g′ = min(g, L)`도 `Gated` row 하나가 된다(`clamped_chain`, attribute `α L lo hi c`).
- `Gated`의 gate·up이 matrix row BF16 출력의 짝수·홀수 원소이면 matrix row가 FP32를 쓰고 `Convert`가 up을 BF16으로 반올림한다(`wide_gates`, 공식 gate FP32 commit 1103).
- 출력 행이 하나(M = 1)이고 bias·alpha·beta가 없는 matrix row의 temporary를 합 `y = gemm + r` 하나만 읽으면 matrix row가 `r`을 bias로 받아 `y`를 쓴다(FP32 합 + `r`의 반올림 한 번). E2M1 부호 행렬의 matrix row 가운데 N이 K 이하인 행은 temporary의 반올림을 지키고 합은 제 행으로 남는다: 공급 down product는 합을 BF16으로 반올림하고(cast `0x16` Main) bias를 BF16으로 더한다(alternating-run Main). lowering은 그 합 행을 product의 vector 행과 한 vector chain으로 묶는다(`VECTOR_MAPS.md`, `dpe::summed_program`): 그 합을 읽는 index_copy `Convert`도 같은 chain에 든다.
- matrix row의 dense FP32 temporary를 같은 원소 순서의 BF16 Convert 하나만 읽으면 matrix row가 BF16을 바로 쓴다(FP32 합의 nearest-even 반올림 한 번, Convert와 bit 동일).
- zeroed allocation을 읽기 전에 row들이 전부 쓰면 영 채움이 빠진다.
- broadcast 축이 있고 가장 안쪽 걷는 축 stride가 1 밖인 elementwise 입력은 dense `Convert` 사본을 읽는다(`dense_broadcasts`, [REPLAY_SHARING.md](REPLAY_SHARING.md)).
- 겹치거나 이어지는 store는 store 하나로 합쳐진다.

## Class stage

runtime word 하나의 값 구간마다 stage 하나를 갖는 callee의 replay는 [CLASS_STAGES.md](CLASS_STAGES.md)에 있다.

## Loop (row-written trip)

continuation이 row-written 정수를 읽는 loop의 copy·pass·block은 [LOOP_PASSES.md](LOOP_PASSES.md)에 있다.

Qwen2.5-0.5B decode layer(callee 776): 추적 row 71·store 7, `plan` + `schedule` row 30·store 1(matrix-body rewrite와 row 33); planned step과 추적 row의 KV·hidden relative L2 1.4e-3..1.6e-3(`benchmarks/rngd-schedule-*`).

```sh
rg -n 'pub fn plans|pub fn schedulable|pub fn schedule|fn attention|fn passes|fn live|fn onehot_adds|fn uses' contrib/polytime-machine-npu/src/compiler/lower/rngd/replay.rs
```
