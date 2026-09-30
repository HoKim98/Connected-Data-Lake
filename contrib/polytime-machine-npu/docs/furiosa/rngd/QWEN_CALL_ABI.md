# Qwen 공개 호출·EDF 주소 체계

기준: 자체 `polytime-fxb-compiler`, loader 2026.4.0b7(cc3d23f), BF16 dense 배포.
정적 배포 입력은 `/mnt/build/polytime-goal2-qwen/layout-wtl-fused.json`,
loader 식별 입력은 `/mnt/build/polytime-npu-work/qwen-serving-aligned/loader.json`이다. 공개 크기는 T128 계약을 따른다.
차원 H=896, I=4864, Q=14×64=896, KV=2×64=128, V=151936, P=32768,
캐시 [8192,1,2,64], affine projection 폭 C=1024, epsilon=1e-6.

## 1. 입력·산출 경로

`examples/ai-inference/qwen2.5-0.5b/serving/src/lib.rs::invoke`가 일반 Rust stage 함수 호출에
`marker::<Accelerator, arch::Npu, _>`를 붙인다. 함수 본체는 `guest/src/serving.rs`다.
`SourcePlan::discover`가 호출 메타데이터의 Npu 요청을 읽고 직접 호출의 도달 집합을 만든다.
`DescriptorLowering::lower`는 entry 이름으로 그 집합을 선택하고 일반 배열·행렬 연산을 찾는다.
`raw::aarch64_with_replacements`가 본체·제어 흐름을 장치 명령으로 작성한다.
`native_task::emit_callable` → `EdfStage::write_file` → `FxbBundle::write_file`이 주소·EDF·ZIP을 작성한다.
실행 명령은 자체 `isa.rs`의 AArch64/TUC 작성기가 생성한다.
`arch/furiosa/rngd.rs`의 관리 클래스·상태 속성 상수와 별도로 이 작성기들이 연결된다.

## 2. X0 표와 PolyASM 주소

EDF task 진입 X0는 u64 포인터 표다.

| 표 칸 | 데이터 | T128 first 크기(B) |
|---|---|---:|
| 0 | 초기 PolyASM 선형 메모리와 호출·작업 공간 | 1182208 |
| 1 | loader 예약 칸 | loader 소유 |
| 2 | source register allocation | 1032 |
| 3 | 동적 native stack allocation | 1048576 |
| 4+i | `io_blocks[i]`의 DRAM 시작 주소 | 아래 공개 포트 크기 |

`native_task::emit_image`는 incoming firmware SP 아래에 실제 source register frame을 만들고,
표0을 선형 메모리 base로 보존한다. 정적 call chain은 그 SP를 쓰고 동적 chain은 표3을 쓴다.
배포 `invocation_offset = align256(image.linear_memory_bytes)`이며 words는 u64 배열이다.
`{"input":i}` / `{"output":j}` 인자는 해당 I/O HBM 주소에서 표0 base를 뺀 값을 word에 쓴다.
raw 본체의 일반 메모리 접근이 그 base를 더해 실제 tensor 주소를 얻는다.
`{"scratch":b}`는 `align256(invocation_offset + 8×argument_count)+b`다.
정수 인자는 그대로, `{"f32":x}`는 x의 FP32 비트를 word 하위32비트에 싣는다.
원본 instruction별 포인터 폭과 함수 ABI가 CPU와 장치 경로에서 동일한 수학 의미를 유지한다.

## 3. 공개 placeholder·Copy·mutable

공개 포트 i의 장치 tensor id=2i, Host id=2i+1, io block=i, X0 slot=4+i다.
예: first 입력0 embedding은 장치0/Host1/표4, 첫 출력 query는 장치22/Host23/표15다.
`task_data.io_block_map[2i] = [i,0,size]`.
`EdfStage`는 입력 Host→Dram, 출력 Dram→Host Copy edge를 만든다.
fragment는 1차원 byte range [0,size]이며 원래 논리 shape는 placeholder/signature에 보존된다.
파일 node 배열은 Npu를 먼저 싣고 각 Copy를 뒤에 싣는다. Copy 방향과 tensor edge가 의존 순서를 정한다.
입력 signature는 [tensor descriptor,mutable] tuple, 출력은 descriptor다.
first 입력8/9 및 mid 입력13/14 캐시가 mutable=true다.
이 배포의 `Edf.copies={}`와 mutable signature는 서로 다른 필드다.
`sram_stack_size=0`; 내부 TUC/SFR 자료는 명령 본문에 배치한다.

## 4. first_tokenwise: 공개13포트, 호출28words

공개 입력 순서 0..10:
embedding, ids, Q weight, K weight, V weight, rope, positions, scatter, K cache, V cache, input gamma.
출력 0 query_flat [T,Q], 1 hidden_states [T,H]. 모두 BF16이고 ids/positions/scatter는 i32다.

| 공개 입력 | shape | B |
|---|---|---:|
| embedding | [V,H] | 272269312 |
| ids·positions·scatter 각 하나 | [T]·[T]·[1,T] | 512 |
| Q affine | [Q,C] | 1835008 |
| K affine·V affine 각 하나 | [KV,C] | 262144 |
| rope | [P,32,2,2] | 8388608 |
| K cache·V cache 각 하나 | [8192,1,2,64] | 2097152 |
| input gamma | [H] | 1792 |
| query·hidden 각 출력 | [T,896] | 229376 |

words0..13 = input0,input1,input2,0,input3,0,input4,0,input5,input6,input7,input8,input9,input10.
words14/15 = output0/1. words16/17/18 = scratch normalized/key/value.
words19..26 = T,H,query_heads,kv_heads,head_width,epsilon_bits,cache_block_size,C; word27=FP32 projection scratch.
bias용 words3/5/7의 0은 source의 optional bias 포인터다.
`matmul_strided_f32`는 H열을 내적하고 source strides C를 쓴다. FP32 dot 뒤 W[channel*C+H] bias를 더해 BF16로 저장한다.
T128 normalized/key/value offsets=0,262144,294912; projection은327680에서458752B를 쓴다. 총786432B다.

## 5. mid_tokenwise: 공개18포트, 호출36words

입력0..15 = weighted_v,hidden,O weight,post gamma,gate weight,up weight,down weight,
Q affine,K affine,V affine,rope,positions,scatter,K cache,V cache,input gamma.
출력0 query_flat, 출력1 hidden_states_out. T128 각각229376B.
O weight=[896,896] 1605632B; gate/up/down 각8716288B; gamma 각1792B.
source 함수의 up/gate 순서는 배포 입력5/4와 연결한다.

words0..18 = input0,input1,input2,input3,input5,input4,input6,input7,0,input8,0,input9,0,
input10,input11,input12,input13,input14,input15.
words19/20=output0/1; words21..25=scratch residual,normalized,activated,key,value.
words26..34=T,H,I,query_heads,kv_heads,head_width,epsilon_bits,cache_block_size,C; word35=FP32 projection scratch4*T*max(Q,KV)B.
T128 scratch offsets=0,229376,491520,4227072,4259840; FP32 projection4292608, scratch_bytes=4751360.

원형 mid의 공개 MLP 포트와 private PE 표는 Copy edge로 연결된다:
`Gate public4→device934→task input10/block10→args112`, `Up public5→device940→task input4/block4→args64`, `Down public6→device947→task input15/block15→args152`.
각 weight는BF16/8716288B다. PE3064가args64를 읽고308c의DMA 목적지는0x10000000이다.
Gate prefetch는PE4ac0 args112→0x10020000, EF00/F4E8의첫BF16 projection은Up다.
원형 last는Gate public4→243/task2/args48,Up public5→246/task6/args80,Down public6→249/task7/args88이다.
공식checkpoint header32432B 뒤payload32440B; L0Up의파일범위289736120..298452408,
L0Gate281019832..289736120,L0Down272303544..281019832이며각크기8716288B다.

## 6. last_tokenwise: 공개10포트, 호출20words

입력0..8=weighted_v,hidden,O weight,post gamma,gate weight,up weight,down weight,final gamma,lm_head.
출력0=BF16 logits[T,V], T128=38895616B. 원형last128.edf byte80380의sizes=82 18 80 1a 00 02 51 80은[128,151936],byte80402는Bfloat16이다. lm_head=[V,H] 272269312B.
words0..9=input0,input1,input2,input3,input5,input4,input6,input7,input8,output0.
words10..13=scratch hidden,normalized,activated,residual; words14..19=T,H,I,Q,V,epsilon_bits.
T128 scratch offsets=0,229376,458752,4194304; scratch_bytes=4423680.

현재 본체의 `distinct_row_prefix`는 weighted_v와 hidden 두 입력의 trailing row 비트를 비교한다.
연속 동일행의 첫 행까지 계산하고 나머지 logits는 `copy_nonoverlapping`로 복사한다.
각 row의 원래 post-attention·MLP·normalization·head 연산을 대표행에 그대로 적용한다.
따라서 NaN·∞ 가중치, 입력의 부호 있는0, BF16 결과 비트를 대표행에서 보존한다.
publiclogits는[T,V]를유지한다. 원형29ef100→278ef60이request실제행을분할하고2c37c90의Single(−1)→26e9390→26e93e1..940a가(Tactual−1)*row_stride*2B를선택한다. 273daf0의BF16store→samplingview와u16orderkeyargmax를연결한다.
활성48행 뒤 동일 패딩80행이면 계산행수49, 복사79행=24005888B다.

## 7. attention·선택

attention 입력0..4=query,kv_gather,K cache,V cache,mask; 출력0=output.
words0..6=input0..4,output0,scratch0; words7..14=B,A,KVprefix,query_heads,kv_heads,head_width,scale_bits,cache_block_size.
query length=A−KVprefix, query/output [B×query length,Q], gather [B,A], mask [B,query length,A].
A128/B1/prefix0 입력 byte 크기=229376,512,2097152,2097152,16384; 출력229376B.
argmax 입력 logits [T,V], 출력i32[T]; words=logits,0,result,T,V.
0 선택-index 포인터가 source의 연속 row 선택을 지시한다.
배포 roles는 first/mid/last 각 T∈{1,64,128}, attention4개, argmax3개로 EDF16개다.
모델 layer 호출 일정은 first1 + attention24 + mid23 + last1 =49개다.

## 8. 가중치·loader operand 차이의 재현

기존 42363696B `qwen-serving-aligned/qwen.fxb`에는 first14입력+2출력, mid19+2가 들어 있었다.
실제 2026.4 VM loader가 first13포트와 이 EDF16포트를 연결하며 operand-count assertion을 기록했다.
affine 배포는 각 layer Q/K/V weight 행마다 원본896열, bias1열, 0으로 채운127열을 기록한다.
`CheckpointExportPlan`의 affine72개와 `lm_head.weight→model.embed_tokens.weight` alias1개가 그 데이터를 만든다.
layer별 checkpoint tensor 이름은 export 변환의 weight/bias/output에서 들어오고 EDF의 동일 role을 재사용한다.
이름은 parameter 연결 정보이며 source operator 선택은 instruction 도달 집합과 자료 흐름에서 나온다.
`weight_block`은 native source data·invocation·scratch arena이고 checkpoint parameter는 공개 I/O block이다.
공개 operand 수는 first11입력+2출력, mid16입력+2출력이다. target contract와 source words를 각 I/O 주소로 연결한다.
현재의 source→native 명령→EDF 생성은 위 `DescriptorLowering` 경로로 진행한다.

## 9. 현재 Rust부터 공식 명령 서빙까지

```sh
env CARGO_TARGET_DIR=/mnt/build/polytime-goal2-qwen/poly-target \
 CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=llvm' \
 POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit \
 cargo +polyasm-stage1-current build -Zbuild-std=core,alloc --locked \
 -p qwen2-5-0-5b-serving --target polyasm64-unknown-unknown --profile nostd
cargo build --locked -p polytime-fxb-compiler --bin polytime-fxb
/mnt/build/connected-data-lake/target/debug/polytime-fxb compile \
 --polyasm /mnt/build/polytime-goal2-qwen/poly-target/polyasm64-unknown-unknown/nostd/qwen2_5_0_5b_serving.poly \
 --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct \
 --layout /mnt/build/polytime-goal2-qwen/layout-wtl-fused.json \
 --loader-identity /mnt/build/polytime-npu-work/qwen-serving-aligned/loader.json \
 --output /mnt/build/polytime-goal2-qwen/row-prefix.fxb \
 --export-model /mnt/build/polytime-goal2-qwen/row-prefix-model
furiosa-llm serve /mnt/build/polytime-goal2-qwen/row-prefix-model \
 --fxb /mnt/build/polytime-goal2-qwen/row-prefix.fxb \
 --served-model-name furiosa-ai/Qwen2.5-0.5B-Instruct \
 -tp 1 -pp 1 -dp 1 --devices npu:0 --no-enable-jit-compilation
```

위 마지막 serve는 지정한 NPU VM 안에서 실행한다.

## 10. 원형 separate 포트와 source 연결

원형 `binary_bundle.zip`의 EDF CBOR는8B size prefix 뒤에 있다. signature는None이다.
계약은 Edf inputs/outputs의 tensor id와 placeholders.inner의 name·element_type·shape에서 읽는다.
공개 Host 순서와 task_data.inputs의 device I/O block 순서는 Copy edge로 연결한다.
task_binaries_map.binaries의 EDF byte 시작은 first1753·last1364, 길이는51712·75264B다.
첫 EDF weight_block은131072B이고 last weight_block은None이다. 원형 bytes와 source entry는 별도 입력이다.
first7482236e의9입력은 embedding,ids,gamma,Qw,Qbias,Kw,Vw,rope,positions다.
4출력은 Q,K,V,hidden이다. K/V bias는 first weight_block의 FP32 상수다.
channel c의 Kbias FP32 offset=`floor(c/32)*32768+(c%32)*4`, Vbias는+128이며 각128값이 checkpoint BF16→FP32와 같다.
`first_tokenwise_separate` words0..8=입력,9..12=출력,13/14=checkpoint K/Vbias 상수,
15/16=BF16 normalized[T,H]·FP32 projection[T,max(Q,KV)],17..22=T,H,Qheads,KVheads,D,epsbits다.
mid b0377e65 입력16개는 weightedV,Ow,hidden,postgamma,gate,up,down,pregamma,
Qw,Qbias,Kw,Kbias,Vw,Vbias,rope,positions다. 출력은Q,K,V,hidden이다.
`mid_tokenwise_separate` words0..15=입력,16..19=출력,20..23=residual·normalized·activated·projection,
24..30=T,H,I,Qheads,KVheads,D,epsbits다. 앞 두 workspace는2TH B, activated2TI+4Tmax(I,H)B, projection4TQ B다.
`last_tokenwise_separate`는 weightedV,Ow,hidden,postgamma,gate,up,down,finalgamma,embedding을0..8에 받는다.
나머지 word9..19는 기존 last ABI를 따른다. vocabulary alias는 lm_head→embedding 하나다.
QKV source는 FP32 dot 후 BF16 bias를 FP32로 더하고 BF16로 반올림한 뒤 RoPE를 적용한다.
RoPE는 head앞/뒤32값과cache[P,32,2,2]의[cos,-sin;sin,cos]를곱한다. 원형firstSPMc188/c448는DPE두항합→commit1,width32/16B다. source/native_pairwise는FP32두곱+합→BF16를보존한다.
캐시 scatter는 attention entry에서 수행한다. K/V gather와 scatter는 각각 독립 index 배열을 쓴다.
`prefill_attention` words0..7=Q,K,V,Kscatter,Kcache,Vscatter,Vcache,Boolmask,8=Y,9=scratch,
10..16=B,T,Qheads,KVheads,D,scale_bits,cache_block_size다. 직접 K/V가 전체 attention 열을 이룬다.
`decode_attention` words0..9=Q,K,V,Kgather,Kcache,Vgather,Vcache,Kscatter,Vscatter,Boolmask,
10=Y,11=scratch,12..18=B,A,Qheads,KVheads,D,scale_bits,cache_block_size다.
prefix는A−1이다. 원형은prefix gather→scatter→currentconcat→Y, source는prefix pack→currentappend→Y→scatter다.
캐시 Dram axes의 BF16 element strides는[128,128,64,1], byte strides는[256,256,128,2]다.
source cache offset은 `(slot*KVheads+head)*D`이고 slot은 i32 index의 값이다.
decode gather[B,A−1]의 i32 element strides는[A−1,1], scatter[B,1]은[1,1]이다.
Bool mask는1B 요소다. prefill[B,T,T] byte strides는[T*T,T,1], decode[B,1,A]는[A,A,1]이다.
원형 T1024 prefill cache Copy287744B, mask1048576B; A1024/B128 decode cache33580032B다.
Bool1valid는원형`conditional_masking::torch.where(mask,score,mask_value)`를따른다. maskedscore는0xff7f0000이다.
allmasked는BF16(1/A)×rawpackedV를kvhead별한번계산해query/grouphead에복사한다. score·scale→BF16→FP32softmax→BF16prob→BF16Y다.
norm의현재wholeDPE후보는 `project_f32(x,x,null,sum,1,H)`→`reciprocal_sqrt(sum,H,eps)`→FP32scale·gamma곱→BF16다. 보존RMS16Square후보는16연속부분의square_sum→각sum/H+eps/16→Sum16→sqrt·reciprocal을쓴다.
현재`post_attention`은 UPdot→BF16, gatedot→FP32SiLU→BF16, SiLUBF16×UPBF16→BF16다. O/down은FP32dot+BF16residual→BF16이며activated6TI B를공유한다. 원형EF00/F4E8의UP저장과105a0의MulF저장경계를따른다.
scratch는 §7의 G×A 레이아웃이다. separate first/mid는 모든 ids·positions를 계산한다. fused first/mid는 scatter≥0 prefix만 계산하고 trailing hidden/query를0으로 쓴다.
`serving/src/lib.rs::invoke` stage5..9의 call hints가 위 다섯 entry에 연결된다.
2026-09-28 17:10 현재Poly8403353B/build15.83s→qwen-final-bf16-whole-dpe.poly. RMS16Square8406779B→qwen-mlp-bf16-rms16-square.poly,H896=16×56;UPFP32대응8403353B→qwen-mlp-up-f32-whole-dpe.poly에보존했다.
`layout-canonical.json`은 separate23EDF words를 보존한다. b7 Qwen/Llama 실행은 `extras.wtl=true`의 fused 포트를 쓴다.
