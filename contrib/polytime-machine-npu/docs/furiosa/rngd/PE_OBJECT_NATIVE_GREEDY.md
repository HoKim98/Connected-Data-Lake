# PE 객체와 자체 BF16 greedy EDF

`contrib/polytime-fxb-compiler/src/descriptor.rs::DescriptorLowering::lower`는 라이선스 PE 객체 stage와 자체 native stage를 하나의 FXB schedule에 배치한다. 객체 stage는 `pe_object.rs::lower_stage`, BF16 greedy stage는 `native_codegen/argmax.rs`의 typed 포착과 `native_argmax.rs`의 PE·TUC emit을 사용한다. Manifest의 `extras.polytime_pe_object_link`와 `extras.polytime_native_lowering`은 각 stage의 source 결합을 기록한다.

Qwen의 `first_argmax`·`greedy_sample`은 `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs`, GPT의 `gpt_first_argmax`·`gpt_greedy_sample`은 `examples/ai-inference/gpt-oss-120b/serving/src/model.rs`에 있다. 다섯 word는 BF16 logits 주소, 선택적 I32 row-index 주소, I32 결과 주소, sample 수, vocabulary 폭이다. Row-index 주소 0은 sample ordinal 행을 선택한다. Leaf는 시작값을 보유하고 `candidate > maximum`에서만 우승자를 바꾸므로 같은 값의 가장 작은 위치를 유지한다.

## 공개·private ABI

Native stage는 `role:"argmax"`, `bucket:{"tokenwise":{"input_size":T}}`를 사용한다. 공개 tensor는 BF16 logits `[T,V]`, RawInt32 row index `[1]`, RawInt32 result `[1]`이다. Qwen V=151936, GPT V=201088이다. `arguments`는 `[input0,input1,output0,1,V]`로 포트를 연결한다. EDF의 HtoD Copy는 `1→0` logits, `3→2` row index이고 DtoH Copy는 `4→5` result다. Device ID 0·2·4는 I/O block 0·1·2를 사용한다. `edf.rs::EdfStage::write_file`가 이 공개 graph를 기록한다.

`native_codegen/argmax.rs::find_argmax_functions`는 BF16 load, FP32 확장, strict `Flt32`, value/index 선택, loop 분기, 반환 index를 담은 72-step typed dataflow를 포착한다. `native_argmax.rs::emit_callable`는 이 leaf의 native 본문을 구성한다. Wrapper의 row 주소 계산과 결과 store는 source closure에 남는다. Private X0 table은 weight slot 0, 예약 slot 1, stack 2·3, public I/O slot 4+다. `isa.rs::edf_hbm_slot`은 slot 값에 PE HBM base `0xc000000000`을 더한다. Native wrapper는 X19·X20, 다섯 invocation word, DSB, runtime 반환 포인터 `0xfffc0`을 사용한다. EDF register stack 1032 B, native stack 1 MiB, leaf frame 144 B, yield stack 160 B가 해당 주소 공간을 구성한다.

## 값·위치 key

`device_reduce`는 packet당 4개의 32-bit 후보, 묶음당 64 packet을 사용한다. 한 묶음의 256 후보 중 slot 0은 보유 우승자, 나머지 255개는 BF16 입력이다. 각 word의 bits31:16은 BF16 값, bits15:0은 감소하는 위치 tag다. 보유 우승자의 tag는 `0xffff`, 입력의 tag는 `0xfffe,0xfffd,…`다. 빈 word는 `0xffff0000`으로 채운다. Main0은 BF16 부호·지수·tag를 signed ordered key로 변환하고 Main1은 IntMax를 누산한다. 같은 수치 값에서 감소 tag는 작은 위치를 선택한다. Signed zero는 수치 순위를 공유하며 tag로 원래 위치를 유지한다. 반환 위치는 `0xffff−tag`; 위치 0은 보유 global index, 양수 위치는 `batch_start+position−1`이다. 어휘 폭 V는 `ceil((V−1)/255)` 묶음을 사용한다.

| Main offset | 값·기능 |
|---|---|
| image0 `+0x230` | Branch `1+(5<<8)+(5<<12)+(5<<16)+(4<<20)`; finite·zero·NaN 부호 분류 |
| image0 `+0x258` | NaN tag AND immediate `0x0000ffff,0x0000ffff,0xffffffff` |
| image0 `+0x288` | finite key XOR immediate `0,0x7fff0000,0x80000000` |
| image1 `+0x018/+0x030/+0x108` | SRAM input 0x1000, stride 32, output 0x2000 |
| image1 `+0x230/+0x238` | Branch `1+(1<<8)`, threshold `0x8000ffff` |
| image1 `+0x3b0` | IntMax mode `0x125+(1<<16)+(1<<20)+(64<<24)` |
| image1 `+0x3b8/+0x3bc` | 두 seed key `0x80000000` |

조건 immediate mode는 `1|(2<<8)|(2<<10)|(1<<12)|(a<<24)|(care<<28)|(b<<32)|(care<<36)|(15<<44)`이고 u32 값 셋은 mode offset `+8,+12,+16`에 놓인다. Main1 XOR는 보유 우승자의 NaN key를 지배적 순위로 둔다.

## 명령·SRAM 범위

`device_argmax.rs::configuration`은 Main SFR 이미지 둘과 DMA descriptor 셋을 구성한다. `native_argmax.rs::append_batch`는 result clear DMA, input DMA, Main0 EXEC, Main1 EXEC, result DMA 및 각 WAIT를 합쳐 12개 TUC 명령을 기록한다. Completion interrupt는 별도 명령 한 개를 사용한다. 두 EXEC는 context 0, Main 0, mode `0x2b`다. Input SRAM은 `[0,0x400)`, 변환 key는 `[0x1000,0x1800)`, result는 `[0x2000,0x2020)`를 사용한다. Input 크기는 `16N`, 변환 key 크기는 `32N`, result는 32 B다. 이 주소 범위는 N≤128을 수용하고 emitter는 N=64를 선택한다.

Main `+0x110`은 Commit packet extent다. Reduce `+0x3b0`의 bits24..39는 16-bit accumulation limit이다. TRF row count는 Sub `+0x80`의 별도 12-bit 값이다. 설치 b7 ELF의 Commit formatter `0x82f2890..82f29ee`와 Reduce formatter `0x82e9f27`가 이 필드를 읽는다. `publish_descriptor`는 descriptor cache line과 DSB를 다룬다.

장치 명령·상수·Copy·stack을 공급하는 PE 객체와 compiler가 생성한 greedy stage는 별도 stage다. 공식 engine의 role 선택 경계는 [NATIVE_SAMPLER_CONTRACT.md](NATIVE_SAMPLER_CONTRACT.md)를 따른다.

```sh
rg -n 'find_argmax_functions|emit_callable|append_batch|configuration|edf_hbm_slot' contrib/polytime-fxb-compiler/src
```
