# 일반 함수와 PE 객체의 호출 결합

`pe_object_link.source_polyasm`은 일반 Rust 함수의 PolyASM 라이브러리를 지정한다. 입력 PolyASM의 NPU 요청 호출은 함수 본문과 호출 그래프를 제공한다. `contrib/polytime-fxb-compiler/src/source.rs`의 source 결합 함수(`rg -n 'pub fn bind_source'`)는 두 일반 함수 이미지를 구조적으로 대응시키고 배포 JSON이 지정한 PE 객체를 연결한다. PE의 장치 산술과 명령어는 객체 라이브러리가 공급한다.

## 함수 본문과 호출 그래프

| 구조 | 대응 규칙 |
|---|---|
| 데이터 영역 | 전체 byte와 읽기 전용 구간의 일치 |
| 함수 ABI | 매개변수 형식, 반환 형식, 명령 수의 일치 |
| 명령 | opcode, register, aux, step, mask, address, relocation 값, jump-table arms |
| 함수 내부 분기 | 함수 시작점을 기준으로 한 목적지 명령 번호 |
| 직접 호출 | 입력 record와 라이브러리 record의 일대일 대응 |
| 일반 즉시값 | 명령에 기록된 값의 일치 |

함수 이름은 대응할 root를 지정하고 직접 호출은 record 대응표를 사용한다. 이 관계는 두 이미지의 내부 record 번호 배치와 독립적이다. 전체 데이터 영역 비교는 함수 밖의 상수도 포함한다. 입력 record·PC와 라이브러리 record·명령 번호는 차이 좌표를 지정한다. `pe_object.rs::PeObject::link`는 이 함수 대응과 PE 객체의 공개 포트·라이선스·조건을 소비한다.

## Word와 tensor 조건

`stages[].arguments`의 `{"input":i}`와 `{"output":i}`는 공개 포트, `{"scratch":b}`는 작업 공간 byte offset, `{"constant_tensor":"name"}`은 체크포인트 tensor를 지정한다. 정수는 64비트 word, `{"f32":x}`는 하위 32비트를 FP32로 해석한 word다. 각 공개 포트는 word 배열에 위치를 갖고, PE 객체의 dtype·논리 형상·쓰기 속성과 결합한다.

`source_conditions`의 operand는 수, `{"word":i}`, `{"input_dim":[port,axis]}`, `{"output_dim":[port,axis]}`, `{"input_elements":port}`, 또는 두 operand의 `add/sub/mul/div`다.

| 조건 | 수식 |
|---|---|
| `positive`, `nonnegative` | 유한한 `x>0`, `x≥0` |
| `finite`, `integer` | 유한 수, 유한 정수 |
| `equal`, `less_equal` | 유한 operand의 `=`, `≤` |
| `multiple_of` | 양수 제수에 대한 정수 나머지 0 |
| `indices` | I32 포트의 각 원소가 `[0,upper)`에 속함 |

`indices.allow_negative_one:true`는 패딩 표식 −1을 허용한다. Compiler는 배포 word와 EDF bucket 차원에 조건을 적용하고, Gateway의 `offload.rs::source_conditions`는 호출 word·실제 tensor 차원·guest I32 원소에 같은 조건을 적용한다.

## Qwen word ABI

`T,H,I,Qh,KVh,D,V,B,A`는 token, hidden, intermediate, query head, KV head, head 폭, 어휘, batch, attention 범위다. 인덱스는 0부터 시작한다.

| 함수 | 입력 | 출력 | 상수·작업 공간 | 스칼라 |
|---|---|---|---|---|
| `first_tokenwise_separate` | 0..8 | 9..12 | K/V bias 13,14; 공간 15,16 | T17,H18,Qh19,KVh20,D21,eps22 |
| `mid_tokenwise_separate` | 0..15 | 16..19 | 공간 20..23 | T24,H25,I26,Qh27,KVh28,D29,eps30 |
| `last_tokenwise_separate` | 0..8 | 9 | 공간 10..13 | T14,H15,I16,Qwidth17,V18,eps19 |
| `prefill_attention` | 0..7 | 8 | 공간 9 | B10,A11,Qh12,KVh13,D14,scale15,block16 |
| `decode_attention` | 0..9 | 10 | 공간 11 | B12,A13,Qh14,KVh15,D16,scale17,block18 |

일반 함수는 `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs`에 있다. 차원·block은 양수, eps는 양의 FP32, scale은 유한 FP32다. `Qh % KVh=0`, rotary `D % 2=0`이다. First는 IDs 1·positions 8, mid는 positions 15를 I32 범위 조건에 연결한다. Prefill의 scatter 3·5와 decode의 gather 3·5/scatter 7·8은 −1 패딩과 K/V cache 행 수를 사용한다. Cache 공개 입력 4·6은 PE 쓰기 권한을 갖는다. Attention 작업 공간은 FP32 score와 BF16 K/V/probability, Bool mask를 64-byte 경계에 둔다.

## GPT word ABI

일반 함수는 `examples/ai-inference/gpt-oss-120b/guest/src/serving.rs`에 있고 포트 word는 gpt_oss operand 순서다([GPT --fxb 포트](GPT_FXB_SERVE_PORTS.md)). `E,active,pitch`는 expert 수, 선택 expert 수, up·gate 물리 행 간격이다.

| 함수 | 전체 word | 스칼라 word |
|---|---:|---|
| `first_tokenwise` | 0..22 | T17,H18,Qh19,KVh20,D21,eps22 |
| `mid_tokenwise_moe` | 0..42 | T31,H32,I33,Qh34,KVh35,D36,E37,active38,eps39,alpha40,limit41,pitch42 |
| `last_tokenwise_moe_with_lm_head` | 0..32 | T20,H21,I22,Qh23,KVh24,D25,E26,active27,eps28,alpha29,limit30,pitch31,V32 |
| `full_attention`·`sliding_window_attention` | 0..16 | B8,q9,G10,M11,Qh12,KVh13,D14,scale15,W16 |

차원·active·pitch는 양수이고 `active≤E`, `H%32=0`, `I%32=0`이다. eps는 양수이며 alpha·scale은 유한값, limit은 유한한 0 이상의 값이다. First IDs 1·positions 9·scatter 10, mid positions 23·scatter 24, attention gather 1은 각 입력 tensor의 행 범위에 연결된다. Scatter·gather의 −1은 패딩 표식이다.

## 수치 경계

함수 대응의 범위는 입력 PolyASM과 명시한 source 라이브러리의 구조 일치다. PE 객체는 DPE 가수 묶음, 누산 순서, BF16 변환 규칙을 자체 명령어로 담는다. 배포의 객체 선택은 source 함수와 그 PE 산술의 관계를 명시한다. EDF 결합은 [PE_OBJECT_LINK.md](PE_OBJECT_LINK.md), 장치 수치 경계는 [QWEN_DTYPE.md](QWEN_DTYPE.md)·[MAC_FP32.md](MAC_FP32.md)·[GPT_PE_OBJECTS.md](GPT_PE_OBJECTS.md)에 있다.
