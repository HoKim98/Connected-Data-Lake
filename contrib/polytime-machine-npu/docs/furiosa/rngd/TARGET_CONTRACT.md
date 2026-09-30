# 공식 EDF 계약을 자체 소스 컴파일에 연결

이 절차는 공식 모델의 공개 텐서 계약을 자체 PolyASM 컴파일의 입력으로 쓴다.
대상 모델은 `furiosa-ai/Qwen2.5-0.5B-Instruct`이며 원형 묶음은 Apache-2.0다.
계약에는 공개 포트 순서, dtype, 논리 shape, 장치 shape, Copy 조각과 메모리 결선을 담는다.
PE 기계어는 `SourcePlan`이 선택한 PolyASM 함수와 도달 함수에서 생성한다.

## 1. 입력 자료

모델 루트: `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct`.
`artifact.json`은 역할과 bucket을 설명하고 `binary_bundle.zip`은 23개 EDF를 담는다.
원형 포트 번호는 EDF의 최상위 `inputs`와 `outputs` 배열 순서다.
공개 Host placeholder의 `UnlabeledShape.sizes`가 논리 shape를 제공한다.
장치 placeholder와 Copy 노드가 물리 배치 및 전송 조각을 제공한다.

| 역할 | T128 또는 A1024 원형 EDF |
|---|---|
| first | 7482236ed330efa3c9df12377cc7f3a5.edf |
| mid | b0377e65585f5c0f9658b0978b5ddf50.edf |
| last | 3aa4aab44071be8cb22388260eee3ea3.edf |
| prefill attention | d881ed2c7a76f4ec72ec0074ddfc2c9c.edf |
| decode attention | 3476f596a0b1cfa91c102191cb3356d4.edf |

원형 EDF 한 개를 추출하는 명령:

```sh
mkdir -p /mnt/build/polytime-goal2-qwen/target-contracts
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf > /mnt/build/polytime-goal2-qwen/target-contracts/first128.edf
cp /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/LICENSE /mnt/build/polytime-goal2-qwen/target-contracts/LICENSE
```

## 2. 컴파일러 전단

`contrib/polytime-fxb-compiler/src/target_contract.rs`의 `read_edf`가 framed CBOR를 읽는다.
EDF 프레임은 `[u64 LE length][CBOR][16개 0 byte]`다.
byte arena는 파일 seek으로 통과하고 텐서 및 메모리 메타데이터를 반환한다.
`TargetContract.inputs/outputs`는 각각 `TargetPort` 목록이다.
포트의 `name`, `element_type`, `logical_shape`는 deployment 포트 생성에 쓰인다.
`host_shape`, `device_shape`, `copy`, `binding`은 원형 배치의 재구성에 쓰인다.

`DescriptorLowering::read`는 각 stage의 `target_contract`를 deployment 파일의 디렉터리에
대해 해석한다. 포트 객체의 `contract_port`는 해당 방향의 공개 포트 ordinal이다.
전단은 원형 `name/dtype/shape`를 넣고 소스 deployment의 명시 값을 덧씌운다.
이 단계가 끝난 뒤 일반 source lowering이 동일한 구체 포트 객체를 소비한다.

예: 원형 first의 입력0인 embedding과 출력3인 hidden을 소스 포트에 연결하는 조각:

```json
{
  "target_contract": "target-contracts/first128.edf",
  "inputs": [{"contract_port": 0, "name": "embedding_table"}],
  "outputs": [{"contract_port": 3, "name": "hidden_states"}]
}
```

소스 함수의 인자 배열은 별도 `arguments`가 결정한다.
한 입력 주소는 `{"input": 0}`, 출력 주소는 `{"output": 0}`으로 연결한다.
소스 연산이 요구하는 고정 크기는 정수, FP32 즉시값은 `{"f32": 0.000001}`로 쓴다.
논리 텐서의 dtype과 소스 연산의 누적·반올림 순서는 함께 유지한다.

## 3. 공개 포트 밖의 checkpoint 상수

원형 first는 Q bias를 공개 포트로 받고 L0 K/V bias를 EDF 상수에 싣는다.
공식 공개 입력 순서는 embedding, input_ids, norm, Q weight, Q bias,
K weight, V weight, rope, position_ids의 9개다.
Q/K/V/hidden의 4개 공개 출력이 이 입력 계약과 짝을 이룬다.

자체 deployment는 다음 인자 표현으로 해당 checkpoint 상수를 함수에 넘긴다.

```json
{"constant_tensor": "model.layers.0.self_attn.k_proj.bias"}
```

`DescriptorLowering`은 `CheckpointCatalog`에서 텐서를 찾고 `Tensor::copy_elements`로 읽는다.
상수 arena는 소스 linear-memory와 연산 workspace 뒤의 256B 정렬 주소에서 시작한다.
같은 이름은 한 번 배치하고 호출 word에는 그 linear-memory 오프셋을 쓴다.
상수 바이트는 자체 EDF의 `weight_block.block.buffer`에 들어간다.
정수 위치와 BF16 값은 원본 checkpoint 바이트를 유지한다.

## 4. 소스와 타깃의 연결

`SourcePlan::discover`는 NPU 호출 힌트와 직접 호출 closure를 읽는다.
`compile_marked`와 native idiom lowering이 선택된 소스 본문을 AArch64/TUC로 생성한다.
`native_task::emit_callable`은 포트 주소를 소스 linear-address 공간으로 연결한다.
`EdfStage::write_file`과 자체 FXB writer가 생성한 PE와 텐서 결선을 저장한다.
`CheckpointExportPlan`의 변환은 소스가 요청한 affine·alias 피연산자를 생성한다.
checkpoint export는 모델의 LICENSE와 NOTICE도 모델 디렉터리에 동봉한다.

현재 전단 입력은 `/mnt/build/polytime-goal2-qwen/layout-canonical.json`이다.
23개 stage는 원형 EDF의 입력·출력 ordinal과 bucket을 참조한다.
공개 포트 수는 first 9/4, mid 16/4, last 9/1, prefill attention 8/1, decode attention 10/1이다.
공개 Q/K/V와 attention cache scatter를 분리한 소스 함수가 이 계약을 소비한다.
행렬 bank 및 dtype의 실제 출력은 `TRF_DPE_ROWS.md`, 호출 word는 `QWEN_CALL_ABI.md`에 기록한다.

## 5. 장치 cache 갱신 alias

EDF 최상위 `copies`는 `{장치 입력 tensor id: 갱신 tensor id}`다.
`nodes[].Copy`의 Host↔Dram 전송과 `copies`의 장치 메모리 alias는 각각 별도 필드다.
원형 decode EDF `3476f596a0b1cfa91c102191cb3356d4`의 두 쌍은 `437→497`, `554→588`이다.
공개 출력은 weighted V 하나이고, 두 갱신 tensor는 내부 Npu task의 출력으로 연결된다.
입력과 갱신 tensor의 `task_data.io_block_map`은 같은 block, offset, size를 공유한다.
입력 포트의 mutable 플래그는 이 갱신 관계를 loader에 전달한다.

`TargetContract`는 전체 `placeholders`, `copies`, `task_inputs/task_outputs`, `io_block_map`을 반환한다.
각 `TargetPort.updated_tensor_index`는 장치 입력 id로 `copies`를 조회한 결과다.
`mutable`은 입력 signature의 bool과 장치 입력 id의 `copies` 존재 여부를 함께 읽는다.
`public_tensor_index`와 `device_tensor_index`는 Host 포트와 실제 Npu binding을 각각 가리킨다.
`host_shape/device_shape`, `device_physical`, `copy.fragments_by_chip`는 논리·물리 계약을 따로 보존한다.

자체 `EdfStage::write_file`은 mutable 입력마다 고유한 갱신 Dram id를 생성한다.
갱신 placeholder는 원본 장치 placeholder를 이어받고, 같은 allocation range를 사용한다.
그 id를 task output binding에 추가하고 `copies[source]=updated`를 저장한다.
공개 출력 배열은 source deployment의 공개 출력 순서를 유지한다.
구현 위치는 `contrib/polytime-fxb-compiler/src/edf.rs`의 입력 루프와 alias 루프다.

## 6. b7 loader가 읽는 세 조건

원형 ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
ELF의 `.text` 가상 주소는 파일 offset+0x1000, `.rodata`는 파일 offset과 같다.
mutable 조건 문자열은 `.rodata` 0x572d28에서 시작한다.
VA 0x821e130은 `copies` lookup을 호출하고 0x821e135에서 결과의 존재를 bool로 만든다.
0x821e14f는 descriptor+0x198의 mutated bool과 XOR한다.
0x821e155의 분기는 두 bool이 같은 값을 갖는 경로를 선택한다.
동일 흐름의 배열 루프는 0x821de1c→0x821de3b→0x821de43이다.

다음 명령은 문자열과 분기를 원형 ELF에서 다시 읽는다.

```sh
rg -a -b -o 'mutated|copies.get' /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x821e126 --stop-address=0x821e1a9 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

포트 연결에는 전체 수와 방향별 수도 들어간다.
VA 0x2796730..0x2796786은 EDF 입력·출력 길이를 합치고, 0x2796833은 operand layout 길이와 비교한다.
오류 문구 시작은 `.rodata` 0x57eb7e, 작성 경로는 VA 0x27968df다.
VA 0x2786b4b와 0x2786b54는 layout 입력 수와 출력 수를 EDF 각각의 수와 비교한다.
이 오류 문구는 `.rodata` 0x57eb3b, 작성 경로는 VA 0x2788597이다.
두 포트 방향과 mutable alias를 한 계약으로 생성하는 이유가 이 세 분기에 담겨 있다.

```sh
objdump -d --start-address=0x27869e2 --stop-address=0x2786b5d /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2796720 --stop-address=0x27968f0 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

`furiosa_llm/api.py:339`는 명시 `--fxb`를 v3 초기화로 전달한다.
v3 초기화의 431행은 HF config에서 model metadata를 만들고, 455행은 pipeline metadata를 빈 배열로 둔다.
481행은 FXB 경로를 native engine에 전달한다. 레거시 artifact의 stage 간 연결은 EDF 공개 계약과 역할로 재구성한다.
공개 Q/K/V와 fused query/cache 계약의 선택은 native operand layout의 실행 순서 설정과 함께 읽는다.

## 7. v3 실행 순서 키와 Qwen2 실행 분기

FXB manifest의 최상위 `extras.wtl` bool이 native 실행 순서를 선택한다.
별도 Q/K/V getter를 선택하는 값은 다음과 같다.

```json
{"extras": {"wtl": false}}
```

원형 parser VA 0x2b53700은 manifest를 읽는다. `extras` 필드 분기는 0x2b53a54다.
0x2b53d8c는 해당 object를 읽고 0x2b53daa..0x2b53dcd가 stack 0x58..0x98에 보관한다.
0x2b5508b..0x2b550b0은 이 object를 stack 0x4f0..0x508에 옮긴다.
0x2b54d91..0x2b54dc0은 결과 stack 0x240..0x268에 저장한다.
결과 base 0x150에서 object의 offset은 0xf0다.
FXB read VA 0x27229b0은 `.rodata` 0x5e3196의 `manifest.json`을 읽는다.
0x2722af9..0x2722b0a는 manifest 결과를 외부 결과+0x48로 옮긴다.
v3 초기화 0x289e5a5..0x289e5c5는 외부 결과를 context+0x618에서 보관한다.
그러므로 `extras` object 위치는 context+0x618+0x48+0xf0=0x750이다.

VA 0x289e6ac는 기본 bool을 1로 두고, 0x289e6c4에서 `wtl` 키를 조회한다.
0x289e793..0x289e7a7은 JSON bool을 읽고, 0x289e7aa는 context+0x340e에 저장한다.
0x28a18a0은 그 실행 순서 bool을 다음 생성 경로에 전달한다.
`extras.wtl`을 생략한 canonical 23 EDF 묶음은 first 입력9에서 입력10을 요청했다.
현재 VM의 b7 출력 위치는 `npu_module.rs:137:40`, 배열 길이9와 요청 index10이다.
그 출력은 `/mnt/build/polytime-goal2-qwen/canonical-loader.log`에 보관한다.
이 결과는 WTL 기본 경로와 first의 fused cache 입력 계약을 연결한다.

```sh
objdump -d --start-address=0x2b53a54 --stop-address=0x2b53dd7 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x289e6ac --stop-address=0x289e7b1 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

`extras.wtl`은 모델 포트와 checkpoint 값에 독립적인 serving manifest metadata다.
소스 연산과 PE 생성은 PolyASM 함수 본문을 따라가고, 이 키는 loader의 연결 순서를 선택한다.
자체 `ManifestIdentity.extras`와 `FxbManifest.extras`는 `BTreeMap<String, JsonValue>`로 이를 담는다.
`read_manifest_identity`는 loader JSON의 `extras` object를 읽고 `plan_manifest`가 FXB에 전달한다.
`FxbManifest::to_json_bytes`는 최상위 `extras`를 JSON object로 저장한다.
canonical loader 입력은 `/mnt/build/polytime-goal2-qwen/loader-canonical.json`이다.

실제 b7 Qwen2의 `extras.wtl=false` 실행은 `engine/model/archs/llama.rs:88`에 도달했다.
그 지점의 출력은 `Llama only supports WTL execution mode`다.
원형 VA 0x28b4129는 model context+0x4a0을 1과 비교한다.
0x28b4130의 분기는 0x28c2035로 이어지고 `.rodata` 0x5ebda0의 오류 문구를 생성한다.
현재 VM 출력은 `/mnt/build/polytime-stage2-own-qwen-fxb-vm/trace/canonical-loader-wtlfalse.log`에 보관한다.
이 실행 결과에 따라 b7 공통 Llama 경로의 Qwen2 serving 계약은 WTL 입력·출력과 cache 연결을 사용한다.
자체 manifest의 bool 전달과 EDF 계약 reader는 구현을 마쳤고, 별도 Q/K/V 실행에는 이 architecture 분기를 함께 맞춘다.
