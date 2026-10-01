# EDF public tensor 계약과 source 포트

`contrib/polytime-fxb-compiler/src/target_contract.rs::read_edf`는 EDF의 공개 포트 순서·논리 shape, private task binding, Copy 조각, 장치 block을 `TargetContract`에 담는다. `DescriptorLowering::read`는 `stages[].target_contract`와 `contract_port`로 source deployment의 포트를 만든다.

EDF의 시작은 `[u64 LE CBOR 길이][CBOR payload]`이고 binary arena가 payload 범위와 분리된다. Reader는 byte arena의 file span을 보존한다.

| `TargetContract` 필드 | EDF 소유 구조 |
|---|---|
| `inputs`, `outputs` | 공개 tensor ID 배열 |
| `chip_count`, `clusters_per_chip` | Npu `task_binaries_map.binary_shape` |
| `task_inputs`, `task_outputs` | Npu `task_data` private bindings |
| `io_blocks`, `io_block_map` | device allocation 크기·kind·offset |
| `weight_block`, `dram_stack_blocks` | 상수·stack 배치 |
| `copies`, `copy_nodes` | tensor alias와 Host↔Device 전송 조각 |
| `placeholders`, `node_order` | tensor metadata와 실행 노드 |

공개 입력 ID는 Host→Device Copy의 input을 지정하고 Copy output은 device tensor ID다. 공개 출력은 Device→Host Copy의 output을 지정한다. `TargetPort.binding`은 같은 device tensor ID의 private task binding을 연결한다. 논리 shape는 signature `original_tensor`를 사용하고, signature가 생략한 포트는 Host placeholder shape를 사용한다. Name은 Host placeholder를 우선하며 빈 이름은 device name을 사용한다.

```json
{"target_contract":"objects/first128.edf",
 "inputs":[{"contract_port":0,"name":"embedding_table"}],
 "outputs":[{"contract_port":3,"name":"hidden_states"}]}
```

`target_contract`의 상대 경로 기준은 layout 디렉터리다. `contract_port`는 입력·출력별 public ordinal이다. `object_port`의 기본값은 같은 ordinal이다. Source `arguments`의 `{"input":0}`, `{"output":0}`, 정수, `{"f32":0.000001}`은 각각 포인터·포인터·정수 word·FP32 word다.

## 체크포인트와 mutable alias

공개 포트 밖의 상수는 `{"constant_tensor":"model.layers.0.self_attn.k_proj.bias"}`처럼 checkpoint 이름으로 지정한다. `CheckpointCatalog`는 safetensors tensor의 dtype·shape·file span을 제공한다. 같은 이름은 하나의 linear-memory offset을 공유한다. 상수 arena 시작 주소는 source memory와 scratch 끝의 256-byte 정렬값이다.

EDF `copies`는 device tensor ID의 갱신 alias를, `nodes[].Copy`는 전송 동작을 나타낸다. Qwen decode의 갱신 관계는 `437→497`, `554→588`이고 각 쌍은 같은 block·offset·size를 사용한다. 공식 decode EDF의 task output은 weighted V 하나이고 갱신 id 497·588은 `io_block_map`에만 있다. `updated_tensor_index=copies[device_tensor_index]`는 입력의 mutable 속성과 갱신 tensor를 결합한다. 자체 EDF writer(`polytime-fxb-compiler/src/edf.rs`)도 갱신 id를 입력과 같은 block 구간으로 `io_block_map`에만 둔다.

## 원본 모델 좌표

| Qwen 역할 | EDF member |
|---|---|
| first T128 | `7482236ed330efa3c9df12377cc7f3a5.edf` |
| mid T128 | `b0377e65585f5c0f9658b0978b5ddf50.edf` |
| last T128 | `3aa4aab44071be8cb22388260eee3ea3.edf` |
| prefill A1024 | `d881ed2c7a76f4ec72ec0074ddfc2c9c.edf` |
| decode A1024 | `3476f596a0b1cfa91c102191cb3356d4.edf` |

원본 ZIP은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`이다. First/mid/last 공개 입력·출력 수는 `9/4`, `16/4`, `9/1`; prefill/decode는 `8/1`, `10/1`이다. 설치 b7 ELF의 `0x821e130`은 alias map을 읽고 `0x821e14f`는 descriptor mutable bit와 결합한다. `0x2796730`은 operand layout 길이와 공개 포트 합계를 대조하고 `0x2786b4b`·`0x2786b54`는 방향별 수를 읽는다.

```sh
RNGD_ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x821e126 --stop-address=0x821e1a9 "$RNGD_ELF"
objdump -d -Mintel --start-address=0x27869e2 --stop-address=0x2786b5d "$RNGD_ELF"
rg -n 'fn read_edf|updated_tensor_index|contract_port' contrib/polytime-fxb-compiler/src
```

Source와 PE의 결합은 [SOURCE_OBJECT_CONTRACT.md](SOURCE_OBJECT_CONTRACT.md), artifact graph는 [KERNELWISE_SERVE.md](KERNELWISE_SERVE.md)를 따른다.
