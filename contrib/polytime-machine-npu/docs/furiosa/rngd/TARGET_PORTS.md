# EDF public tensor와 source 포트

`contrib/polytime-fxb-compiler/src`의 `read_edf`는 EDF의 공개 포트 순서·논리 형상, private task binding, Copy 조각, 장치 block을 결과 구조체 하나에 담는다. `DescriptorLowering::read`는 stage의 원형 EDF 경로 키와 포트 항목의 원형 ordinal 키로 source deployment의 포트를 만든다. 두 키의 이름은 아래 둘째 `rg` 명령이 출력한다.

EDF의 시작은 `[u64 LE CBOR 길이][CBOR payload]`이고 binary arena가 payload 범위와 분리된다. Reader는 byte arena의 file span을 보존한다.

| `read_edf` 결과 필드 | EDF 소유 구조 |
|---|---|
| `inputs`, `outputs` | 공개 tensor ID 배열 |
| `chip_count`, `clusters_per_chip` | Npu `task_binaries_map.binary_shape` |
| `task_inputs`, `task_outputs` | Npu `task_data` private bindings |
| `io_blocks`, `io_block_map` | device allocation 크기·kind·offset |
| `weight_block`, `dram_stack_blocks` | 상수·stack 배치 |
| `copies`, `copy_nodes` | tensor alias와 Host↔Device 전송 조각 |
| `placeholders`, `node_order` | tensor metadata와 실행 노드 |

공개 입력 ID는 Host→Device Copy의 input을 지정하고 Copy output은 device tensor ID다. 공개 출력은 Device→Host Copy의 output을 지정한다. `TargetPort.binding`은 같은 device tensor ID의 private task binding을 연결한다. 논리 형상은 signature `original_tensor`를 사용하고, signature 밖의 포트는 Host placeholder 형상을 사용한다. Name은 Host placeholder를 우선하며 빈 이름은 device name을 사용한다.

```json
{"<원형 EDF 경로 키>":"objects/first128.edf",
 "inputs":[{"<원형 ordinal 키>":0,"name":"embedding_table"}],
 "outputs":[{"<원형 ordinal 키>":3,"name":"hidden_states"}]}
```

원형 EDF 경로의 상대 기준은 layout 디렉터리다. 원형 ordinal 키 값은 입력·출력별 public ordinal이다. `object_port`의 기본값은 같은 ordinal이다. Source `arguments`의 `{"input":0}`, `{"output":0}`, 정수, `{"f32":0.000001}`은 각각 포인터·포인터·정수 word·FP32 word다. 체크포인트 상수·mutable alias·원본 좌표는 [TARGET_ALIASES.md](TARGET_ALIASES.md), Source와 PE의 결합은 [SOURCE_OBJECT_BINDING.md](SOURCE_OBJECT_BINDING.md), artifact graph는 [KERNELWISE_SERVE.md](KERNELWISE_SERVE.md)를 따른다.

```sh
rg -n 'fn read_edf|pub struct TargetPort' contrib/polytime-fxb-compiler/src
rg -n 'get\("[a-z_]+"\)' contrib/polytime-fxb-compiler/src/descriptor.rs
```
