# ResidentProgram의 입력 상주와 출력 재사용

`contrib/polytime-machine-npu/src/runtime/resident.rs`의 `InputResidency`는 입력 포트가 장치 allocation을 고르는 규칙이다. Tensor 주소·layout 소유는 [RESIDENT_MEMORY.md](RESIDENT_MEMORY.md)에 있다.

| `InputResidency`        | 선택하는 값                                        |
| ----------------------- | -------------------------------------------------- |
| `ReadOnly`              | 주소에 묶인 상수·일치하는 allocation               |
| `HostUpdated`           | guest byte와 generation이 맞는 allocation 또는 H2D |
| `Mutable`               | PE가 갱신하는 입력과 guest byte 사본               |
| `DeviceResident`        | 같은 generation·Copy 배치의 출력 allocation        |
| `DeviceResidentMutable` | 같은 조건의 PE 갱신 입력 allocation                |

`can_reuse_device_input`은 guest identity, generation, 물리 크기, `covers_prefix`, 출력 padding 상태를 결합한다. `can_defer_output`은 출력의 독립 할당 조건을, `holds_output`은 활성 I/O block과 tensor allocation의 물리 주소 동등을 계산한다. `record_device_outputs`는 실행 결과의 generation·buffer 연결을 기록한다. `record_host_contents`는 D2H로 guest에 전달한 byte를 보관한다.

## 독립 출력과 영 값

출력 할당은 활성 입력의 chip·주소를 `occupied` 집합으로 보호한다. 같은 guest 주소의 호환 layout에서 빈 buffer를 고르고 부족한 크기에는 필요 크기의 buffer를 할당한다. EDF의 동일 I/O block 포트는 같은 device 주소를 사용한다.

`zero_padded_prefix`는 host prefix와 영 byte 꼬리를 하나의 tensor 값으로 표현한다. 공통 prefix가 같고 길이 차이의 byte가 모두 0이면 generation이 유지된다. 사용 범위 밖 물리 allocation은 HBM 영 값으로 채운다. 활성 prefix 끝에서 할당 끝까지의 구간과 PE 출력 범위 밖 구간도 Copy 좌표로 지운다. `zero_tail_after`는 알려진 영 꼬리의 시작 byte를 기록한다. `clear_chunks`는 영 buffer의 크기만큼 HBM copy를 나누며 각 4096-byte host page의 실제 backing을 생성한다.

```sh
rg -n 'enum InputResidency|fn can_reuse_device_input|fn can_defer_output|fn holds_output|fn record_device_outputs|fn record_host_contents|zero_tail_after|fn clear_chunks' contrib/polytime-machine-npu/src/runtime/resident.rs
```
