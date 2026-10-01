# ResidentProgram의 HBM tensor 소유권

`contrib/polytime-machine-npu/src/runtime/resident.rs::ResidentProgram`은 `FxbArchive`, chip별 `RngdSession`, stage 이미지·상수·stack, I/O tensor buffer, guest byte 상태를 소유한다. `load(archive,stage_members,sessions)`에서 EDF의 `chip_count`는 session 수와 같고 `clusters_per_chip`은 각 session의 PE group 수와 같다. Stage 배열 ordinal i의 task ID는 i+1이다.

| EDF 대상 | HBM 할당·자료 소유 |
|---|---|
| PE 프로그램 | `TaskImage.bytes.length`, `load_alignment`, `entry_offset`; `upload_file`·`load_task` |
| 상수 | `ConstantArena::chip_copy`의 chip별 Copy fragment와 block kind |
| stack | `(stack ordinal,kind)`별 EDF 최대 크기의 chip 공통 pool |
| I/O block | EDF block 크기·kind와 공개 포트 binding |
| 영 값 buffer | chip별 기본 4 MiB; padding·allocation clear의 HBM 원본 |

`NpuDramShared`는 `allocate_shared`를, 일반 DRAM은 `allocate`를 사용한다. PE 주소·DMA 주소식은 [RUNTIME_HBM_ADDRESS.md](RUNTIME_HBM_ADDRESS.md)에 있다.

## 포트와 layout

각 `ResidentStage`는 입력·출력 `Arc<Vec<ResidentPort>>`를 소유한다. `resident_port`는 private task `binding`, 물리 `layout.size/shared/fragments`, chip별 `transfers/downloads`, padding, 공개 tensor 독립 할당 속성 `reusable`을 만든다. 출력 Copy는 host·device 방향을 바꿔 입력과 같은 정규형으로 다룬다. `standalone`은 binding offset 0을 요구한다.

`TensorLayout::accepts`는 물리 크기 동등, shared 허용 관계, 모든 chip의 Copy fragment 동등을 계산한다. `covers_prefix`는 요청 host prefix의 모든 byte가 보유 fragment의 같은 `device_offset−host_offset` 값으로 덮이는지를 계산한다. 보유 `(host0,device64,len16)`은 요청 `(host4,device68,len8)`을 수용한다. 요청 `(host4,device72,len8)`은 다른 HBM 배치를 요구한다.

`InputPort.identity`와 `OutputPort.identity`는 안정적인 guest tensor 주소다. 0은 stage fallback 할당을 뜻한다. 그 밖의 주소는 `tensors: BTreeMap<u64,Vec<TensorAllocation>>`의 키이며 하나의 주소가 여러 Copy layout을 가질 수 있다. `generations`는 주소별 장치·host 내용 관계를, `host_contents`는 host byte prefix를 보관한다.

| `InputResidency` | 선택하는 값 |
|---|---|
| `ReadOnly` | 주소에 묶인 상수·일치하는 allocation |
| `HostUpdated` | guest byte와 generation이 맞는 allocation 또는 H2D |
| `Mutable` | PE가 갱신하는 입력과 guest byte 사본 |
| `DeviceResident` | 같은 generation·Copy 배치의 출력 allocation |
| `DeviceResidentMutable` | 같은 조건의 PE 갱신 입력 allocation |

`can_reuse_device_input`은 guest identity, generation, 물리 크기, `covers_prefix`, 출력 padding 상태를 결합한다. `can_defer_output`은 출력의 독립 할당 가능성을, `holds_output`은 활성 I/O block과 tensor allocation의 물리 주소 동등을 계산한다. `record_device_outputs`는 실행 결과의 generation·buffer 연결을 기록한다. `record_host_contents`는 D2H로 guest에 전달한 byte를 보관한다.

## 독립 출력과 영 값

출력 할당은 활성 입력의 chip·주소를 `occupied` 집합으로 보호한다. 같은 guest 주소의 호환 layout에서 비점유 buffer를 고르고 필요 크기의 buffer를 추가한다. EDF의 동일 I/O block 포트는 같은 device 주소를 사용한다.

`zero_padded_prefix`는 host prefix와 영 byte 꼬리를 하나의 tensor 값으로 표현한다. 공통 prefix가 같고 길이 차이의 byte가 모두 0이면 generation이 유지된다. 미사용 물리 allocation은 HBM 영 값으로 채운다. 줄어든 활성 prefix의 제외 구간과 PE 출력의 비활성 구간도 Copy 좌표로 지운다. `zero_tail_after`는 알려진 영 꼬리의 시작 byte를 기록한다. `clear_chunks`는 영 buffer의 크기만큼 HBM copy를 나누며 각 4096-byte host page의 실제 backing을 생성한다.

```sh
rg -n 'fn load|struct TensorLayout|fn accepts|fn covers_prefix|fn record_device_outputs|fn record_host_contents|zero_tail_after' contrib/polytime-machine-npu/src/runtime/resident.rs
```

Copy·worker·argv 관계는 [RESIDENT_TRANSFERS.md](RESIDENT_TRANSFERS.md), 호출 포트 변환은 [GATEWAY_RESIDENT.md](GATEWAY_RESIDENT.md)를 따른다.
