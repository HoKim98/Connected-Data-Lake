# ResidentProgram의 HBM tensor 소유권

`contrib/polytime-machine-npu/src/runtime/resident.rs::ResidentProgram`은 `FxbArchive`, chip별 `RngdSession`, stage 이미지·상수·stack, I/O tensor buffer, guest byte 상태를 소유한다. `load(archive,stage_members,sessions)`에서 EDF의 `chip_count`는 session 수와 같고 `clusters_per_chip`은 각 session의 PE group 수와 같다. Stage 배열 ordinal i의 task ID는 i+1이다.

| EDF 대상     | HBM 할당·자료 소유                                                                    |
| ------------ | ------------------------------------------------------------------------------------- |
| PE 프로그램  | `TaskImage.bytes.length`, `load_alignment`, `entry_offset`; `upload_file`·`load_task` |
| 상수         | `ConstantArena::chip_copy`의 chip별 Copy fragment와 block kind                        |
| stack        | `(stack ordinal,kind)`별 EDF 최대 크기의 chip 공통 pool                               |
| I/O block    | EDF block 크기·kind와 공개 포트 binding                                               |
| 영 값 buffer | chip별 기본 4 MiB; padding·allocation clear의 HBM 원본                                |

`NpuDramShared`는 `allocate_shared`를, 일반 DRAM은 `allocate`를 사용한다. PE 주소·DMA 주소식은 [RUNTIME_HBM_ADDRESS.md](RUNTIME_HBM_ADDRESS.md)에 있다.

## 포트와 layout

각 `ResidentStage`는 입력·출력 `Arc<Vec<ResidentPort>>`를 소유한다. `resident_port`는 private task `binding`, 물리 `layout.size/shared/fragments`, chip별 `transfers/downloads`, padding, 공개 tensor 독립 할당 속성 `reusable`을 만든다. 출력 Copy는 host·device 방향을 바꿔 입력과 같은 정규형으로 다룬다. `standalone`은 binding offset 0을 요구한다.

`TensorLayout::accepts`는 물리 크기 동등, shared 허용 관계, 모든 chip의 Copy fragment 동등을 계산한다. `covers_prefix`는 요청 host prefix의 모든 byte가 보유 fragment의 같은 `device_offset−host_offset` 값으로 덮이는지를 계산한다. 보유 `(host0,device64,len16)`은 요청 `(host4,device68,len8)`을 수용한다. 요청 `(host4,device72,len8)`은 다른 HBM 배치를 요구한다.

`InputPort.identity`와 `OutputPort.identity`는 안정적인 guest tensor 주소다. 0은 stage fallback 할당을 뜻한다. 그 밖의 주소는 `tensors: BTreeMap<u64,Vec<TensorAllocation>>`의 키이며 주소 하나가 Copy layout 여러 개를 가진다. `generations`는 주소별 장치·host 내용 관계를, `host_contents`는 host byte prefix를 보관한다. 입력 상주 종류와 출력 재사용은 [RESIDENT_REUSE.md](RESIDENT_REUSE.md), Copy·worker·argv 관계는 [RESIDENT_TRANSFERS.md](RESIDENT_TRANSFERS.md), 호출 포트 변환은 [GATEWAY_RESIDENT.md](GATEWAY_RESIDENT.md)를 따른다.

```sh
rg -n 'fn load|struct TensorLayout|fn accepts|fn covers_prefix|fn resident_port' contrib/polytime-machine-npu/src/runtime/resident.rs
```
