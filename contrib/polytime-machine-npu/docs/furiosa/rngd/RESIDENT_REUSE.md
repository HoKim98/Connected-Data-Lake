# ResidentProgram의 입력 상주와 출력 재사용

`contrib/polytime-machine-npu/src/runtime/resident.rs`의 `InputResidency`는 입력 포트가 장치 allocation을 고르는 규칙이다. Tensor 주소·layout 소유는 [RESIDENT_MEMORY.md](RESIDENT_MEMORY.md)에 있다.

| `InputResidency`        | 선택하는 값                                        |
| ----------------------- | -------------------------------------------------- |
| `ReadOnly`              | 주소에 묶인 상수·일치하는 allocation               |
| `HostUpdated`           | guest byte와 generation이 맞는 allocation 또는 H2D |
| `Mutable`               | PE가 갱신하는 입력과 guest byte 사본               |
| `DeviceResident`        | 같은 generation·Copy 배치의 출력 allocation        |
| `DeviceResidentMutable` | 같은 조건의 PE 갱신 입력 allocation                |

`can_reuse_device_input`은 guest identity, generation, 물리 크기, `covers_prefix`, 출력 padding 상태를 결합한다. `can_defer_output`은 출력의 독립 할당 조건을, `holds_output`은 활성 I/O block과 tensor allocation의 물리 주소 동등을 계산한다. `record_device_outputs`는 실행 결과의 generation·buffer 연결을 기록한다. `record_host_contents`는 D2H로 guest에 전달한 byte 가운데 앞선 호출이 `HostUpdated`·`Mutable` 입력으로 비교한 identity의 byte를 보관한다(guest가 표본만 뽑는 logits에는 host 사본이 0개다). `ResidentProgram::load`는 모든 stage의 같은 tensor layout을 하나의 layout으로 묶고, `TensorLayout::accepts`는 spans를 공유한 두 layout을 fragment 비교 없이 받는다.

## 독립 출력과 영 값

출력 할당은 활성 입력의 chip·주소를 `occupied` 집합으로 보호한다. 호출이 앞 호출과 같은 입력 buffer를 묶으면 정렬된 `occupied`는 앞 호출의 것을 그대로 쓴다(`ResidentStage::occupied`). 같은 guest 주소의 호환 layout에서 빈 buffer를 고르고 부족한 크기에는 필요 크기의 buffer를 할당한다. EDF의 동일 I/O block 포트는 같은 device 주소를 사용한다. lazy가 꺼진 호출에서 `DIRECT_OUTPUT_BYTES`(4 KiB) 이상의 출력이 호출의 다른 포트와 떨어져 있고 그 다운로드가 host byte 전체를 덮으면(`ResidentProgram::downloads_cover`), 그 출력은 stage host scratch 대신 guest byte로 바로 내려받고 뒤 복사는 0번이다. 같은 호출에서 `DIRECT_OUTPUT_BYTES` 이상의 mutable 입력이 호출의 다른 포트와 떨어져 있으면, 장치가 다시 쓴 행은 그 입력의 guest byte로 바로 내려받고 나머지 byte는 호출이 읽은 그대로 남는다. 그 입력의 호출 전 host 복사와 호출 뒤 복사는 0번이다. 호출의 포트 범위(주소, byte 수)가 그 stage 앞 호출의 것과 같으면 다른 포트와 만나는 포트는 앞 호출이 정한 그대로이고, 범위 정렬은 0번이다(`Execution::meets`).

`zero_padded_prefix`는 host prefix와 영 byte 꼬리를 하나의 tensor 값으로 표현한다. 공통 prefix가 같고 길이 차이의 byte가 모두 0이면 generation이 유지된다. 사용 범위 밖 물리 allocation은 HBM 영 값으로 채운다. 활성 prefix 끝에서 할당 끝까지의 구간과 PE 출력 범위 밖 구간도 Copy 좌표로 지운다. `zero_tail_after`는 알려진 영 꼬리의 시작 byte를 기록한다. `clear_chunks`는 영 buffer의 크기만큼 HBM copy를 나누며 각 4096-byte host page의 실제 backing을 생성한다.

## 상수 입력의 쓰기 감시

`ReadOnly` 입력은 host byte에 쓰기가 닿기 전까지 장치 allocation을 그대로 쓴다. `runtime/write_watch.rs::WriteWatch::take_written_many`가 한 호출의 모든 `ReadOnly` 범위에 대해 그 범위의 앞 관찰 뒤 쓰기를 답하고, 쓰기가 닿은 입력은 `HostUpdated` 비교로 간다. 범위의 첫 관찰은 쓰기로 답한다. 적재의 재실행이 파일 상수의 live 범위를 처음 관찰하므로([GATEWAY_ADMISSION.md](GATEWAY_ADMISSION.md)), 서빙의 첫 호출은 그 범위의 장치 allocation을 그대로 쓴다. `ResidentProgram::load`는 통지형 감시를 먼저 열고, full userfaultfd 권한을 가진 process가 그 감시를 쓴다. 그 밖의 process는 page walk 감시를 연다.

| 감시                     | 보호                                                      | 쓰기의 기록                                                                                                                                | 쓰기 0개 호출의 비용                                                           |
| ------------------------ | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------ |
| 통지형 (`open_notified`) | userfaultfd 동기 write protection, kernel mode fault 포함 | 감시 thread가 fault page를 기록하고 보호를 풀어 writer를 깨운다. 제거 event는 그 범위를, unmap·이동 event는 그 범위와 등록 해제를 기록한다 | 범위 조회만                                                                    |
| page walk (`open`)       | userfaultfd 비동기 write protection                       | kernel이 보호를 풀고, `PAGEMAP_SCAN`이 쓰인 page를 찾아 다시 보호한다                                                                      | 감시 범위 전체의 page walk (GptOssModel 호출의 458 입력 12.6 GB에 0.56-2.5 ms) |

통지형 감시의 take는 기록된 page run에 새 epoch를 찍고 그 page를 다시 보호한다. 감시 thread는 page를 기록한 뒤 writer를 깨우므로, take가 비운 기록 밖에 쓰기 가능한 page는 0개다.

통지형 감시는 take가 찍은 page run을 epoch과 함께 `STAMPS`개까지 보관한다. stage는 앞 호출의 감시 범위와 그 호출이 쓰기로 답한 범위를 기록하고(`Quiet`), 다음 호출에서 그 뒤에 찍힌 run(`WriteWatch::runs_since`, `QUIET_RUNS`개까지)이 page에 닿은 범위와 앞 호출이 쓰기로 답한 범위만 take한다. 나머지 범위는 쓰기 0개로 답한다. mapping이 떠난 run이 있거나 run이 `QUIET_RUNS`개를 넘으면 모든 범위를 take한다.

`HOT_CALLS`번 연속한 호출에서 쓰기로 답한 범위는 감시를 떠난다(`WriteWatch::release`): 그 page는 쓰기 가능한 채로 남아 token마다의 fault와 다시 보호가 0번이고, 그 입력은 호출마다 `HostUpdated` 비교로 간다. 다른 관찰 범위가 닿는 page는 보호를 유지하고, 풀린 page에 닿는 범위의 take는 그 page를 다시 보호하고 그 호출을 쓰기로 답한다. Notified take는 stage마다 앞 호출이 쓰기 0번으로 답한 범위가 닿는 page만 다시 보호한다(`WriteWatch::live`): 그 밖의 쓰인 page는 풀린 page에 들어 쓰기 가능한 채로 남고, guest의 다음 쓰기는 fault 0번, take는 다시 보호 0번이다. 앞 호출이 쓰기로 답한 범위는 다음 호출에서 언제나 take로 간다. Notified watch가 `HOT_FAULTS`번의 take에서 쓰기로 만난 page는 감시를 영구히 떠난다(`WriteWatch::hot_parts`): 그 page는 쓰기 가능한 채로 남아 fault와 다시 보호가 0번이고, 그 page에 놓인 감시 범위는 호출마다 그 page 위의 byte를 앞 호출이 남긴 사본(`ResidentProgram::edge_contents`)과 비교해 다르면 쓰기로 답한다. Page를 hot으로 만든 take는 그 run에 stamp를 찍어, 그 앞에 관찰한 범위는 한 번 쓰기로 답하고, hot epoch가 움직인 뒤 stage의 첫 호출은 그 범위가 그곳에 담은 byte를 기록한다. Stage는 읽기 전용 입력을 hot 범위와 감시 범위로 나눈 앞 호출의 분할을 hot 횟수가 그대로인 동안 다시 쓴다(`ResidentStage::split`, `ResidentProgram::hot_version`): 그 호출의 hot 횟수 조회는 0번이고, 쓰기 0번으로 답한 감시 범위 가운데 hot 횟수에 든 범위만 그 횟수를 떠난다.

앞 관찰 뒤 쓰기가 0번인 `ReadOnly` 입력은 그 stage의 앞 호출이 묶은 장치 buffer를 그대로 묶는다(`ResidentStage::kept`). 입력 port마다 한 묶음이 identity, host byte 범위, `kept_epoch`, block 번호, 첫 chip의 buffer, chip마다의 buffer를 담아, 묶음 하나를 읽고 그 block을 묶는다. 그 identity의 allocation, generation, 현재 buffer를 바꾸는 경로(`release`, `retire`, `invalidate`, `relayout_mutable_input`, 비교 입력의 generation, 출력 buffer 선택, 출력과 mutable 입력의 generation, padding 정리)는 `touch`로 `kept_epoch`를 올리고, 올라간 epoch는 그 앞의 묶음을 모두 끝낸다.

```sh
rg -n 'enum InputResidency|fn can_reuse_device_input|fn can_defer_output|fn holds_output|fn record_device_outputs|fn record_host_contents|zero_tail_after|fn clear_chunks' contrib/polytime-machine-npu/src/runtime/resident.rs
rg -n 'fn open_notified|fn take_written_many|fn take_notified|fn runs_since|fn resolve' contrib/polytime-machine-npu/src/runtime/write_watch.rs
```
