# Gateway 적재 조건·상주·FXB 캐시

Gateway는 정적 이식성 조건을 충족하는 힌트 콜리를 binding으로 연결하고, warm-up에서 관측한 bucket 중 차등 실행 결과가 CPU 결과와 일치하는 bucket을 NPU에서 실행한다. 나머지 bucket은 CPU 본문을 실행한다.

## 정적 이식성 조건

`polytime-fxb-compiler/src/source.rs::SourcePlan::admissions`가 콜리 폐포의 `ClosureIssue`를 기록하고 `hinted.rs::hinted_callees`가 issue 0개 콜리를 binding한다. `discover_for(image, Architecture)`가 힌트 대상 장치를 고른다.

| 항목 | 기록 사유 |
|---|---|
| `CallIndirect`, `FunctionAddress` | 장치 코드 공간 밖의 호출 대상 |
| `CallIndirectHost`, `EpipeRunHost`, `RuntimeWork*`, `Packet*` | host 서비스 |
| `Atomic*` | host 스레드와의 일관성 |
| `DataAddress` | read-only 구간 밖의 relocation 주소 |
| 폐포 안의 아키텍처 요청 | 중첩 offload |

## 관측과 포착 (`offload.rs::observe`)

관측 단계의 binding은 CPU 본문을 실행하고, bucket마다 첫 호출을 trace하며 port 단위로 host 입력 byte를 포착한다. 힌트 호출 진입 지점은 바로 앞 힌트 호출의 관측 port(callee가 전체를 덮어쓰는 `Output`, `Mutable`)를 CPU 결과로 포착한다. 힌트 호출을 거친 guest의 첫 work 응답 지점(`lane.rs::answered`)이 warm-up 경계이며, `OffloadModule::answered`가 입력만 있는 포착을 버리고 배치 thread를 시작한다.

## 차등 실행 (`offload/admission.rs::admit`)

입력·결과 포착을 모두 가진 bucket마다 별도 guest memory에 포착 입력, 파일 영역 byte(live guest memory에서 복사), 그 memory 주소로 재배치한 인자 word를 놓고 서빙 경로 `execute`로 장치에서 실행한다. `differential::agreement`(정수 byte 일치, 부동소수 `|d−c| ≤ |c|/16 + rms/32`, 상대 L2 ≤ 1/64, 원소는 최소 쓰기 폭 2→BF16·4→FP32)로 CPU 결과와 비교한다. class stage는 low·high 값의 reference 호출도 재실행한다([RUNTIME_WORDS.md](RUNTIME_WORDS.md)). 허용치 초과·장치 오류·`Declined` 상태의 bucket·class plan은 지워지고 그 호출은 CPU 본문을 실행한다.

## 상주와 FXB 캐시

`runtime/resident.rs::ResidentProgram::load`가 EDF 프로그램·상수·stack을 한 번 적재한다. `runtime/write_watch.rs::WriteWatch`가 ReadOnly 입력의 host 쓰기를 관측한다.

`offload/cache.rs::prepare_stages`의 `<root>/<.poly sha256>/<stage 목록 sha256>/`는 `model.fxb`, `stages.json`, `record.json`(실행 파일 기록)을 담는다. Root는 `POLYTIME_FXB_CACHE`, `$XDG_CACHE_HOME/polytime-fxb`, `$HOME/.cache/polytime-fxb` 순이다. 같은 기록의 배치는 `compile::restore_offloads`로 표를 복원한다.
