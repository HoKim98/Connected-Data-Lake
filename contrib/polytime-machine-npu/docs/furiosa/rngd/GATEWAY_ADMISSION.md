# Gateway 적재 판정·상주·FXB 캐시

Gateway는 정적 이식성 검사와 차등 실행을 통과한 힌트 콜리만 NPU binding으로 연결한다. 나머지 호출 위치와 장치가 거절한 호출은 CPU 본문을 실행한다.

## 정적 이식성 검사

`polytime-fxb-compiler/src/source.rs::SourcePlan::admissions`가 콜리 폐포의 `ClosureIssue`를 기록한다. `discover_for(image, Architecture)`가 힌트 대상 장치를 고른다.

| 항목 | 기록 사유 |
|---|---|
| `CallIndirect`, `FunctionAddress` | 장치 코드 공간 밖의 호출 대상 |
| `CallIndirectHost`, `EpipeRunHost`, `RuntimeWork*`, `Packet*` | host 서비스 |
| `Atomic*` | host 스레드와의 일관성 |
| `DataAddress` | read-only 구간 밖의 relocation 주소 |
| 폐포 안의 아키텍처 요청 | 중첩 offload |

## 차등 실행

`wasm-direct-dylib-polytime/src/offload/admission.rs::admit`은 `open`의 binding마다 bucket별 세 사례(무작위 2행, 경계값 2행, 같은 host 버퍼의 무작위 1행)를 서빙 경로 `offload.rs::execute`와 interpreter(`differential::CpuReference`)로 실행한다. 사례 기호는 전체 bucket, 한 단계 작은 bucket+1, 단일 batch 행이다.

- 정수 포트는 부동소수·bool 입력의 최소 선두 차원 미만 순열이다. Bool 행은 끝 위치를 켠다(attention mask 계약 영역).
- `differential::agreement`: 정수·bool은 바이트 일치, 부동소수는 값 종류 일치와 `|d−c| ≤ |c|/16 + rms/32`, 상대 L2 ≤ 1/64.
- 불일치, 장치 오류, CPU trap, 실행 거절은 그 콜리의 binding을 제거한다.
- Interpreter 사례 비용: first 2-4 s, mid 15-28 s, last 140-330 s, attention 1-27 s; 작업 스레드는 vCPU의 절반이다.

## 호출별 거절

`execute`는 bucket 불일치, 계약 형상 오류, `source_conditions` 위반, `keyed_rows` 위반에 `Outcome::Declined`를 돌려준다. `keyed_rows`는 mask의 각 행이 key를 가진 위치(split 행의 현재 위치, 전체 행의 임의 위치)를 켜는 조건이다. Bucket padding은 이 조건에서 행 결과를 보존한다. AOT는 `OFFLOAD_DECLINED` 상태에서 callee를 CPU로 호출한다([LLVM_ABI.md](LLVM_ABI.md)).

## 상주와 FXB 캐시

`runtime/resident.rs::ResidentProgram::load`가 EDF 프로그램·상수·stack을 한 번 적재한다. `runtime/write_watch.rs::WriteWatch`(userfaultfd `WP_ASYNC`, `PAGEMAP_SCAN`)가 ReadOnly 입력의 host 쓰기를 관측한다([write-watch-scan](../../../../../benchmarks/write-watch-scan-20261001T055804/results.json)).

`offload/cache.rs::prepare_hinted`의 `<root>/<.poly sha256>/`는 `model.fxb`, `stages.json`, `record.json`, `admission.json`을 담는다. Root는 `POLYTIME_FXB_CACHE`, `$XDG_CACHE_HOME/polytime-fxb`, `$HOME/.cache/polytime-fxb` 순이다. 같은 record의 시작은 `compile::restore_hinted_offloads`로 표를 복원하고 저장된 판정을 적용한다.
