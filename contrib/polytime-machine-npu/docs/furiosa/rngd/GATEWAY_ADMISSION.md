# Gateway 적재 판정·상주·FXB 캐시

Gateway는 정적 이식성 검사와 차등 실행을 통과한 힌트 콜리만 NPU binding으로 연결하고, 나머지 호출 위치는 CPU 본문을 실행한다.

## 정적 이식성 검사

`contrib/polytime-fxb-compiler/src/source.rs::SourcePlan::admissions`는 콜리 폐포의 아래 항목을 `ClosureIssue`로 기록한다. 힌트 대상 장치는 `discover_for(image, Architecture)`가 고르고 `discover`는 NPU를 고른다.

| 항목 | 기록 사유 |
|---|---|
| `CallIndirect`, `FunctionAddress` | 장치 코드 공간 밖의 호출 대상 |
| `CallIndirectHost`, `EpipeRunHost`, `RuntimeWork*`, `Packet*` | host 서비스 |
| `Atomic*` | host 스레드와의 일관성 |
| `DataAddress` | 링크된 첫 relocation 워드의 주소가 read-only 구간 밖 |
| 폐포 안의 아키텍처 요청 | 중첩 offload |

## 차등 실행

`crates/wasm-direct-dylib-polytime/src/offload/admission.rs::admit`은 `open`이 만든 `OffloadModule`의 binding마다 실행된다. Bucket마다 세 사례가 있다: 무작위 2행, 경계값 2행, 같은 host 버퍼에 다시 쓴 무작위 1행. 사례 기호는 전체 bucket, 한 단계 작은 bucket+1, 단일 batch 행이며 각 사례가 해당 bucket을 고른다.

- 한 guest 메모리 배치를 서빙 경로 `offload.rs::execute`와 interpreter(`differential::CpuReference`)가 실행한다.
- 정수 포트 값은 부동소수·bool 입력의 최소 선두 차원 미만 순열이다. Bucket 기호 길이의 선두 축은 지정 행 뒤에서 마지막 행을 반복한다.
- `differential::agreement`: 정수·bool은 바이트 일치, 부동소수는 값 종류 일치와 `|d−c| ≤ |c|/16 + rms/32`, 상대 L2 ≤ 1/64.
- 불일치, 장치 오류, CPU trap은 그 콜리의 binding과 context를 제거한다.
- Interpreter 사례 비용: first 2-4 s, mid 15-28 s, last 140-330 s, decode 3-18 s, prefill 1-27 s; 작업 스레드 수는 vCPU의 절반이다.

## 상주

`runtime/resident.rs::ResidentProgram::load`는 EDF 프로그램·상수·stack을 한 번 적재하고, 호출은 입력 이동·launch·출력 이동이다. `runtime/write_watch.rs::WriteWatch`는 userfaultfd `WP_ASYNC`와 `PAGEMAP_SCAN`으로 host 쓰기를 페이지 구간 epoch에 기록한다. ReadOnly 입력은 host 쓰기가 관측된 호출에서 HostUpdated 비교에 합류한다. 6 MiB 이상의 구간은 등록 전에 2 MiB 페이지로 병합한다. 7.0 커널의 재무장 scan은 272 MiB에서 4 KiB 페이지 84 µs, 병합 페이지 5.5 µs다([write-watch-scan](../../../../../benchmarks/write-watch-scan-20261001T055804/results.json)).

## FXB 캐시

`offload/cache.rs::prepare_hinted`의 디렉터리는 `<root>/<.poly sha256>/`이고 `model.fxb`, `stages.json`, `record.json`, `admission.json`을 담는다. Root는 `POLYTIME_FXB_CACHE`, `$XDG_CACHE_HOME/polytime-fxb`, `$HOME/.cache/polytime-fxb` 순으로 정한다. `record.json`은 실행 파일, 파생 layout, 모델 디렉터리 파일의 크기·메타데이터를 담는다. 같은 record의 시작은 `compile::restore_hinted_offloads`로 lowering 없이 표를 복원하고 `admission.json`의 판정을 적용한다.
