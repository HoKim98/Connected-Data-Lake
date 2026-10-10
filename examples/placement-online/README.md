# 온라인 배치: 질의마다 데이터 곁과 복사본 가운데 한 곳 고르기

```sh
just example placement-online
```

두 관계(left, right)가 커밋된 델타로 바뀌고, 질의 하나가 델타마다 `left.value >= minimum` 조건으로 두 관계를 조인합니다. 질의마다 배치가 실행 위치를 고릅니다. 데이터 곁에서 조인하고 결과 행을 받거나(`remote`), 복사본을 커밋 상태로 맞춘 뒤 복사본에서 조인합니다(`replica`). 조인 엔진과 인코딩은 [placement-cost](../placement-cost/README.md)의 guest 라이브러리가 맡습니다.

## 실행 구조

1. runner가 guest 패키지 `wasm-direct-example-placement-online-guest`, work `placement/online`, 요청을 `wasm-direct run`에 넘깁니다. `wasm-direct`가 guest를 빌드해 실행하고, guest는 표준 입력의 요청 JSON을 읽어 시나리오마다 질의 흐름을 재생합니다.
2. guest는 질의마다 `Observation` JSON 한 줄을 표준 출력에 씁니다: 델타, 커밋 상태 snapshot, 조인 결과 행의 인코딩 바이트(길이 접두 포함)와 결과 요약입니다. guest는 평범한 Rust이고, 배치는 runtime과 placement crate의 몫입니다.
3. runner가 그 바이트 위에서 정책을 재생합니다. 적응 정책은 placement crate의 `polylogy_graph::placement::Rent`를 `polytime::Runtime::new((), (), (), Rent::new(horizon))`으로 조합한 runtime의 placement에 묻습니다.

## 정책

| 정책      | 실행 위치                                                                                                                           |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `pull`    | 매 질의 새 복사본, 전체 snapshot을 받은 뒤                                                                                          |
| `offload` | 매 질의 데이터 곁                                                                                                                   |
| `sync`    | 매 질의 유지하는 복사본, 첫 질의에 snapshot, 그 뒤 cursor 다음의 델타(source journal이 cursor를 접으면 snapshot)                    |
| `myopic`  | `Rent` (`Horizon::Myopic`): 예상 결과 바이트가 refresh 바이트에 닿으면 복사본, 그 밖에는 데이터 곁                                  |
| `credit`  | `Rent` (`Horizon::Credit`): `myopic` 규칙에 더해, 빈 복사본을 지난 refresh 이후 원격 답이 쌓은 임대료가 refresh 바이트에 닿을 때 삼 |

`Rent::choose(remote, refresh, cached)`가 실행 위치를 답하고, `Rent::observe(site, remote, current)`가 답한 질의 하나를 접습니다. 원격 답 하나는 결과 바이트에서 델타 바이트를 뺀 만큼 임대료를 쌓고, 복사본 refresh가 임대료를 0으로 돌립니다. 사고-빌리기(rent or buy)의 손익분기 규칙입니다.

예측은 앞선 질의의 결과와 커밋된 크기만 읽습니다.

- 결과 바이트: 같은 minimum의 마지막 질의가 낸 결과 바이트(처음 보는 minimum은 0)
- refresh 바이트: source journal이 복사본 cursor 뒤의 델타를 모두 보관하면(`--retain` 개 이내) 그 델타들의 바이트 합, 그 밖에는 커밋 상태 snapshot의 바이트

## 질의 흐름

생성한 left 값은 `0..1000`이므로 minimum 900은 left 행 열에 하나를 고릅니다. 질의 q는 sequence `q + 1`을 커밋하고, 그 델타는 left 행 `q * changed`부터 `changed`개를 고쳐 씁니다. 행 `id`는 key `id % keys`(`id + q`가 31의 배수면 NULL), value `(id + q) % 1000`을 받습니다.

| 시나리오      | minimum                                     | 델타 하나가 고쳐 쓰는 left 행 |
| ------------- | ------------------------------------------- | ----------------------------- |
| `sparse`      | 900                                         | 1                             |
| `dense`       | 0                                           | 1                             |
| `alternating` | 짝수 질의 900, 홀수 질의 0                  | 1                             |
| `burst`       | 질의 6개씩 900, 0, 1000(결과 0행), 0을 순환 | 1                             |
| `churn`       | 900                                         | left 행의 1/4                 |

## 출력

`--output` 파일에 질의마다 `kind: "query"` 줄을, 시나리오와 정책마다 `kind: "summary"` 줄을 씁니다. `--output`을 생략하면 summary 줄마다 로그의 info 이벤트 하나로 남깁니다.

| 필드                                         | 값                                                                                                |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `scenario`, `policy`, `query`, `minimum`     | 시나리오, 정책, 흐름 안의 질의, 질의의 조건                                                       |
| `site`, `full`, `cursor`                     | `remote` 또는 `replica`, 전체 snapshot 전송 여부, 질의 직전 복사본의 sequence(빈 복사본은 `null`) |
| `predicted_remote`, `refresh_bytes`, `saved` | 예상 결과 바이트, refresh 바이트, 질의 직전 `Rent`가 저울질하는 임대료(고정 정책은 0)             |
| `moved_bytes`                                | 배치가 옮긴 바이트: 결과, snapshot 또는 델타들                                                    |
| `result_rows`, `result_sum`                  | 결과 행 수, 값의 합                                                                               |

요약 줄은 `queries`, `moved_bytes`, `offline_bytes`, `ratio`, `replica_queries`, `full_transfers`를 담습니다. `offline_bytes`는 흐름의 질의를 모두 미리 아는 배치가 옮기는 가장 적은 바이트입니다. 동적 계획법이 복사본 cursor(빈 상태, 또는 복사본이 가진 질의)를 따라 질의를 걷습니다. 질의 하나는 데이터 곁에서 실행해 결과 바이트를 치르고 cursor를 그대로 두거나, 복사본을 커밋 상태로 맞춥니다. 빈 상태나 journal이 접은 cursor에서는 snapshot 바이트를, 그 밖에는 snapshot과 cursor 다음 델타 합 가운데 작은 쪽을 치릅니다. `ratio`는 `moved_bytes / offline_bytes`입니다.

## 옵션

| 옵션                          | 환경 변수                                                                  | 기본값                               |
| ----------------------------- | -------------------------------------------------------------------------- | ------------------------------------ |
| `--left`, `--right`, `--keys` | `PLACEMENT_ONLINE_LEFT`, `PLACEMENT_ONLINE_RIGHT`, `PLACEMENT_ONLINE_KEYS` | 20000, 2000, 2000                    |
| `--queries`                   | `PLACEMENT_ONLINE_QUERIES`                                                 | 24                                   |
| `--scenarios`                 | `PLACEMENT_ONLINE_SCENARIOS`                                               | 다섯 시나리오 모두                   |
| `--policies`                  | `PLACEMENT_ONLINE_POLICIES`                                                | 다섯 정책 모두                       |
| `--retain`                    | `PLACEMENT_ONLINE_RETAIN`                                                  | 4                                    |
| `--output`                    | `PLACEMENT_ONLINE_OUTPUT`                                                  | 로그                                 |
| `--wasm-direct`               | `WASM_DIRECT`                                                              | `cargo run`으로 빌드한 `wasm-direct` |
| `--cargo`, `--target-dir`     | `CARGO`, `CARGO_TARGET_DIR`                                                | `cargo`, `target`                    |

```sh
just example placement-online --scenarios sparse,churn --policies sync,credit --queries 48
```

로그 수준과 내보내기는 runner가 펼친 `wasm_direct_core::RuntimeBuilder`의 옵션이 정합니다.

## crate

| crate                                                 | 내용                                                                                                      |
| ----------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `guest/` `wasm-direct-example-placement-online-guest` | `scenario` (`Scenario`), `online` (`Request`, `Observation`, `run`), `work` (`works`: `placement/online`) |
| `runner/` `wasm-direct-example-placement-online`      | clap 설정, `wasm-direct run` 실행, `analyze` (정책 재생과 오프라인 최소)                                  |
| `contrib/polylogy-graph`                              | `placement::Rent`, `Horizon`, `Site`                                                                      |
