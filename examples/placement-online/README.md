# 온라인 배치: 질의마다 데이터 곁과 replica 가운데 한 곳 고르기

```sh
just example placement-online
```

인자를 생략하면 기본 측정을 실행합니다. 옵션은 `--help`로 확인합니다.

두 관계(left, right)가 커밋된 델타로 바뀌고, 질의 하나가 델타마다 `left.value >= minimum` 조건으로 두 관계를 조인합니다. 질의마다 정책이 실행 위치를 고릅니다. source에서 조인하고 결과 행을 받거나(remote), replica를 커밋 상태로 맞춘 뒤 replica에서 조인합니다(replica). 조인 엔진, 저장 매체, TCP 서비스는 [placement-cost](../placement-cost/README.md)의 공유 라이브러리 `wasm-direct-example-placement-cost-guest`가 맡습니다.

## 정책

| 정책      | 실행 위치                                                                                                                            |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `pull`    | 매 질의 replica, 전체 snapshot을 받은 뒤                                                                                             |
| `offload` | 매 질의 source                                                                                                                       |
| `sync`    | 매 질의 replica, 첫 질의에 snapshot을 받고 그 뒤로 replica cursor 다음의 델타를 받음 (source journal이 cursor를 접으면 snapshot)     |
| `myopic`  | `Rent` (`Horizon::Myopic`): 예상 결과 바이트가 refresh 바이트에 닿으면 replica, 그 밖에는 source                                     |
| `credit`  | `Rent` (`Horizon::Credit`): `myopic` 규칙에 더해, 빈 replica를 지난 refresh 이후 원격 답이 쌓은 임대료가 refresh 바이트에 닿을 때 삼 |

`Rent`는 placement crate `polylogy_graph::placement`의 정책이고, `polytime_core::placement::Placement`를 구현합니다. guest는 질의 흐름마다 `polytime::Runtime::new((), (), (), Rent::new(horizon))`으로 조합한 runtime의 placement에 묻습니다. `Rent::choose(remote, refresh, cached)`가 실행 위치를 답하고, `Rent::observe(site, remote, current)`가 답한 질의 하나를 접습니다. 원격 답 하나는 결과 바이트에서 델타 바이트를 뺀 만큼 임대료를 쌓고, replica refresh가 임대료를 0으로 돌립니다. 사고-빌리기(rent or buy)의 손익분기 규칙입니다.

예측은 앞선 질의의 결과와 커밋된 metadata만 읽습니다.

- 결과 바이트: 같은 minimum의 마지막 질의가 낸 결과 바이트 (처음 보는 minimum은 0)
- refresh 바이트: push 확인응답이 알리는 source journal이 replica cursor를 담는 동안 cursor 다음 델타들의 인코딩 바이트 합, 그 밖에는 커밋 상태 snapshot의 인코딩 바이트

## 질의 흐름

생성한 left 값은 `0..1000`이므로 minimum 900은 left 행 열에 하나를 고릅니다. 질의 q의 델타는 left 행 `q * changed`부터 `changed`개를 고쳐 씁니다. 행 `id`는 key `id % keys`(`id + q`가 31의 배수면 NULL), value `(id + q) % 1000`을 받습니다.

| 시나리오      | minimum                                     | 델타 하나가 고쳐 쓰는 left 행 |
| ------------- | ------------------------------------------- | ----------------------------- |
| `sparse`      | 900                                         | 1                             |
| `dense`       | 0                                           | 1                             |
| `alternating` | 짝수 질의 900, 홀수 질의 0                  | 1                             |
| `burst`       | 질의 6개씩 900, 0, 1000(결과 0행), 0을 순환 | 1                             |
| `churn`       | 900                                         | left 행의 1/4                 |

## 기본 실행

기본 명령 `run`은 runner 프로세스 안에서 시나리오와 정책의 조합마다 session 하나를 실행합니다. session은 source 매체를 loopback TCP로 띄우고, 같은 종류의 빈 replica 매체를 둡니다.

- left 20,000행, right 2,000행, key 2,000개 (right key는 행마다 고유)
- 흐름마다 질의 24개, 다섯 시나리오, 다섯 정책
- `disk` 매체, journal segment 4개, batch 1,024행
- 반복 r은 정책 순서를 r칸 돌려서 시작

질의마다 JSON 한 줄을 `--output` 파일에 쓰고, `--output`을 생략하면 `--report` 파일(기본 표준 출력)에 덧붙입니다. 바이트는 PCD1 인코딩 기준이고, 트래픽은 길이 접두를 포함한 wire 바이트입니다.

| 필드                                                          | 값                                                                                                  |
| ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `medium`, `scenario`, `policy`, `repetition`, `query`         | 매체, 시나리오, 정책, 반복, 흐름 안의 질의                                                          |
| `sequence`, `oldest`                                          | 질의 직전에 source가 커밋한 sequence, source journal이 다시 보내는 가장 오래된 cursor               |
| `minimum`                                                     | 질의의 조건                                                                                         |
| `site`, `full`, `cursor`                                      | `remote` 또는 `replica`, 전체 snapshot 전송 여부, 질의 직전 replica의 sequence(빈 replica는 `null`) |
| `predicted_remote`, `predicted_refresh`, `saved`              | 예상 결과 바이트, refresh 바이트, 질의 직전 `Rent`의 임대료                                         |
| `delta_bytes`, `snapshot_bytes`, `result_bytes`               | 델타, 커밋 상태 snapshot, 결과 행의 인코딩 바이트                                                   |
| `moved_bytes`                                                 | 배치가 옮긴 인코딩 바이트: 결과, snapshot 또는 델타들                                               |
| `total_ns`, `mutation_ns`, `commit_ns`, `sync_ns`, `query_ns` | push부터 마지막 행 소비까지, push 왕복, source 커밋, replica 전송과 설치, 조인과 소비 (나노초)      |
| `mutation_traffic`, `query_traffic`                           | push, 그리고 전송과 질의가 보낸·받은 바이트                                                         |
| `result_rows`, `result_sum`                                   | 결과 행 수, 값의 합                                                                                 |

```sh
just example placement-online --medium memory --repetitions 5
just example placement-online --scenarios sparse,churn --policies sync,credit --queries 48
```

## 요약과 오프라인 최소

```sh
just example placement-online --output target/placement-online/observations.jsonl
just example placement-online analyze --input target/placement-online/observations.jsonl
```

`analyze`는 관측 줄을 매체, 시나리오, 정책마다 한 줄로 접습니다: `repetitions`, `queries`, `mean_seconds`, `sd_seconds`, `moved_bytes`, `offline_bytes`, `ratio`, `wire_bytes`, `replica_queries`, `full_transfers`. `--input`을 생략하면 표준 입력을 읽습니다.

`offline_bytes`는 session의 질의를 모두 미리 아는 배치가 옮기는 가장 적은 인코딩 바이트입니다. 동적 계획법이 replica 상태(빈 상태, 또는 replica가 가진 sequence)를 따라 질의를 걷습니다. 질의 하나는 source에서 실행해 결과 바이트를 치르고 상태를 그대로 두거나, replica를 커밋 sequence로 맞춥니다. 빈 상태나 source journal이 접은 cursor에서는 snapshot 바이트를, 그 밖에는 snapshot과 cursor 다음 델타 합 가운데 작은 쪽을 치릅니다. `ratio`는 `moved_bytes / offline_bytes`입니다.

기본 실행의 `ratio`는 다음과 같습니다. 오프라인 최소는 `churn`에서 1,488,224 바이트, 나머지 시나리오에서 573,462 바이트입니다.

| 시나리오      | `pull` | `offload` | `sync` | `myopic` | `credit` |
| ------------- | ------ | --------- | ------ | -------- | -------- |
| `sparse`      | 23.940 | 2.650     | 1.000  | 2.650    | 2.103    |
| `dense`       | 23.940 | 26.507    | 1.000  | 2.104    | 2.104    |
| `alternating` | 23.940 | 14.579    | 1.000  | 2.325    | 2.215    |
| `burst`       | 23.940 | 13.916    | 1.000  | 3.763    | 3.763    |
| `churn`       | 9.225  | 1.000     | 2.394  | 1.000    | 1.000    |

델타가 작고 결과가 큰 흐름에서는 `sync`가 오프라인 최소를 내고, 델타가 결과보다 큰 `churn`에서는 `offload`가 오프라인 최소를 냅니다. `credit`과 `myopic`은 두 경우 모두 오프라인 최소의 네 배 안에 머뭅니다. `sparse`에서 `myopic`은 결과 하나가 snapshot보다 작아 모든 질의를 source에서 실행하고, `credit`은 쌓인 임대료로 replica를 삽니다.

## 명령

| 명령      | 하는 일                                                      |
| --------- | ------------------------------------------------------------ |
| `run`     | 모든 흐름을 모든 정책으로 runner 프로세스 안에서 측정 (기본) |
| `bench`   | 같은 측정을 `wasm-direct bench`의 native guest로 실행        |
| `analyze` | 관측 줄을 매체, 시나리오, 정책마다 요약                      |

옵션은 clap이 읽습니다. 측정 옵션은 같은 이름의 환경 변수로도 정합니다: `PLACEMENT_ONLINE_LEFT`, `PLACEMENT_ONLINE_RIGHT`, `PLACEMENT_ONLINE_KEYS`, `PLACEMENT_ONLINE_QUERIES`, `PLACEMENT_ONLINE_REPETITIONS`, `PLACEMENT_ONLINE_SCENARIOS`, `PLACEMENT_ONLINE_POLICIES`, `PLACEMENT_ONLINE_MEDIUM`, `PLACEMENT_ONLINE_BATCH`, `PLACEMENT_ONLINE_OPERATOR_BYTES`, `PLACEMENT_ONLINE_RETAIN_SEGMENTS`, `PLACEMENT_ONLINE_RETAIN_BYTES`, `PLACEMENT_ONLINE_ROOT`. 모든 명령의 결과 줄은 `--report` 파일(`PLACEMENT_ONLINE_REPORT`, 기본 `/dev/stdout`)에 덧붙습니다.

## wasm-direct bench

`bench`는 native guest 라이브러리의 `placement/online` work를 `wasm-direct bench --oneshot`으로 한 번 실행합니다. 설정은 JSON으로 guest의 표준 입력에 들어가고, 관측은 `--root` 아래 새 디렉터리의 `observations.jsonl`에 쌓이고, runner가 그 파일을 `--output` 파일로, `--output`을 생략하면 `--report` 파일(기본 표준 출력)로 복사합니다.

```sh
cargo build --release -p wasm-direct --no-default-features --features bench
cargo build --release -p wasm-direct-example-placement-online-guest --features works
just example placement-online bench
```

`--wasm-direct`(`EXAMPLE_WASM_DIRECT`)와 `--guest`(`EXAMPLE_PLACEMENT_ONLINE_GUEST`)가 두 산출물을 가리킵니다.

## crate

| crate                                                 | 내용                                                                                                                       |
| ----------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `guest/` `wasm-direct-example-placement-online-guest` | `scenario` (모든 lane), `online` (`std`: `Policy`, `Settings`, `Observation`, `run`), `work` (`works`: `placement/online`) |
| `runner/` `wasm-direct-example-placement-online`      | clap 명령 `run`, `bench`, `analyze`                                                                                        |
| `contrib/polylogy-graph`                              | `placement::Rent`, `Horizon`, `Site`                                                                                       |
