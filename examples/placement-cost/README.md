# 배치 비용: 데이터 곁의 조인과 옮겨 온 데이터의 조인

```sh
just example placement-cost
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

두 관계(left, right)가 커밋된 델타로 바뀌고, 질의 하나가 매 변경마다 두 관계를 조인합니다. 이 예제는 그 질의를 어디서 실행하느냐의 비용을 측정합니다.

| 전략      | 질의가 실행되는 곳 | 네트워크로 옮기는 것                   |
| --------- | ------------------ | -------------------------------------- |
| `pull`    | replica            | 매 주기 전체 snapshot                  |
| `offload` | source             | 조인 결과 행                           |
| `sync`    | replica            | 첫 주기에 snapshot, 나머지 주기에 델타 |

source와 replica는 같은 매체(medium)를 씁니다.

| 매체      | 관계          | 지속성                                                     |
| --------- | ------------- | ---------------------------------------------------------- |
| `memory`  | 메모리        | 메모리 journal                                             |
| `durable` | 메모리        | fsync된 journal segment와 snapshot                         |
| `disk`    | snapshot 파일 | fsync된 journal segment, 델타마다 snapshot에 스트리밍 병합 |

## 질의

조인은 `left.key = right.key`인 쌍마다 `left.value * right.value`를 냅니다. NULL key의 행은 결과에서 빠지고, 같은 key의 행은 모두 짝을 이룹니다. 조건자 `left.value >= minimum`이 left 행을 거릅니다. 결과는 batch 단위로 소비자에 전달되고, 소비자는 행 수, 값의 합, key별 그룹을 집계합니다. replica에서 실행한 조인도 결과 행을 반환 행과 같은 인코딩으로 한 번 거쳐 소비하므로, 두 배치 모두 결과 인코딩 비용을 한 번 치릅니다.

델타 하나는 트랜잭션 하나입니다. 헤더는 sequence, pipeline, minimum을 담습니다. sequence는 하나씩 증가하고, minimum이 바뀌면 pipeline이 하나 증가합니다. 마지막 델타를 그대로 다시 보내면 상태는 그대로이고, 그 밖의 순서 위반은 상태를 그대로 둔 채 오류가 됩니다.

## 기본 실행

기본 명령 `run`은 runner 프로세스 안에서 loopback TCP로 source를 띄우고 세 전략을 차례로 측정합니다. 기본 입력은 생성한 관계입니다.

- left 10,000행: key `i % 1000`, 97번째마다 NULL, value `i % 1000`
- right 2,000행: key `i % 1000`, value `1 + i % 7`
- 6주기의 `spread` 변경: 주기마다 left 100행을 고쳐 쓰고(11번째마다 삭제), right 한 행의 key를 옮기고, left 한 행을 추가하며, 3주기마다 minimum을 100과 400 사이에서 옮깁니다.
- batch 1,024행

전략과 주기마다 JSON 한 줄을 `--output` 파일에 쓰고, `--output`을 생략하면 `--report` 파일(기본 표준 출력)에 덧붙입니다.

| 필드                                         | 값                                                             |
| -------------------------------------------- | -------------------------------------------------------------- |
| `medium`, `strategy`, `cycle`                | 매체, 전략, 주기(0은 bootstrap)                                |
| `left_rows`, `right_rows`, `batch_rows`      | bootstrap 관계의 행 수와 batch 크기                            |
| `total_ns`                                   | 델타 push부터 마지막 결과 행 소비까지의 나노초                 |
| `mutation_ns`, `commit_ns`                   | push 왕복, 그 안에서 source의 커밋 (나노초)                    |
| `sync_ns`                                    | replica로의 전송과 설치 (나노초)                               |
| `query_ns`                                   | 조인과 모든 결과 행의 소비 (나노초)                            |
| `mutation_traffic`, `query_traffic`          | push, 그리고 전송과 질의가 보낸·받은 바이트(길이 접두 포함)    |
| `source`, `replica`                          | 각 매체가 보유한 journal segment 수, 바이트, snapshot sequence |
| `buffer_bound`                               | disk 조인의 연산자 버퍼 상한                                   |
| `result_rows`, `result_groups`, `result_sum` | 결과 행 수, key 그룹 수, 값의 합                               |

기본 실행의 주기 1에서 `pull`은 약 312 KB, `offload`는 약 633 KB, `sync`는 2,544 바이트를 받고, 세 전략의 `result_rows`와 `result_sum`은 주기마다 같습니다.

```sh
just example placement-cost run --medium durable
just example placement-cost run --medium disk --budget 196608
just example placement-cost run --order sync,offload --cycles 12 --changed 1000
```

## 명령

| 명령                                   | 하는 일                                                                        |
| -------------------------------------- | ------------------------------------------------------------------------------ |
| `run`                                  | 세 전략을 runner 프로세스 안에서 측정 (기본)                                   |
| `spill`                                | disk 분할 조인 하나를 연산자 바이트 예산 안에서 측정                           |
| `prepare`                              | TPC-H `lineitem`과 `orders`를 Parquet로 생성하고 snapshot 하나로 가져오기      |
| `import`                               | 탭 구분 관계 파일 두 개를 snapshot으로 쓰기                                    |
| `delta`                                | 탭 구분 변경 파일 하나를 델타로 쓰기                                           |
| `serve`                                | memory, durable, disk 저장소 하나를 TCP source로 제공 (`stop` 요청까지)        |
| `push`, `sync`, `query`, `stop`        | source에 델타 커밋, replica 동기화, 저장소나 source에서 조인 실행, source 정지 |
| `bench`, `bench-durable`, `bench-disk` | 같은 측정을 `wasm-direct bench`의 native guest로 실행                          |
| `bench-spill`                          | `spill`을 `wasm-direct bench`의 native guest로 실행                            |

옵션은 clap이 읽습니다. 측정 옵션은 같은 이름의 환경 변수로도 정합니다: `PLACEMENT_LEFT`, `PLACEMENT_RIGHT`, `PLACEMENT_KEYS`, `PLACEMENT_CYCLES`, `PLACEMENT_CHANGED`, `PLACEMENT_MUTATIONS`, `PLACEMENT_ORDER`, `PLACEMENT_BATCH`, `PLACEMENT_OPERATOR_BYTES`, `PLACEMENT_RETAIN_SEGMENTS`, `PLACEMENT_RETAIN_BYTES`, `PLACEMENT_ROOT`, `PLACEMENT_MEDIUM`, `PLACEMENT_ADDRESS`. 모든 명령의 결과 줄은 `--report` 파일(`PLACEMENT_REPORT`, 기본 `/dev/stdout`)에 덧붙습니다.

### 저장소를 두 호스트에 나누기

```sh
just example placement-cost import --left left.tsv --right right.tsv --output initial.pcd
just example placement-cost serve --medium disk --store /data/source --snapshot initial.pcd --address 0.0.0.0:7878
just example placement-cost delta --sequence 1 --pipeline 1 --minimum 0 --changes changes.tsv --output delta-1.pcd
just example placement-cost push --address source:7878 --delta delta-1.pcd
just example placement-cost sync --address source:7878 --medium disk --store /data/replica
just example placement-cost query --medium disk --store /data/replica --output rows.tsv
just example placement-cost query --address source:7878 --output rows.tsv
just example placement-cost stop --address source:7878
```

관계 파일은 줄마다 `id`, `key` 또는 `NULL`, `value`를 탭으로 구분합니다. 변경 파일은 줄마다 `upsert`, `left` 또는 `right`, `id`, `key` 또는 `NULL`, `value`이거나 `delete`, `left` 또는 `right`, `id`입니다. `query`는 줄마다 `left id`, `right id`, `key`, `value`를 씁니다.

## TPC-H 입력

```sh
cargo build --release -p wasm-direct-example-placement-cost-parquet
just example placement-cost prepare --scale 1 --output /data/tpch-sf1
just example placement-cost run --medium disk --snapshot /data/tpch-sf1/selected.pcd --mutations point
```

`prepare`는 `tpchgen-cli parquet`로 `lineitem.parquet`과 `orders.parquet`를 만들고, placement-cost-parquet runner가 `lineitem`(key `l_orderkey`, value `l_extendedprice`)과 `orders`(key `o_orderkey`, value `o_totalprice`)를 `selected.pcd`로 가져옵니다. 두 가격은 소수 둘째 자리까지의 정수 계수이므로 조인 값은 소수 넷째 자리까지의 정수 계수입니다. 생성기와 가져오기의 출력은 `generation.log`, `import.log`에 남습니다.

`--mutations point`는 주기 c마다 left 행 c를 지우고, right 행 0을 key 1로 옮기고, left 행 `left rows + c`를 key 1에 추가하고, left 행 0을 NULL과 key 2 사이에서 옮깁니다. 3주기마다 조건자는 `left.value >= 1000000`, 나머지 주기는 `left.value >= 0`입니다.

`sql/`은 같은 질의의 DuckDB 판입니다. `join-tpch.sql`은 bootstrap 조인의 행 수와 합을, `join-updates-tpch.sql`은 point 주기마다의 행 수와 합을 `PLACEMENT_RESULT` 파일에 씁니다.

```sh
PLACEMENT_LINEITEM=/data/tpch-sf1/lineitem.parquet PLACEMENT_ORDERS=/data/tpch-sf1/orders.parquet \
    just render-env examples/placement-cost/sql/join-tpch.sql | duckdb
```

## wasm-direct bench

`bench` 명령들은 native guest 라이브러리의 work 하나를 `wasm-direct bench --oneshot`으로 한 번 실행합니다. 요청은 JSON으로 guest의 표준 입력에 들어가고, 관측은 `--root` 아래 새 디렉터리의 `observations.jsonl`에 쌓이고, runner가 그 파일을 `--report` 파일(기본 표준 출력)로 복사합니다.

```sh
cargo build --release -p wasm-direct --no-default-features --features bench
cargo build --release -p wasm-direct-example-placement-cost-guest --features std,works
just example placement-cost bench
just example placement-cost bench-disk --snapshot /data/tpch-sf1/selected.pcd --mutations point
just example placement-cost bench-spill --snapshot /data/tpch-sf1/selected.pcd --budget 196608
```

`--wasm-direct`(`EXAMPLE_WASM_DIRECT`)와 `--guest`(`EXAMPLE_PLACEMENT_COST_GUEST`)가 두 산출물을 가리킵니다.

| work                            | 측정                                               |
| ------------------------------- | -------------------------------------------------- |
| `placement/join-update`         | memory 매체의 세 전략                              |
| `placement/durable-join-update` | durable 매체의 세 전략                             |
| `placement/disk-join-update`    | disk 매체의 세 전략                                |
| `placement/spill-join`          | disk 분할 조인                                     |
| `placement/join`                | 생성한 관계의 주기별 조인 (PolyASM 포함 모든 lane) |

## PolyASM

`placement/join`은 `core`와 `alloc`만으로 엔진을 실행하는 work입니다. 표준 입력의 요청 `{"dimensions":{"left":10000,"right":2000,"keys":1000},"mutations":{"Spread":{"changed":100,"keys":1000}},"cycles":6,"batch":1024}`에 대해 주기마다 `{"cycle","rows","groups","sum"}` 한 줄을 표준 출력에 씁니다.

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1 build --release --lib -p wasm-direct-example-placement-cost-guest --features works \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```

## 저장 형식

- PCD1: little-endian 델타. 헤더는 `PCD1`, sequence, pipeline, minimum, 변경 수(36바이트). upsert는 tag(0 left, 1 right), id, null 플래그, key, value(26바이트), delete는 tag(2 left, 3 right), id(9바이트)입니다. snapshot은 upsert만 담는 델타이고 행은 `(side, id)` 순서, left 먼저입니다.
- PCJ1: journal segment. `PCJ1`, payload 길이, payload의 CRC-32, PCD1 payload입니다.
- durable 저장소: `snapshot.bin`, `<sequence>.delta`, `writer.lock`. disk 저장소: `snapshot.pcd`, `<sequence>.delta`, `install-sequence`, `writer.lock`. 커밋은 대기 파일 쓰기, fsync, 최종 이름으로의 링크, 디렉터리 fsync 순서로 진행합니다. 쓰기 주체 하나가 `writer.lock`을 잡습니다.
- disk 조인: 두 관계를 key의 곱셈 분산으로 16개 파티션씩 나누고, right 파티션을 예산이 담는 만큼의 chunk로 정렬해 올리고 left 파티션으로 탐색합니다. 뜨거운 key는 탐색 횟수를 늘리고 버퍼는 상한을 지킵니다.

## 공유 라이브러리

`guest/`의 `wasm-direct-example-placement-cost-guest`는 이 예제와 형제 예제가 함께 쓰는 라이브러리입니다.

| 모듈              | 내용                                                                                           | 빌드      |
| ----------------- | ---------------------------------------------------------------------------------------------- | --------- |
| `engine`          | `Store`, `Table`, `Row`, `Side`, `Change`, `Delta`, `Header`, `Joined`, `Summary`, PCD1 인코딩 | 모든 lane |
| `workload`        | `Dimensions`, `Extent`, `Mutations`, `generate`, `mutation`, `mutations`                       | 모든 lane |
| `files`           | `publish`, `pending`, `fresh_directory`, `observations`, 탭 구분 형식                          | `std`     |
| `snapshot`        | `Reader`, `Writer`, `scan`, `merge`, `publish_store`, `Metadata`                               | `std`     |
| `durable`         | `DurableReplica`                                                                               | `std`     |
| `disk_store`      | `DiskStore`                                                                                    | `std`     |
| `spill`           | `join`, `sizes`, `measure`, `Stats`                                                            | `std`     |
| `medium`          | `Medium` trait, `Kind`, `Volatile`, `Retention`, `Retained`, `Answered`                        | `std`     |
| `link`, `service` | 길이 접두 frame, `Traffic`, `serve`, `Client`, `Ack`                                           | `std`     |
| `measure`         | `Strategy`, `Input`, `Changes`, `Settings`, `Observation`, `run`                               | `std`     |
| `work`            | 위 표의 work들                                                                                 | `works`   |
