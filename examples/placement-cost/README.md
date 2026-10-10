# 배치 비용: 데이터 곁의 조인과 옮겨 온 데이터의 조인

```sh
just example placement-cost
```

두 관계(left, right)가 커밋된 델타로 바뀌고, 질의 하나가 변경마다 두 관계를 조인합니다. 이 예제는 같은 질의를 세 방법으로 답하고 방법마다 옮기는 바이트와 걸리는 시간을 측정합니다.

| 전략      | 질의가 실행되는 곳   | 옮기는 것                                       |
| --------- | -------------------- | ----------------------------------------------- |
| `pull`    | 새 복사본            | 매 주기 커밋 상태 전체(snapshot)                |
| `offload` | 데이터 곁            | 조인 결과 행                                    |
| `sync`    | 계속 유지하는 복사본 | bootstrap 주기에 snapshot, 나머지 주기마다 델타 |

## 실행 구조

guest `wasm-direct-example-placement-cost-guest`는 `core`와 `alloc`으로 동작하는 평범한 Rust 라이브러리이고, `works` 기능이 `placement/join-update` work를 게시합니다. runner는 guest 패키지, work 이름, 요청을 `wasm-direct run`에 넘기고, `wasm-direct`가 guest를 빌드해 실행합니다. 요청은 guest의 표준 입력으로 들어가는 JSON 하나이고, guest는 주기마다 `Cycle` JSON 한 줄을 표준 출력에 씁니다. runner는 그 줄을 전략별 행으로 펼쳐 `--output`에 씁니다.

```sh
wasm-direct --edma-kind blocking run --namespace placement --name join-update \
  --profile release --package wasm-direct-example-placement-cost-guest --features works,unwind
```

## 질의

조인은 `left.key = right.key`인 쌍마다 `left.value * right.value`를 냅니다. NULL key 행은 짝이 0개이고, 같은 key의 행은 서로 모두 짝을 이룹니다. 조건자 `left.value >= minimum`이 left 행을 거릅니다. 소비자는 결과 행을 행 수, key 그룹 수, 값의 합으로 접습니다. 복사본에서 실행한 조인도 결과 행을 응답과 같은 인코딩으로 한 번 거쳐 소비하므로, 세 전략 모두 결과 인코딩 비용을 한 번 치릅니다.

델타 하나는 트랜잭션 하나이고 sequence와 minimum을 담습니다. sequence는 하나씩 증가하고, 마지막 sequence를 다시 받으면 상태는 그대로입니다.

## 기본 입력

- left 10,000행: key `i % 1000`, 97번째 행마다 NULL, value `i % 1000`
- right 2,000행: key `i % 1000`, value `1 + i % 7`
- `spread` 변경 6주기: 주기 c마다 left 행 `c * 100`부터 100행을 고쳐 쓰고(11번째마다 삭제), right 행 `c % 2000`의 key를 옮기고, left 행 `10000 + c`를 추가하며, 3주기마다 minimum을 100과 400 사이에서 옮깁니다.
- `memory` 매체

## 출력

전략과 주기마다 JSON 한 줄을 `--output` 파일에 쓰고, `--output`을 생략하면 줄마다 로그의 info 이벤트 하나로 남깁니다.

| 필드                                                          | 값                                                              |
| ------------------------------------------------------------- | --------------------------------------------------------------- |
| `strategy`, `medium`, `cycle`                                 | 전략, 매체, 주기(0은 bootstrap)                                 |
| `sequence`, `minimum`                                         | 질의가 읽는 커밋 sequence와 조건                                |
| `left_rows`, `right_rows`                                     | 데이터 곁의 행 수                                               |
| `moved_bytes`                                                 | 매체가 옮긴 바이트(길이 접두 8바이트 포함)                      |
| `encode_ns`, `carry_ns`, `install_ns`, `query_ns`, `total_ns` | 인코딩, frame과 운반, 디코딩과 설치, 조인과 소비, 그 합(나노초) |
| `result_rows`, `result_groups`, `result_sum`                  | 결과 행 수, key 그룹 수, 값의 합                                |

## 옵션

| 옵션                          | 환경 변수                                             | 기본값                               |
| ----------------------------- | ----------------------------------------------------- | ------------------------------------ |
| `--left`, `--right`, `--keys` | `PLACEMENT_LEFT`, `PLACEMENT_RIGHT`, `PLACEMENT_KEYS` | 10000, 2000, 1000                    |
| `--cycles`                    | `PLACEMENT_CYCLES`                                    | 6                                    |
| `--changed`                   | `PLACEMENT_CHANGED`                                   | 100                                  |
| `--mutations`                 | `PLACEMENT_MUTATIONS`                                 | `spread` (또는 `point`)              |
| `--medium`                    | `PLACEMENT_MEDIUM`                                    | `memory` (또는 `store`)              |
| `--root`                      | `PLACEMENT_ROOT`                                      | `target/placement-cost`              |
| `--snapshot`                  | `PLACEMENT_SNAPSHOT`                                  | 생성 관계                            |
| `--output`                    | `PLACEMENT_OUTPUT`                                    | 로그                                 |
| `--wasm-direct`               | `WASM_DIRECT`                                         | `cargo run`으로 빌드한 `wasm-direct` |
| `--cargo`, `--target-dir`     | `CARGO`, `CARGO_TARGET_DIR`                           | `cargo`, `target`                    |

`store` 매체는 옮기는 페이로드마다 [wasm-direct-fs](../../contrib/wasm-direct-fs/README.md) 파일 하나를 `--root` 아래 새 디렉터리 `placement-cost-<pid>`에 쓰고 다시 읽으며, guest는 마지막 주기 다음에 그 디렉터리를 지웁니다. 로그 수준과 내보내기는 runner가 펼친 `wasm_direct_core::RuntimeBuilder`의 옵션이 정합니다.

## TPC-H 입력

[placement-cost-parquet](../placement-cost-parquet/README.md)이 Parquet 관계를 `--root` 아래 snapshot으로 가져오고, `--snapshot`이 그 snapshot에서 시작합니다.

```sh
just example placement-cost-parquet \
  --left /data/tpch/lineitem.parquet --left-key l_orderkey --left-value l_extendedprice \
  --right /data/tpch/orders.parquet --right-key o_orderkey --right-value o_totalprice \
  --output tpch/selected.pcd
just example placement-cost --snapshot tpch/selected.pcd --mutations point
```

`point` 변경은 주기 c마다 left 행 c를 지우고, right 행 0을 key 1(value `200 + c`)로 옮기고, left 행 `left 행 수 + c`를 key 1(value `3333 + c`)에 추가하고, left 행 0을 홀수 주기에 NULL, 짝수 주기에 key 2(value `54321 + c`)로 옮깁니다. 3의 배수 주기는 `left.value >= 1000000`, 나머지 주기는 `left.value >= 0`을 읽습니다. 두 가격은 소수 둘째 자리까지의 정수 계수이므로 조인 값은 소수 넷째 자리까지의 정수 계수입니다.

## 저장 형식

- 델타: `PCD1`, sequence, minimum, 변경 수(28바이트), little endian. upsert는 tag(0 left, 1 right), id, key 유무, key, value(26바이트), delete는 tag(2 left, 3 right), id(9바이트)입니다. snapshot은 빈 관계에서 상태를 다시 세우는 upsert만의 델타이고, left 행이 먼저, 관계마다 id 순서입니다.
- 결과 행: `PCR1`, 행 수, 그리고 행마다 두 id, key, 128비트 value(40바이트)입니다.
- 매체가 옮기는 모든 페이로드는 8바이트 little-endian 길이 접두 뒤에 섭니다.

## 모듈

| 모듈       | 내용                                                                 | 빌드                 |
| ---------- | -------------------------------------------------------------------- | -------------------- |
| `engine`   | `Side`, `Row`, `Change`, `Delta`, `State`, `Joined`, `Summary`, 조인 | 모든 target          |
| `snapshot` | 델타, snapshot, 결과 행의 인코딩, snapshot 설치 `install`, `Writer`  | 모든 target          |
| `link`     | 길이 접두 frame                                                      | 모든 target          |
| `workload` | `Dimensions`, `Mutations`                                            | `ValueEnum`은 `clap` |
| `medium`   | `Medium`                                                             | `ValueEnum`은 `clap` |
| `measure`  | `Request`, `Movement`, `Cycle`, 그리고 `run`                         | `run`은 `works`      |
| `stdio`    | 표준 입력과 표준 출력                                                | `stdio`              |
| `files`    | wasm-direct-fs root와 `store` 매체 운반                              | `works`              |
| `work`     | `placement/join-update`                                              | `works`              |

[placement-online](../placement-online/README.md)과 [placement-cost-parquet](../placement-cost-parquet/README.md)의 guest가 이 라이브러리를 씁니다.
