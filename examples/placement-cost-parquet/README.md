# Parquet 입력: 두 열의 투영과 조인 snapshot

```sh
just example placement-cost-parquet
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

이 runner는 Parquet 관계 두 개(left, right)에서 key 열과 value 열을 하나씩 투영해 [placement-cost](../placement-cost/) 측정이 시작하는 PCD1 snapshot 하나를 씁니다. 관계는 8,192행 record batch 단위로 흐르고 batch마다 snapshot에 기록되므로, 메모리보다 큰 관계도 batch 하나의 메모리로 지나갑니다.

## 기본 실행

`--left`와 `--right`를 생략하면 runner는 placement-cost가 생성하는 관계를 `--root`(기본 `target/examples`) 아래 새 디렉터리 `placement-cost-parquet-<pid>-<n>`에 `left.parquet`, `right.parquet`으로 쓰고, 그 두 파일을 같은 디렉터리의 `snapshot.pcd`로 가져옵니다.

- left 10,000행: key `i % 1000`, 97번째마다 NULL, value `i % 1000`
- right 2,000행: key `i % 1000`, value `1 + i % 7`
- 두 파일 모두 nullable `Int64` 열 `key`와 `Decimal128(15, 2)` 열 `value`를 담습니다. TPC-H `l_orderkey`, `l_extendedprice`와 같은 열 형식이고, value의 정수 계수가 생성한 값 그대로입니다.

결과는 `--report` 파일(기본 표준 출력)에 덧붙는 JSON 한 줄입니다.

```json
{"output":"target/examples/placement-cost-parquet-495439-0/snapshot.pcd","left":{"rows":10000,"scale":2},"right":{"rows":2000,"scale":2},"product_scale":4,"bytes":312036}
```

| 필드                        | 값                                                               |
| --------------------------- | ---------------------------------------------------------------- |
| `output`                    | 쓴 snapshot 파일                                                 |
| `left.rows`, `right.rows`   | 각 관계의 행 수                                                  |
| `left.scale`, `right.scale` | 각 관계 value 열의 소수 자릿수                                   |
| `product_scale`             | 조인 값(`left.value * right.value`)의 소수 자릿수, 두 scale의 합 |
| `bytes`                     | snapshot 바이트: 헤더 36바이트와 행마다 26바이트                 |

snapshot은 생성한 관계를 bootstrap 헤더(sequence 0)로 담으므로, placement-cost를 이 snapshot으로 실행하면 주기마다 생성 입력의 실행과 같은 `result_rows`와 `result_sum`이 나옵니다. bootstrap 조인은 19,792행이고, 6번째 주기는 11,837행에 합 33,116,101입니다.

```sh
just example placement-cost run --snapshot target/examples/placement-cost-parquet-<pid>-<n>/snapshot.pcd
```

생성 크기는 `--left-rows`, `--right-rows`, `--keys`가 정하고, 열 이름은 `--left-key`, `--left-value`, `--right-key`, `--right-value`가 정해 생성 파일과 투영에 함께 쓰입니다.

## 내 Parquet 파일

```sh
just example placement-cost-parquet \
    --left /data/tpch-sf1/lineitem.parquet --left-key l_orderkey --left-value l_extendedprice \
    --right /data/tpch-sf1/orders.parquet --right-key o_orderkey --right-value o_totalprice \
    --output /data/tpch-sf1/selected.pcd
```

`--left`와 `--right`는 함께 쓰고, 각각 파일 여러 개를 반복하거나 쉼표로 이어 받습니다. 행 identity는 관계마다 0부터 세고, 주어진 파일 순서대로 이어집니다. `--output`을 생략하면 `--root` 아래 새 디렉터리의 `snapshot.pcd`에 씁니다. `placement-cost prepare`는 `tpchgen-cli` 출력에 이 명령을 그대로 실행합니다.

## 열 형식

| 열    | 형식                                                         | snapshot의 값                                                                                    |
| ----- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| key   | `Int32`, `Int64`, `UInt32`, `UInt64`, scale 0의 `Decimal128` | `i64` 값을 `u64` key로 일대일 대응(`-1`은 `2^64 - 1`), NULL은 NULL key로 남아 조인 결과에서 빠짐 |
| value | 같은 정수 형식, 임의 scale의 `Decimal128`                    | scale을 뺀 정수 계수                                                                             |

value의 NULL, 64비트를 넘는 정수, 소수 자릿수를 지닌 key 열, 한 관계 안에서 서로 다른 value scale은 오류로 끝납니다. 압축은 무압축, Snappy, ZSTD, GZIP을 읽습니다.

## 옵션

| 옵션                                    | 환경 변수                                                   | 기본값                                     |
| --------------------------------------- | ----------------------------------------------------------- | ------------------------------------------ |
| `--left`, `--right`                     | `EXAMPLE_PARQUET_LEFT`, `EXAMPLE_PARQUET_RIGHT`             | 생성한 관계                                |
| `--left-key`, `--right-key`             | `EXAMPLE_PARQUET_LEFT_KEY`, `EXAMPLE_PARQUET_RIGHT_KEY`     | `key`                                      |
| `--left-value`, `--right-value`         | `EXAMPLE_PARQUET_LEFT_VALUE`, `EXAMPLE_PARQUET_RIGHT_VALUE` | `value`                                    |
| `--output`                              | `EXAMPLE_PARQUET_OUTPUT`                                    | `--root` 아래 새 디렉터리의 `snapshot.pcd` |
| `--root`                                | `EXAMPLE_DATA_ROOT`                                         | `target/examples`                          |
| `--report`                              | `EXAMPLE_PARQUET_REPORT`                                    | `/dev/stdout`                              |
| `--left-rows`, `--right-rows`, `--keys` | `PLACEMENT_LEFT`, `PLACEMENT_RIGHT`, `PLACEMENT_KEYS`       | 10000, 2000, 1000                          |

생성 크기의 환경 변수는 placement-cost runner와 같으므로, `.env` 하나가 두 runner의 생성 관계를 함께 정합니다. `--features tracing`으로 빌드한 runner는 파일마다의 투영과 가져오기 완료를 표준 오류에 기록합니다.

## 출력 파일

snapshot과 생성한 Parquet 파일은 placement-cost의 `files::publish`로 씁니다. 대기 이름의 새 파일에 쓰고, fsync하고, 최종 이름으로 링크하고, 디렉터리를 fsync합니다. 그래서 최종 이름의 파일은 완전한 파일이고, 같은 이름의 기존 파일은 제 바이트를 지킨 채 실행이 오류로 끝납니다.

## 크레이트

| 디렉터리  | 크레이트                                           | 내용                                                                                                                      |
| --------- | -------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `guest/`  | `wasm-direct-example-placement-cost-parquet-guest` | `Projection`, `rows`, `import`, `Projected`, `Imported`: Parquet 열 투영과 placement-cost `snapshot::Writer`로의 스트리밍 |
| `runner/` | `wasm-direct-example-placement-cost-parquet`       | clap 옵션, 생성 관계의 Parquet 쓰기, JSON 출력                                                                            |

엔진, snapshot 형식, 파일 게시는 [placement-cost의 공유 라이브러리](../placement-cost/README.md#공유-라이브러리) `wasm-direct-example-placement-cost-guest`에서 옵니다.
