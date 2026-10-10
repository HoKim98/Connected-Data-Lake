# Parquet 입력: 두 열의 투영과 조인 snapshot

```sh
just example placement-cost-parquet
```

Parquet 관계 두 개(left, right)에서 key 열과 value 열을 하나씩 투영해 [placement-cost](../placement-cost/README.md) 측정이 시작하는 snapshot 하나를 씁니다. 모든 파일은 `--root` 아래 [wasm-direct-fs](../../contrib/wasm-direct-fs/README.md) 이름입니다.

## 실행 구조

1. runner가 관계 파일을 `--root`의 새 디렉터리 `placement-cost-parquet-<pid>`에 둡니다. `--left`와 `--right`를 주면 그 호스트 파일들을 `<순번>-left.parquet`, `<순번>-right.parquet`으로 옮기고, 생략하면 placement-cost가 생성하는 관계를 `left.parquet`, `right.parquet`으로 씁니다.
2. runner가 guest 패키지 `wasm-direct-example-placement-cost-parquet-guest`, work `placement/parquet-import`, 요청 JSON을 `wasm-direct run`에 넘기고, `wasm-direct`가 guest를 빌드해 실행합니다.
3. guest가 wasm-direct-fs로 파일을 읽고 두 열을 8,192행 record batch 단위로 디코딩해 snapshot 하나(sequence 0)에 쓰고, 요청이 정한 이름으로 저장한 뒤 답 JSON 한 줄을 표준 출력에 씁니다.
4. runner가 그 줄을 `--report` 파일에 쓰고, `--report`를 생략하면 로그의 info 이벤트 하나로 남깁니다.

```json
{"output":"placement-cost-parquet-495439/snapshot.pcd","left":{"rows":10000,"scale":2},"right":{"rows":2000,"scale":2},"product_scale":4,"bytes":312028}
```

| 필드                        | 값                                                               |
| --------------------------- | ---------------------------------------------------------------- |
| `output`                    | 쓴 snapshot의 wasm-direct-fs 이름                                |
| `left.rows`, `right.rows`   | 각 관계의 행 수                                                  |
| `left.scale`, `right.scale` | 각 관계 value 열의 소수 자릿수                                   |
| `product_scale`             | 조인 값(`left.value * right.value`)의 소수 자릿수, 두 scale의 합 |
| `bytes`                     | snapshot 바이트: 헤더 28바이트와 행마다 26바이트                 |

## 생성 관계

- left 10,000행: key `i % 1000`, 97번째 행마다 NULL, value `i % 1000`
- right 2,000행: key `i % 1000`, value `1 + i % 7`
- 두 파일 모두 nullable `Int64` 열 `key`와 `Decimal128(15, 2)` 열 `value`를 담습니다. TPC-H `l_orderkey`, `l_extendedprice`와 같은 열 형식이고, value의 정수 계수가 생성한 값 그대로입니다.

snapshot은 생성 관계를 sequence 0으로 담으므로, placement-cost를 이 snapshot으로 실행하면 생성 입력의 실행과 같은 결과 행이 나옵니다. 기본 root는 placement-cost와 같은 `target/placement-cost`입니다.

```sh
just example placement-cost --snapshot placement-cost-parquet-<pid>/snapshot.pcd
```

## 내 Parquet 파일

```sh
just example placement-cost-parquet --root /data/fs \
  --left /data/tpch/lineitem.parquet --left-key l_orderkey --left-value l_extendedprice \
  --right /data/tpch/orders.parquet --right-key o_orderkey --right-value o_totalprice \
  --output tpch/selected.pcd
```

`--left`와 `--right`는 함께 쓰는 호스트 파일 목록이고, 쉼표로 파일 여러 개를 잇습니다. 행 identity는 관계마다 0부터 세고, 주어진 파일 순서대로 이어집니다. `--output`은 wasm-direct-fs 이름이고, 생략하면 새 디렉터리의 `snapshot.pcd`에 씁니다.

## 열 형식

| 열    | 형식                                                         | snapshot의 값                                                                                   |
| ----- | ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------- |
| key   | `Int32`, `Int64`, `UInt32`, `UInt64`, scale 0의 `Decimal128` | `i64` 값을 `u64` key로 일대일 대응(`-1`은 `2^64 - 1`), NULL은 NULL key로 남아 결과에서 짝이 0개 |
| value | 같은 정수 형식, 임의 scale의 `Decimal128`                    | scale을 뺀 정수 계수                                                                            |

value 열은 모든 행에 값을 담고, 한 관계의 파일들은 value scale 하나를 함께 쓰며, key 열은 정수만 담습니다. 이 형식을 벗어난 파일은 오류로 끝납니다. 압축은 무압축, Snappy, ZSTD, GZIP을 읽습니다.

## 옵션

| 옵션                                    | 환경 변수                                             | 기본값                               |
| --------------------------------------- | ----------------------------------------------------- | ------------------------------------ |
| `--left`, `--right`                     | `PARQUET_LEFT`, `PARQUET_RIGHT`                       | 생성 관계                            |
| `--left-key`, `--right-key`             | `PARQUET_LEFT_KEY`, `PARQUET_RIGHT_KEY`               | `key`                                |
| `--left-value`, `--right-value`         | `PARQUET_LEFT_VALUE`, `PARQUET_RIGHT_VALUE`           | `value`                              |
| `--left-rows`, `--right-rows`, `--keys` | `PLACEMENT_LEFT`, `PLACEMENT_RIGHT`, `PLACEMENT_KEYS` | 10000, 2000, 1000                    |
| `--root`                                | `PLACEMENT_ROOT`                                      | `target/placement-cost`              |
| `--output`                              | `PARQUET_OUTPUT`                                      | 새 디렉터리의 `snapshot.pcd`         |
| `--report`                              | `PARQUET_REPORT`                                      | 로그                                 |
| `--wasm-direct`                         | `WASM_DIRECT`                                         | `cargo run`으로 빌드한 `wasm-direct` |
| `--cargo`, `--target-dir`               | `CARGO`, `CARGO_TARGET_DIR`                           | `cargo`, `target`                    |

생성 크기와 root의 환경 변수는 placement-cost runner와 같으므로, `.env` 하나가 두 runner의 생성 관계와 root를 함께 정합니다. 로그 수준과 내보내기는 runner가 펼친 `wasm_direct_core::RuntimeBuilder`의 옵션이 정합니다.

## 크레이트

| 디렉터리  | 크레이트                                           | 내용                                                                                                                                                             |
| --------- | -------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guest/`  | `wasm-direct-example-placement-cost-parquet-guest` | `import` (`Projection`, `Request`, `Projected`, `Imported`, `works`: 투영과 snapshot 쓰기), `column` (Arrow 열을 64비트 정수로), `placement/parquet-import` work |
| `runner/` | `wasm-direct-example-placement-cost-parquet`       | clap 설정, 생성 관계의 Parquet 쓰기, 파일 저장, `wasm-direct run` 실행                                                                                           |

snapshot 형식과 엔진은 [placement-cost의 guest 라이브러리](../placement-cost/README.md#모듈) `wasm-direct-example-placement-cost-guest`에서 옵니다.
