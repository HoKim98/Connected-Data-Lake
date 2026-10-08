# PolyASM 벤치마크

```sh
just example polyasm-bench
```

기본 명령은 guest 하나를 native, Wasmtime, PolyASM 엔진으로 빌드하고, 시나리오 목록의 모든 work를 `wasm-direct bench`로 엔진마다 측정합니다. 모든 레인이 같은 시나리오, 같은 criterion 설정, 같은 payload, 같은 CPU 고정을 받으므로 두 행의 차이는 엔진의 차이입니다. 옵션 목록은 `--help`가 보여 줍니다.

## 구성

| 경로                                             | 역할                                                                                       |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| [guest](guest/src/lib.rs)                        | `wasm-direct-example-polyasm-bench-guest`, `yield` 네임스페이스의 work 33개                |
| [kernels](guest/src/kernels.rs)                  | CRC-32, binary64 내적, 순열 gather 커널과 컴파일 시점 입력                                 |
| [runner](runner/src/main.rs)                     | `wasm-direct-example-polyasm-bench`, 명령 `run`·`inspect`·`report`·`compare`·`kernel-data` |
| [scenarios/original.txt](scenarios/original.txt) | 진입, yield, 복사, 할당, regex, ePipe work 29개                                            |
| [scenarios/academic.txt](scenarios/academic.txt) | 학술 커널 work 4개                                                                         |

## Work

| 이름                                             | 측정 대상                                                         |
| ------------------------------------------------ | ----------------------------------------------------------------- |
| `noop`                                           | work 진입과 첫 poll의 완료                                        |
| `yield-now-by-guest`                             | guest 실행기에 한 번 양보                                         |
| `yield-now-by-host`                              | host 시계로 1 ns 대기                                             |
| `copy-{8,64,4-kib}[-1000-x]`                     | 읽기 전용 블록을 스택 블록으로 1회 또는 1000회 복사               |
| `malloc-{0,8,64,4-kib}-{uninit,zeroed}[-1000-x]` | 블록 1개 또는 1000개를 동시에 할당한 뒤 함께 해제                 |
| `regex-stage-1`                                  | `polytime` 패턴 컴파일                                            |
| `regex-stage-2`                                  | 패턴 컴파일과 16 KiB 텍스트 전체 매치 개수 계산                   |
| `epipe-stage-1`                                  | ePipe 명령 생성                                                   |
| `epipe-stage-2`                                  | `polyasm-bench.src`를 256 KiB 단위로 `polyasm-bench.sink`에 복사  |
| `crc-32-256`, `crc-32-65536`                     | 테이블 CRC-32/ISO-HDLC, 입력 앞 256 B와 64 KiB 전체               |
| `dot-f-64-4096`                                  | 주기 17과 13 수열의 binary64 내적, 모든 곱과 부분합이 정확한 정수 |
| `gather-u-32-4096`                               | 홀수 보폭 2053 순열로 값 4096개를 모으는 wrapping 합              |

`#[export]`는 work 이름을 kebab-case로 게시하므로, 소스의 `name`과 시나리오 목록의 이름이 그대로 일치합니다. 모든 결과는 `black_box`를 지나므로 각 엔진이 같은 단계를 수행합니다.

## 측정 흐름

1. `--blocks`개의 4 KiB 블록(기본 64)을 `/dev/urandom` 또는 `--payload` 파일에서 읽어 `<build-root>/run/polyasm-bench.src`에 씁니다.
2. benchmarker `wasm-direct`를 `--features`(기본 `bench,dylib-polytime,dylib-wasm-wasmtime,runtime-interpreter,runtime-jit`)로 빌드합니다. `--benchmarker`가 이미 빌드된 바이너리를 지정하면 그 바이너리를 씁니다.
3. PolyASM 레인이 있으면 `polytime-frontend-llvm`의 `polyasm-llvm-emit`를 빌드합니다. `--emitter`(환경 변수 `POLYASM_LLVM_EMITTER`)가 이미 빌드된 emitter를 지정하면 그 emitter를 씁니다.
4. 산출물 종류마다 guest를 한 번 빌드합니다.

   | 산출물                                                 | 레인                           | 빌드                                                               |
   | ------------------------------------------------------ | ------------------------------ | ------------------------------------------------------------------ |
   | `native/libwasm_direct_example_polyasm_bench_guest.so` | `native`                       | host 타깃, `--features unwind`                                     |
   | `wasm/wasm_direct_example_polyasm_bench_guest.wasm`    | `wasmtime`                     | `--target wasm32-unknown-unknown`                                  |
   | `poly/wasm_direct_example_polyasm_bench_guest.poly`    | `polytime-aot`, `polytime-jit` | `cargo +polyasm-stage1-llvm`, `--target polyasm32-unknown-unknown` |

   PolyASM 툴체인(`--polyasm-toolchain`, 환경 변수 `POLYASM_BENCH_TOOLCHAIN`)의 rustc는 workspace `rust-version`과 같은 릴리스를 사용합니다. PolyASM 빌드는 codegen backend를 `--config target.<triple>.rustflags=["-Zcodegen-backend=llvm"]`로, emitter 경로를 `--config env.POLYASM_LLVM_EMITTER="<path>"`로 cargo 설정에 실어 toolchain의 rustc에 전달합니다.
5. `.poly`를 `polytime::Runtime`으로 읽습니다. 이 runtime은 컨테이너를 디코드·링크하는 `PolyasmFrontend`와 레코드 진입과 단계마다 값을 매기는 `CostPlugin`을 조합합니다. 결과는 `poly_records`, `poly_steps`, `poly_price` 사실입니다.
6. 레인마다 `wasm-direct --edma-kind blocking bench`를 `<build-root>/run`에서 실행합니다. 시나리오 목록은 `--name '^(?:noop|...)$'` 하나로 합쳐지고, criterion 기록은 `--output-directory <build-root>/criterion`에 쌓입니다. PolyASM 레인은 `--polytime-mode aot` 또는 `--polytime-mode jit`을 받습니다. `--` 뒤의 인자는 모든 레인의 benchmarker에 그대로 전달됩니다.

PolyASM 레인의 실행은 `wasm-direct-dylib-polytime`이 조합한 `polytime` runtime이 담당합니다. `aot` 레인은 ahead-of-time backend와 host machine emission(`machine-host`)으로 컨테이너를 공유 객체로 내보낸 뒤 그 이미지에 진입하고, `jit` 레인은 컨테이너를 benchmarker 프로세스 안에서 디코드·링크하여 진입합니다.

## 출력

`run`은 사실 하나를 `key<TAB>value` 한 줄로 `--output` 파일(기본 `/dev/stdout`)에 씁니다. `inspect`, `report`, `compare`, `kernel-data`도 같은 `--output`으로 결과를 씁니다.

| 키                                         | 값                                                 |
| ------------------------------------------ | -------------------------------------------------- |
| `scenarios`                                | 측정할 시나리오 개수                               |
| `src_bytes`                                | payload 바이트 수                                  |
| `host_build_exit`                          | benchmarker 빌드 종료 코드                         |
| `emitter_build_exit`                       | emitter 빌드 종료 코드                             |
| `guest_build_{native,wasm,poly}_exit`      | 산출물별 guest 빌드 종료 코드                      |
| `poly_records`, `poly_steps`, `poly_price` | `.poly`의 레코드 수, 단계 수, `CostPlugin` 가격 합 |
| `bench_<lane>_exit`                        | 레인 benchmarker 종료 코드                         |
| `sink_after_<lane>`                        | 레인이 끝난 뒤 `polyasm-bench.sink`의 바이트 수    |

빌드 루트(`--build-root`, 환경 변수 `POLYASM_BENCH_BUILD_ROOT`, 기본 `target/polyasm-bench`)의 구조는 다음과 같습니다.

| 디렉터리           | 내용                                          |
| ------------------ | --------------------------------------------- |
| `host`             | benchmarker와 emitter의 cargo target 디렉터리 |
| `guest/<kind>`     | 산출물 종류별 guest cargo target 디렉터리     |
| `artifacts/<kind>` | 레인이 읽는 guest 산출물                      |
| `run`              | benchmarker 작업 디렉터리, payload와 sink     |
| `criterion`        | 레인별 criterion 기록                         |

## CPU 고정

```sh
just example polyasm-bench --cpu 2 --numa-node 0
```

`--cpu`(환경 변수 `EXAMPLE_CPU`)는 측정 프로세스를 `fork`와 `exec` 사이에서 `sched_setaffinity`로 한 코어에 고정하고, `--numa-node`(환경 변수 `EXAMPLE_NUMA_NODE`)는 같은 자리에서 `set_mempolicy(MPOL_BIND)`로 메모리 노드를 정합니다. runner 자신의 affinity는 호출자가 준 그대로입니다.

## 레인 선택

```sh
just example polyasm-bench --lane native,polytime-aot,polytime-jit \
  --scenarios examples/polyasm-bench/scenarios/academic.txt
```

## 레코드와 가격 보기

```sh
cargo run --release -p wasm-direct-example-polyasm-bench -- inspect \
  --artifact target/polyasm-bench/artifacts/poly/wasm_direct_example_polyasm_bench_guest.poly \
  --record crc --steps
```

`inspect`는 `run`과 같은 `PolyasmFrontend`·`CostPlugin` runtime으로 컨테이너를 읽고, 레코드마다 `record=<n> steps=<n> price=<n> name=<name>` 한 줄을 씁니다. `--steps`는 각 단계의 opcode와 callee를 덧붙입니다. `--polyasm-heap-end`와 `--cost-*` 옵션은 frontend와 cost plugin의 설정 그대로입니다.

## 보고서와 비교

```sh
cargo run --release -p wasm-direct-example-polyasm-bench -- report \
  --criterion target/polyasm-bench/criterion --facts facts.tsv --output report.json

cargo run --release -p wasm-direct-example-polyasm-bench -- compare \
  --before before/criterion --after after/criterion --output compare.json
```

`report`는 시나리오와 레인마다 criterion의 호출당 산술 평균(ns), bootstrap 구간, 샘플 수, 레인 종료 코드를 JSON 행으로 쓰고, PolyASM 레인의 평균을 native와 Wasmtime 평균으로 나눈 비율과 1을 넘는 비율의 개수를 덧붙입니다. `compare`는 두 기록의 같은 행을 나란히 두고 `after/before` 비율과 변화율(%)을 씁니다. 두 비율 모두 점 평균의 비율이며, 각 구간은 각 평균에 대한 구간입니다.

## 커널 데이터

```sh
cargo run --release -p wasm-direct-example-polyasm-bench -- kernel-data \
  --directory target/polyasm-bench/kernel-data
```

`kernel-data`는 guest가 컴파일 시점에 만든 입력을 그대로 파일로 쓰고, guest 커널이 그 입력에서 계산한 답을 씁니다. 다른 구현은 이 파일을 읽어 같은 입력에서 같은 답을 냅니다.

| 파일                       | 내용                                                               |
| -------------------------- | ------------------------------------------------------------------ |
| `crc32-256.bin`            | CRC-32 입력 앞 256 B                                               |
| `crc32-65536.bin`          | CRC-32 입력 64 KiB, 바이트 `i` = `73 i + 29 (i >> 8) + 19` mod 256 |
| `dot-left-f64le.bin`       | `i mod 17`, little-endian binary64                                 |
| `dot-right-f64le.bin`      | `i mod 13`, little-endian binary64                                 |
| `gather-values-u32le.bin`  | `0x9e3779b9 i + 0x7f4a7c15`, little-endian `u32`                   |
| `gather-indices-u32le.bin` | `2053 i + 17` mod 4096, little-endian `u32`                        |

| 커널               | 답           |
| ------------------ | ------------ |
| `crc-32-256`       | `1571329663` |
| `crc-32-65536`     | `4144993319` |
| `dot-f-64-4096`    | `196561`     |
| `gather-u-32-4096` | `3363014656` |
