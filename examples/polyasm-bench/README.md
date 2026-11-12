# PolyASM 벤치마크

```sh
just example polyasm-bench
```

기본 명령은 guest 하나를 native, Wasmtime, PolyASM 엔진으로 빌드하고, 시나리오 목록의 모든 work를 `wasm-direct bench`로 엔진마다 측정합니다. 모든 레인이 같은 시나리오와 같은 criterion 설정을 받으므로 두 행의 차이는 엔진의 차이입니다. 옵션 목록은 `--help`가 보여 줍니다.

## 구성

| 경로                                             | 역할                                                                                                      |
| ------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| [guest](guest/src/lib.rs)                        | `wasm-direct-example-polyasm-bench-guest`, `yield` 네임스페이스의 work 275개                              |
| [kernels](guest/src/kernels.rs)                  | CRC-32, binary64 내적, 순열 gather 커널과 컴파일 시점 입력                                                |
| [grid](guest/src/grid.rs)                        | 크기, 정렬, 반복 축을 교차한 grid work 244개                                                              |
| [runner](runner/src/main.rs)                     | `wasm-direct-example-polyasm-bench`, 명령 `run`, `compose`, `inspect`, `report`, `compare`, `kernel-data` |
| [sources/kernels.c](sources/kernels.c)           | `compose`의 C frontend가 읽는 C 단위: 내적과 바이트 fold                                                  |
| [scenarios/original.txt](scenarios/original.txt) | 진입, yield, 복사, 할당, 정규 표현식 work 27개                                                            |
| [scenarios/academic.txt](scenarios/academic.txt) | 학술 커널 work 4개                                                                                        |
| [scenarios/grid.txt](scenarios/grid.txt)         | grid work 244개                                                                                           |

## Work

| 이름                                             | 측정 대상                                                         |
| ------------------------------------------------ | ----------------------------------------------------------------- |
| `noop`                                           | work 진입과 첫 poll의 완료                                        |
| `yield-now-by-guest`                             | guest 실행기에 한 번 양보                                         |
| `yield-now-by-host`                              | host 시계로 1 ns 대기                                             |
| `copy-{8,64,4-kib}[-1000-x]`                     | 읽기 전용 블록을 스택 블록으로 1회 또는 1000회 복사               |
| `malloc-{0,8,64,4-kib}-{uninit,zeroed}[-1000-x]` | 블록 1개 또는 1000개를 함께 할당한 뒤 함께 해제                   |
| `regex-stage-1`                                  | 패턴 `record` 컴파일                                              |
| `regex-stage-2`                                  | 패턴 컴파일과 16 KiB 텍스트 전체의 매치 개수 계산                 |
| `crc-32-256`, `crc-32-65536`                     | 테이블 CRC-32/ISO-HDLC, 입력 앞 256 B와 64 KiB 전체               |
| `dot-f-64-4096`                                  | 주기 17과 13 수열의 binary64 내적, 모든 곱과 부분합이 정확한 정수 |
| `gather-u-32-4096`                               | 홀수 보폭 2053 순열로 값 4096개를 모으는 wrapping 합              |

## Grid

grid work는 각 커널을 빈 크기부터 마지막 단계 캐시를 넘는 크기까지, 64바이트 경계와 그 경계에서 한 원소 떨어진 자리에서, 한 번과 천 번 연속으로 실행합니다. 이름은 `<work>[-<mode>]-<size>[-1000-x]` 형식입니다.

| 이름                                                      | 측정 대상                                                                       |
| --------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `copy-{aligned,unaligned}-<bytes>[-1000-x]`               | 블록 하나를 다른 블록으로 복사                                                  |
| `compare-{aligned,unaligned}-<bytes>[-1000-x]`            | 같은 내용의 두 블록 비교                                                        |
| `crc-32-{aligned,unaligned}-<bytes>[-1000-x]`             | 테이블 CRC-32/ISO-HDLC                                                          |
| `dot-f-64-{aligned,unaligned}-<elements>[-1000-x]`        | 주기 17과 13 수열의 binary64 내적                                               |
| `gather-u-32-{aligned,unaligned}-<elements>[-1000-x]`     | 원소 수에 대한 보폭 2053 순열로 모으는 wrapping 합                              |
| `malloc-<bytes>-{uninit,zeroed}[-1000-x]`                 | 실행 시점 크기 블록 1개 또는 1000개의 할당과 해제                               |
| `regex-stage-1-1000-x`, `regex-stage-2-<bytes>[-1000-x]`  | 패턴 컴파일 1000회, 패턴 컴파일과 haystack 앞 `<bytes>` 바이트의 매치 개수 계산 |

바이트 크기는 0, 1, 8, 13, 64, 100, 1000, 4 KiB, 64 KiB, 1 MiB, 16 MiB이고 원소 수는 0, 1, 8, 13, 64, 100, 1000, 4096, 16384, 262144, 4194304입니다. 13과 100, 1000은 2의 거듭제곱과 벡터 폭에서 벗어난 크기입니다. `-1000-x`는 16 MiB와 4194304 원소 아래의 모든 크기에 있습니다. 크기와 seed는 0 워드의 volatile 읽기와 합쳐져 실행 시점에 도착하고, 입력은 work의 첫 실행이 seed로 만든 블록에 있으며, 모든 work는 답을 benchmarker에 돌려줍니다. 순수 커널의 천 번 실행은 앞 실행의 답을 다음 실행이 읽도록 이어집니다.

`#[export]`는 work 이름을 kebab-case로 게시하므로, 소스의 `name`과 시나리오 목록의 이름이 그대로 일치합니다. 모든 결과는 `black_box`를 지나므로 각 엔진이 같은 단계를 수행합니다.

## 측정 흐름

1. 산출물 종류마다 guest를 한 번 빌드합니다. 빌드 하나가 실패하면 run은 그 종료 코드로 끝납니다.

   | 산출물                                                 | 레인                           | 빌드                                                               |
   | ------------------------------------------------------ | ------------------------------ | ------------------------------------------------------------------ |
   | `native/libwasm_direct_example_polyasm_bench_guest.so` | `native`                       | host 타깃, `--features unwind`                                     |
   | `wasm/wasm_direct_example_polyasm_bench_guest.wasm`    | `wasmtime`                     | `--target wasm32-unknown-unknown`                                  |
   | `poly/wasm_direct_example_polyasm_bench_guest.poly`    | `polytime-aot`, `polytime-jit` | `cargo +polyasm-stage1-llvm`, `--target polyasm32-unknown-unknown` |

   PolyASM 빌드는 codegen backend를 `--config target.<triple>.rustflags=["-Zcodegen-backend=llvm"]`로 cargo 설정에 실어 toolchain의 rustc에 전달합니다. PolyASM 툴체인(`--polyasm-toolchain`, 환경 변수 `POLYASM_BENCH_TOOLCHAIN`)의 rustc는 workspace `rust-version`과 같은 릴리스입니다.
2. `.poly`를 PolyASM frontend로 조합한 `polytime::Runtime`이 읽고, 레코드 수와 단계 수를 `poly_records`, `poly_steps` 사실로 씁니다.
3. benchmarker `wasm-direct`를 `--features`(기본 `bench,dylib-polytime,dylib-wasm-wasmtime,runtime-interpreter,runtime-jit,runtime-llvm`)로 빌드합니다. `--benchmarker`가 이미 빌드된 바이너리를 가리키면 그 바이너리를 씁니다.
4. 레인마다 `wasm-direct --edma-kind blocking bench`를 `<build-root>/run`에서 실행합니다. 시나리오 목록은 `--name '^(?:noop|...)$'` 하나로 합쳐지고, criterion 기록은 레인마다 `--output-directory <build-root>/criterion/<lane>`에 쌓입니다. criterion은 기록 디렉터리 이름을 식별자의 앞부분으로 짓고, 같은 산출물을 읽는 레인들은 그 앞부분을 공유하므로 레인마다 디렉터리를 따로 둡니다. PolyASM 레인은 `--polytime-mode aot` 또는 `--polytime-mode jit`을 받습니다. `--` 뒤의 인자는 모든 레인의 benchmarker에 그대로 전달됩니다.

PolyASM 레인의 실행은 `wasm-direct-dylib-polytime`이 조합한 runtime이 맡습니다. `aot` 레인은 ahead-of-time backend와 host machine emission으로 컨테이너를 공유 객체로 내보낸 뒤 그 이미지에 진입하고, `jit` 레인은 컨테이너를 benchmarker 프로세스 안에서 디코드하고 링크해 진입합니다.

## 출력

`run`은 사실 하나를 `key<TAB>value` 한 줄로 `--output` 파일(기본 `<build-root>/facts.tsv`)에 쓰고, 같은 사실을 로그의 info 이벤트로 남깁니다. `inspect`, `report`, `compare`, `kernel-data`는 결과를 `--output` 파일(기본 `/dev/stdout`)에 씁니다.

| 키                                    | 값                            |
| ------------------------------------- | ----------------------------- |
| `scenarios`                           | 측정할 시나리오 개수          |
| `host_build_exit`                     | benchmarker 빌드 종료 코드    |
| `guest_build_{native,wasm,poly}_exit` | 산출물별 guest 빌드 종료 코드 |
| `poly_records`, `poly_steps`          | `.poly`의 레코드 수와 단계 수 |
| `bench_<lane>_exit`                   | 레인 benchmarker 종료 코드    |

빌드 루트(`--build-root`, 환경 변수 `POLYASM_BENCH_BUILD_ROOT`, 기본 `target/polyasm-bench`)의 구조는 다음과 같습니다.

| 디렉터리           | 내용                                      |
| ------------------ | ----------------------------------------- |
| `host`             | benchmarker의 cargo target 디렉터리       |
| `guest/<kind>`     | 산출물 종류별 guest cargo target 디렉터리 |
| `artifacts/<kind>` | 레인이 읽는 guest 산출물                  |
| `run`              | benchmarker 작업 디렉터리                 |
| `criterion`        | 레인별 criterion 기록                     |
| `facts.tsv`        | `run`의 사실                              |

## 레인 선택

```sh
just example polyasm-bench --lane native,polytime-aot,polytime-jit \
  --scenarios examples/polyasm-bench/scenarios/academic.txt
```

## 조합

```sh
cargo run --release -p wasm-direct-example-polyasm-bench -- compose \
  --poly target/polyasm-bench/artifacts/poly/wasm_direct_example_polyasm_bench_guest.poly
```

`compose`는 facade의 역할 기능으로 모든 frontend, plugin, backend crate를 `polytime::Runtime` 하나에 조합합니다. C frontend가 [`sources/kernels.c`](sources/kernels.c)를 읽어 clang이 쓴 bitcode를 `compose/kernels.bc`(`--c-bitcode`)에 두고 그 컨테이너 `compose/kernels.poly`를 쓰며, LLVM frontend가 그 bitcode를 C frontend와 같은 레코드와 지시문으로, PolyASM frontend가 guest 컨테이너와 그 컨테이너를, polysrc frontend가 Cranelift crate의 이름 붙은 단위를 읽습니다. admission, bounds, loops, fuel, cost plugin을 이 순서로 묶은 chain이 프로그램마다 변환을 맡고, aot, interpret, jit backend가 각자 걷는 extent를 답합니다. 답마다 `compose_<frontend>_<unit>_<backend>` 사실 한 줄을 `--output` 파일(기본 `<build-root>/compose.tsv`)과 로그에 씁니다. 멈춘 구성 요소는 `_stop` 사실로 남고, 명령은 모든 단위를 돈 뒤 실패로 끝납니다.

## 레코드 보기

```sh
cargo run --release -p wasm-direct-example-polyasm-bench -- inspect \
  --artifact target/polyasm-bench/artifacts/poly/wasm_direct_example_polyasm_bench_guest.poly \
  --record crc --steps
```

`inspect`는 `run`과 같은 `polytime::Runtime`으로 컨테이너를 읽고, 레코드마다 `record=<n> steps=<n> name=<name>` 한 줄을 씁니다. `--steps`는 각 단계의 opcode와 callee를 덧붙입니다.

## 보고서와 비교

```sh
cargo run --release -p wasm-direct-example-polyasm-bench -- report \
  --criterion target/polyasm-bench/criterion --facts facts.tsv --output report.json

cargo run --release -p wasm-direct-example-polyasm-bench -- compare \
  --before before/criterion --after after/criterion --output compare.json
```

`report`는 시나리오와 레인마다 criterion의 호출당 산술 평균(ns), bootstrap 구간, 샘플 수, 레인 종료 코드를 JSON 행으로 쓰고, PolyASM 레인의 평균을 native와 Wasmtime 평균으로 나눈 비율과 1을 넘는 비율의 개수를 덧붙입니다. `compare`는 두 기록의 같은 행을 나란히 두고 `after/before` 비율과 변화율(%)을 씁니다. 두 비율 모두 점 평균의 비율이고, 각 구간은 자기 평균의 구간입니다.

## 커널 데이터

```sh
cargo run --release -p wasm-direct-example-polyasm-bench -- kernel-data \
  --directory target/polyasm-bench/kernel-data
```

`kernel-data`는 guest가 컴파일 시점에 만든 입력을 그대로 파일로 쓰고 파일마다 크기를 씁니다. 다른 구현은 이 파일을 읽어 아래 표의 답을 냅니다.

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
