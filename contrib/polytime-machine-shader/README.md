# PolyASM → wgpu

이 machine은 PolyASM의 정수·실수 명령을 WGSL로 내립니다. `wgpu` 엔진은
같은 WGSL을 네이티브 GPU나 브라우저 WebGPU에서 실행합니다. 기본 빌드는
`no_std`이며 WGSL 생성만 포함합니다. `engine` feature가 장치 실행을 추가합니다.

사용자 프로그램은 [GUI 예제](../../examples/README.md)처럼 짧은 Rust 함수로
작성합니다. 예제의 `Always<Accelerator, arch::Gpu>`는 컴파일러에 해당 함수의
GPU 조건을 증명하도록 요구합니다. `Emitter`는 컴파일러와 machine 사이의
명령 인터페이스입니다.

## 계산 실행

```sh
cargo run -p polyasm-examples --features std -- gradient
cargo run -p wasm-direct -- run --machine shader \
  --machine-float r0=0.5 --machine-expect-float r0=0.25 \
  target/polyasm-examples/polyverse_gradient_example.poly
```

`--shader-invocations 16384`는 서로 독립적인 계산 16,384개를 실행합니다.
`--shader-workgroup-size 64`는 한 workgroup의 크기를 지정합니다. 마지막
workgroup의 범위 밖 invocation은 저장 버퍼를 읽지 않습니다.

## AOT 산출물

```sh
cargo run -p wasm-direct -- build --machine shader \
  target/polyasm-examples/polyverse_gradient_example.poly
cargo run -p wasm-direct -- run --machine shader \
  --machine-float r0=0.5 --machine-expect-float r0=0.25 \
  target/polyasm-examples/polyverse_gradient_example.wgsl
```

`.poly` 입력은 실행 시 WGSL로 내리고, `.wgsl` 입력은 저장된 WGSL을 읽습니다.
두 경로 모두 wgpu가 현재 장치에 맞는 pipeline을 생성합니다. 장치별 네이티브
바이너리 캐시를 뜻하는 AOT 형식은 아닙니다.

## 화면 표시

```sh
cargo run -p wasm-direct -- run --gui \
  target/polyasm-examples/polyverse_gradient_example.poly
```

`--gui-engine polyverse`도 같은 엔진을 선택합니다. scalar `f32` 반환값은
RGB 밝기가 되고 알파는 1입니다. 색상 함수는 `#[repr(C)]` 구조체의
`red`, `green`, `blue`, `alpha: f32` 필드를 반환합니다. machine API의
`FragmentColor::Rgba(RgbaReturn { ... })`는 실제 구조체 반환 주소 레지스터,
메모리 위치와 입력 실수 레지스터를 명시합니다. 컴파일러가 사용하는 숨은 반환
포인터에 따라 LLVM과 Cranelift의 입력 배치가 달라도 표현할 수 있습니다.
기존 엔진과 연결하는 방법은 [Polyverse](../polyverse/README.md)에 있습니다.

## 장치 데이터

`Invocation`은 정수와 실수 register file을 가집니다. 호출 앱은
`invocation.floating[Register::R0]`처럼 전용 enum으로 접근합니다. 업로드는
각 값을 명시적인 little-endian 바이트로 기록하며 Rust 메모리를 캐스팅하지
않습니다. 저장 버퍼에서 invocation 하나는 정확히 388바이트입니다. 마지막
4바이트는 `ExecutionStatus`이며 성공, 메모리 범위 오류 또는 미정의 private slot 복원 오류를 나타냅니다.
정수 register file은 `u64`이며 WGSL은 `Integer { lower: u32, upper: u32 }`로
각 값을 보존합니다. 정수 256바이트, 실수 128바이트, 상태 4바이트 순서입니다.
독립적으로 저장한 WGSL도 이 필드 배치와 workgroup 크기를 검사합니다.

`Engine::kernel`로 pipeline을 한 번 만든 뒤 `Engine::dispatch`로 기존
command encoder에 작업을 기록합니다. 버퍼는 GPU에 유지할 수 있고 다운로드는
선택 사항입니다. `Partition` 단위로 브라우저와 서버가 같은 계산을 실행할 수
있습니다. 네트워크 전송과 여러 서버에 작업을 배치하는 실행기는 포함하지 않습니다.

현재 machine은 독립 invocation의 32비트 scalar 계산, 64비트 정수 저장과 private 선형 메모리를
지원합니다. `machine.memory(LinearMemory { bytes, initial })`로 정확한 바이트
크기와 초기 바이트를 지정합니다. 나머지 공간은 0으로 초기화되고 invocation마다
독립적입니다. GPU에 영구 유지하는 `Partition`은 레지스터 상태이며 이 private
메모리는 dispatch 사이에 유지되지 않습니다.

`Zext32`는 32비트 주소와 값을 기존 레지스터 이름으로 복사합니다.
`O32` 주소 형식의 8·16·32비트 정수 및 32비트 실수 load/store를 지원합니다.
각 명령이 지정한 endian을 따르며 정렬되지 않은 주소도 처리합니다. 주소 계산
넘침, 음수 주소와 마지막 바이트까지의 범위를 검사합니다. WGSL의 private
`array<vec4<u32>>` 한 원소에 16바이트를 저장합니다. 물리 배열은 마지막
16바이트 경계까지 패딩하지만 접근 허용 범위는 지정한 논리 크기와 같습니다.
초기 이미지 전체를 정적 WGSL 값으로 보존하며, 바이트마다 초기화 실행문을
생성하지 않습니다. 큰 private 초기 이미지의 드라이버 컴파일 비용은 남아 있습니다.

잘못된 접근은 호출 전체를 종료합니다. compute는 오류 상태를 기록하고 원래
레지스터를 유지하며 fragment는 해당 픽셀을 discard합니다. 공유 메모리,
texture, barrier, 일반 64비트 산술 및 임의 제어 흐름은 아직 구현되지 않았습니다.
패킷 context를 요구하는 20개 명령도 거부하며 선형 메모리 주소로 치환하지
않습니다.

`Bswap16`, `Bswap32`, `Bswap64`는 각 폭의 바이트 순서를 바꿉니다.
16·32비트 결과는 상위 비트를 0으로 채우며 동일한 입력·출력 레지스터도 지원합니다.
`Xmov`와 `Xconst64`는 64비트 전체를 보존합니다. signed constant는 64비트로
부호 확장하며 32비트 산술 결과는 상위 32비트를 0으로 채웁니다.

`XSpill64`와 `XRestore64`는 호출마다 독립적인 64비트 slot을 사용합니다.
slot은 일반 WGSL 함수 지역 변수이며 게스트 선형 메모리로 접근할 수 없습니다.
callee가 같은 slot 번호를 사용해도 caller의 값은 유지됩니다. 도달한 spill이
없는 restore는 `UndefinedPrivateSlot`을 반환하며 계산 결과를 커밋하지 않습니다.
slot 번호는 전체 `u16` 범위이며 실제 사용하는 번호만 선언합니다. WGSL의
재귀 호출 제한은 그대로 적용됩니다. packet provenance를 요구하는 명령은 지원하지 않습니다.

## 검증과 측정

```sh
cargo test -p polytime-machine-shader --features engine
cargo test -p polyasm-examples --features std,compiler-tests --test shaders
```

machine 시험은 257개 invocation의 메모리 격리와 부분 workgroup,
signed load·endian·정렬·범위 오류·호출 오류 전파, 두 컴파일러의 반환 배치에서
각각 256개의 RGBA 픽셀을 검사합니다. examples 시험은 실제 게스트 컴파일부터
compute 결과와 fragment 픽셀까지 검사합니다.
[브라우저 시험](../polyasm-examples/README.md#브라우저-webgpu)은 실제 WebGPU
계산과 Polyverse canvas 표시를 검사합니다. 소프트웨어 어댑터에서의 통과는
물리 GPU 성능에 대한 증거가 아닙니다.

```sh
cargo run -p polyasm-examples --features std -- gradient \
  --toolchain polyasm-stage1 --backend cranelift
cargo run -p wasm-direct -- bench --machine shader \
  --shader-invocations 16384 --machine-float r0=0.5 \
  --machine-expect-float r0=0.25 --sample-size 32 \
  --machine-perf PERF.csv \
  target/polyasm-examples/polyverse_gradient_example.poly
```

`PERF.csv`의 측정 구간은 command encoding, dispatch, submission과 완료
대기입니다. pipeline 생성과 결과 readback은 측정 밖이며, 각 표본의 결과는
별도로 검사합니다. 값은 최소·평균·최대 시간이며 신뢰 구간이 아닙니다.
