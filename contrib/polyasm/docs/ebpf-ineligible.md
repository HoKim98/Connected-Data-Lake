# 증명 거부 진단 읽기

`Always` 요구가 실패하면 먼저 진단이 가리키는 함수와 실제 연산을 확인합니다.
다른 함수에 증명을 붙이거나 수동으로 trait을 구현하여 통과시키지 않습니다.

## 부동소수점과 eBPF

```rust
pub fn brightness(horizontal: f32) -> f32 {
    horizontal * horizontal
}
```

이 함수는 실수 계산을 하는 GPU 예제로 사용할 수 있습니다. eBPF의 정수 명령
범위를 요구하면 조건이 맞지 않습니다.

```rust
require_always::<EBPF, arch::Ebpf, _>(brightness);
```

컴파일러는 이 요구를 거부해야 합니다. 계산의 실제 목적이 화면 밝기라면 해당
함수에는 `Always<Accelerator, arch::Gpu>`를 요구합니다. 정수 기반 패킷 처리로
옮길 목적이라면 계산과 입력 표현 자체를 설계해야 합니다.

## 메모리 근거가 끊긴 경우

```rust
let pointer = 1_usize as *const u32;
unsafe { *pointer }
```

`unsafe`는 메모리 범위의 증명이 아닙니다. 컴파일러가 유효한 allocation과
접근 범위를 알 수 없으면 `Always`를 만들 근거가 없습니다. 올바른 참조나
슬라이스를 받고, 필요한 길이를 확인한 뒤 접근하는 소스를 작성합니다.

## 어느 컴파일 단계에서 실패했는지 확인하기

타입 검사와 최종 monomorphization은 다른 단계입니다. `cargo check`가 성공해도
최종 callable의 검증을 수행하는 `cargo build`가 실패할 수 있습니다. 예제의
증명 함수가 실제 codegen 대상인지도 확인합니다.

진단에 내부 컴파일러 오류가 나오면 컴파일러의 결함입니다. 그 오류를 피하려고
증명을 지우거나 검사 대상을 상수 함수로 바꾸면 요청한 조건을 잃습니다.

## 증명 실패와 부정 증명

`require_not_always`는 구체적인 반례를 요구합니다. 컴파일러가 판단할 수 없는
상태에서는 긍정 증명과 부정 증명이 모두 거부될 수 있습니다. 긍정 증명의
실패를 곧바로 부정 증명의 성공으로 해석하지 않습니다.

실제 Linux 로더·verifier·독립 VM에서 얻은 결과는
[공식 테스트 원장](../../polytime-machine-ubpf/tests/CONFORMANCE.md)에 있습니다.
