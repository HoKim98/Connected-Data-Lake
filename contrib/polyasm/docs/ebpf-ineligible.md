# 진단 읽기

`Always` 요구가 진단을 내면 먼저 진단이 가리키는 함수와 실제 연산을
확인하고, 그 연산을 고칩니다. 조건은 검사 대상 함수 자체에 요구합니다.

## 부동소수점과 eBPF

```rust
pub fn brightness(horizontal: f32) -> f32 {
    horizontal * horizontal
}
```

이 함수는 실수 계산을 하는 GPU 예제에 어울립니다. eBPF는 정수 명령 범위를
요구하므로, 다음 요구는 진단으로 끝납니다.

```rust
require_always::<EBPF, arch::Ebpf, _>(brightness);
```

계산의 실제 목적이 화면 밝기라면 해당 함수에는
`Always<Accelerator, arch::Gpu>`를 요구합니다. 정수 기반 패킷 처리로 옮길
목적이라면 계산과 입력 표현 자체를 정수로 설계합니다.

## 메모리 근거가 끊긴 경우

```rust
let pointer = 1_usize as *const u32;
unsafe { *pointer }
```

`unsafe`는 호출자의 약속을 표시하고, 메모리 범위는 소스가 알려 줍니다.
컴파일러는 유효한 allocation과 접근 범위를 알 때 `Always`를 도출합니다.
올바른 참조나 슬라이스를 받고, 필요한 길이를 확인한 뒤 접근하는 소스를
작성합니다.

## 어느 컴파일 단계의 진단인지 확인하기

타입 검사와 최종 monomorphization은 다른 단계입니다. 최종 callable의 검사는
`cargo build`에서 실행되므로, 예제의 조건 요구 함수가 실제 codegen 대상인지도
확인합니다.

진단에 내부 컴파일러 오류가 나오면 컴파일러의 결함이므로, 컴파일러를 고칩니다.
요청한 조건은 그대로 둡니다.

## 부정 조건

`require_not_always`는 구체적인 반례를 요구합니다. 컴파일러가 판단을 마친
조건에서 긍정 요구와 부정 요구가 각각 결론을 내므로, 두 요구는 독립된
결론으로 읽습니다.
