# eBPF 증명 읽기

`Always<P, Arch>`는 지정한 함수·클로저가 해당 조건을 만족하는지 컴파일러에
묻는 auto trait입니다. 함수의 이름과 입력 데이터가 바뀌어도 같은 함수의
모든 허용된 입력을 대상으로 검사합니다.

```rust
require_always::<XDP, arch::Xdp, _>(filter);
```

이 줄은 `filter` 자체를 요구합니다. 다른 상수 함수에 대한 증명은 패킷 필터의
증명이 되지 않습니다. 함수 포인터로 변환하기 전의 함수 item을 전달하여
컴파일러가 본문을 식별하도록 합니다.

1. [패킷 필터에서 조건 확인하기](ebpf-eligible.md)
2. [거부 진단 읽기](ebpf-ineligible.md)
3. [짧은 XDP 예제](../../../examples/polyasm-xdp/README.md)
4. [공식 테스트 실행 근거](../../polytime-machine-ubpf/tests/CONFORMANCE.md)

`cargo build`로 최종 `.poly`를 생성해야 monomorphization 단계의 검사까지
실행됩니다. 실제 Linux 실행은 별도로 커널 verifier, context ABI, 장치 부착
조건을 충족해야 합니다. 컴파일 성공과 커널 실행 성공은 각각 검증합니다.
