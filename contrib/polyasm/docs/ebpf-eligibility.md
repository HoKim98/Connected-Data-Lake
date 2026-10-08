# eBPF 조건 읽기

`Always<P, Arch>`는 지정한 함수·클로저가 해당 조건을 만족하는지 컴파일러에
묻는 auto trait입니다. 컴파일러는 같은 함수의 모든 허용된 입력을 대상으로
검사하므로, 함수의 이름과 입력 데이터가 바뀌어도 결론은 같습니다.

```rust
require_always::<XDP, arch::Xdp, _>(filter);
```

이 줄은 `filter` 자체에 조건을 요구합니다. 조건은 전달된 함수 하나에 대한
결론이므로, 패킷 필터의 조건은 패킷 필터 함수에 직접 요구합니다. 함수 포인터로
변환하기 전의 함수 item을 전달하면 컴파일러가 본문을 식별합니다.

1. [패킷 필터에서 조건 확인하기](ebpf-eligible.md)
2. [진단 읽기](ebpf-ineligible.md)
3. [짧은 XDP 예제](../../../examples/polyasm-xdp/README.md)

`cargo build`로 최종 `.poly`를 생성하면 monomorphization 단계의 검사까지
실행됩니다. Linux 실행은 커널 verifier, context ABI, 장치 부착 조건을 따로
충족합니다. 컴파일 결과와 커널 실행 결과는 각각 확인합니다.
