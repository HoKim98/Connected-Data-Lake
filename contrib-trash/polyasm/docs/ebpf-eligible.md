# 패킷 필터에서 XDP 조건 확인하기

[예제의 Rust 함수](../../../examples/polyasm-xdp/guest/src/lib.rs)는 바이트
슬라이스 하나를 입력받습니다. 여기서는 패킷 내용을 검사하는 순서와 그 함수에
요구하는 조건을 읽습니다.

## 먼저 길이 확인하기

```rust
let Some(header) = packet.get(..14) else {
    return Action::Drop;
};
```

Ethernet 헤더 14바이트가 있을 때 다음 코드로 진행합니다. 헤더를 읽는 코드는
이 분기를 통과한 경로에서 실행되고, 컴파일러는 이 경로의 길이 조건을 메모리
접근의 근거로 이어갑니다.

## 바이트 순서 명시하기

```rust
let ethertype = u16::from_be_bytes([header[12], header[13]]);
```

네트워크의 두 바이트를 big-endian 정수로 읽습니다. PolyASM 코드는 바이트
순서를 소스에 명시합니다.

## 실제 함수에 조건 요구하기

```rust
use polyasm::property::{XDP, arch, require_always};
require_always::<XDP, arch::Xdp, _>(filter);
```

`filter`의 본문·입력·메모리 접근에 대해 `Always<XDP, arch::Xdp>`를 요구합니다.
예제는 이 호출을 최종 codegen 대상인 조건 요구 함수에 두어, 필터 자체가 검사
대상이 되도록 합니다.

## 컴파일과 실행 각각 확인하기

```sh
CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm \
  cargo +polyasm-stage1-llvm build --release --lib \
  --target polyasm64-unknown-unknown -p wasm-direct-example-polyasm-xdp-guest
```

이 빌드는 실제 필터의 `Always` 요구를 포함해 컴파일합니다. 소스를 바꾼 뒤
진단이 나오면 [진단 읽기](ebpf-ineligible.md)에 따라 실제 접근 지점을
확인합니다.

커널 부착은 `wasm-direct build`의 산출물을 Linux 커널 적재 검사와 `BPF_PROG_RUN`에
넣어 확인합니다. 이 과정은 PolyASM 툴체인, Linux eBPF 권한, `sudo`, `ip`를
사용합니다.
