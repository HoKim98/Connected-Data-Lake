# 패킷 필터에서 XDP 조건 확인하기

[예제의 Rust 함수](../../../examples/polyasm-xdp/guest/src/lib.rs)는 바이트
슬라이스 하나를 입력받습니다. 여기서는 패킷 내용을 검사하는 순서와 그 함수에
요구하는 증명을 읽습니다.

## 먼저 길이 확인하기

```rust
let Some(header) = packet.get(..14) else {
    return Action::Drop;
};
```

Ethernet 헤더 14바이트가 없으면 반환합니다. 헤더를 읽는 다음 코드는 이 분기를
통과한 경로에서만 실행됩니다. 컴파일러는 이 경로의 길이 조건을 메모리 접근의
근거로 이어가야 합니다.

## 바이트 순서 명시하기

```rust
let ethertype = u16::from_be_bytes([header[12], header[13]]);
```

네트워크의 두 바이트를 big-endian 정수로 읽습니다. PolyASM 코드는 호스트의
native endian을 가정하지 않습니다.

## 실제 함수에 증명 요구하기

```rust
use polyasm::property::{XDP, arch, require_always};
require_always::<XDP, arch::Xdp, _>(filter);
```

`filter`의 본문·입력·메모리 접근에 대해 `Always<XDP, arch::Xdp>`를 요구합니다.
예제에서는 이 호출을 최종 codegen 대상인 증명 함수에 둡니다. 증명 함수를
지우거나 대신 상수 함수를 전달하면 이 필터의 조건을 검사하지 못합니다.

## 컴파일과 실행 따로 확인하기

```sh
CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
  cargo +polyasm-stage1 build --release --lib \
  --target polyasm64-unknown-unknown -p polyasm-xdp-example
```

실제 필터의 `Always` 요구를 포함한 LLVM·Cranelift 빌드를 검사합니다. 소스를
바꾼 뒤 증명이 거부되면 [진단 읽기](ebpf-ineligible.md)에 따라 실제 접근
지점을 확인합니다. 커널 부착까지 확인하려면 아래 실행 시험을 수행합니다.

공통 실행 시험은 증명을 포함하여 게스트를 컴파일하고, `wasm-direct build`의
산출물을 실제 Linux verifier와 XDP test-run에 넣습니다. IPv4·ARP·IPv6를
검사하고 임시 veth에서 부착과 해제를 확인합니다.

```sh
cargo test -p polyasm-examples --features std,compiler-tests --test xdp
```

이 시험은 PolyASM 툴체인, Linux eBPF 권한, `sudo`, `ip`를 요구합니다. 필요한
조건이 없거나 어느 단계라도 실패하면 시험은 실패합니다.
