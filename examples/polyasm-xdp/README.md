# PolyASM XDP: IPv4 패킷 필터

```sh
just example polyasm-xdp
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

[이 예제](guest/src/lib.rs)는 Ethernet 프레임의 IPv4 여부를 판정합니다. 짧은 프레임과 IPv4는 버리고, ARP·IPv6 등은 통과시킵니다. VLAN 태그가 붙은 프레임은 태그 EtherType으로 판정합니다.

## 1. 패킷 받기

함수의 입력은 패킷 바이트입니다.

```rust
pub fn filter(packet: &[u8]) -> Action
```

`Action::Drop`은 버리기, `Action::Pass`는 통과시키기이며, 두 값은 각각 `1`, `2`입니다.

## 2. 길이 확인하기

Ethernet 헤더는 14바이트입니다. 헤더보다 짧은 패킷은 바이트를 읽기 전에 버립니다.

```rust
let Some(header) = packet.get(..ETHERNET_HEADER) else {
    return Action::Drop;
};
```

## 3. IPv4 판별하기

헤더의 마지막 두 바이트가 프레임 종류입니다. 네트워크 바이트 순서를 명시하여 읽습니다.

```rust
match u16::from_be_bytes([header[12], header[13]]) {
    ETHERTYPE_IPV4 => Action::Drop,
    _ => Action::Pass,
}
```

이것이 필터의 전부입니다.

## 4. PolyASM 진입점

```rust
pub fn polyasm_entry(packet: &[u8]) -> Action {
    filter(packet)
}
```

`polyasm_entry`는 같은 패킷 바이트를 `filter`에 전달합니다. 실행할 machine은 polytime placement가 고르고, 선택된 machine이 패킷 전달과 적재를 맡습니다.

## 5. 작업으로 공개하기

```rust
#[export(namespace = "polyasm")]
pub async fn xdp() -> Result<Action> {
    require_always::<BoundedLoops, _>(polyasm_entry);
    let mut frame = [0; ETHERNET_HEADER];
    frame[ETHERNET_HEADER - 2..].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    Ok(polyasm_entry(black_box(&frame)))
}
```

`#[export]`는 `xdp`를 `polyasm/xdp` 작업으로 공개합니다. 작업은 IPv4 EtherType을 담은 14바이트 헤더를 진입점에 전달하고 `Action::Drop`, 곧 `1`을 반환합니다. `require_always`는 `polyasm_entry`를 이미지의 레코드로 남기고, 그 레코드의 모든 반복이 끝나는지 컴파일러에 묻습니다.

## 6. PolyASM으로 컴파일하기

```sh
cargo run -p wasm-direct-example-polyasm-examples -- xdp \
  --toolchain polyasm-stage1-llvm --backend llvm
```

산출물은 `target/polyasm-examples/wasm_direct_example_polyasm_xdp_guest.poly`입니다.

```sh
cargo run -p wasm-direct --release --no-default-features \
  --features dylib-polytime,tracing -- \
  run target/polyasm-examples/wasm_direct_example_polyasm_xdp_guest.poly
```

`wasm-direct`는 이미지의 `polyasm/xdp` 작업을 실행하고 `polyasm/xdp: 1`을 기록합니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyasm-xdp -- FRAME.bin
```

프레임 파일을 생략하면 runner는 IPv4 EtherType을 담은 14바이트 헤더를 판정합니다.
