# PolyASM XDP: IPv4 패킷 필터

```sh
just example polyasm-xdp
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

[이 예제](guest/src/lib.rs)는 Ethernet 프레임의 IPv4 여부를 판정합니다. 짧은 프레임과 IPv4는 버리고, ARP·IPv6 등은 통과시킵니다. VLAN 태그가 붙은 프레임은 태그 EtherType으로 판정합니다.

## 1. 패킷 받기

함수의 입력은 패킷 바이트입니다.

```rust
pub fn filter(packet: &[u8]) -> Action
```

`Action::Drop`은 버리기, `Action::Pass`는 통과시키기이며, 두 값은 각각 XDP 반환값 `1`, `2`입니다.

## 2. 길이 확인하기

Ethernet 헤더는 14바이트입니다. 헤더보다 짧은 패킷은 바이트를 읽기 전에 버립니다.

```rust
let Some(header) = packet.get(..14) else {
    return Action::Drop;
};
```

## 3. IPv4 판별하기

헤더의 마지막 두 바이트가 프레임 종류입니다. 네트워크 바이트 순서를 명시하여 읽습니다.

```rust
match u16::from_be_bytes([header[12], header[13]]) {
    0x0800 => Action::Drop,
    _ => Action::Pass,
}
```

이것이 이식 가능한 필터의 전부입니다.

## 4. Linux 진입점 연결하기

실행기가 빌려준 `PacketContext`에서 연속된 14바이트를 확인하고, 성공하면 같은 `filter`에 그 헤더를 넘깁니다.

```rust
pub fn polyasm_entry(context: &polyasm::PacketContext) -> u32 {
    let Some(header) = context.window().prefix::<14>() else {
        return Action::Drop as u32;
    };
    filter(header) as u32
}
```

`PacketContext`는 런타임이 빌려주는 구조체이며, 빌린 바이트의 수명은 컨텍스트의 수명 안에 머뭅니다. 반환값은 Linux XDP 값 `1` 또는 `2`입니다.

## 5. 컴파일 시점 속성 요구

이식 가능한 `filter`와 실제 진입점 모두에 XDP 조건을 요구합니다.

```rust
require_always::<XDP, arch::Xdp, _>(filter);
require_always::<XDP, arch::Xdp, _>(polyasm_entry);
```

XDP 범위 밖의 연산이 함수에 들어오면 `.poly` 빌드가 실패합니다. 실제 패킷 주소와 모든 실행 경로의 범위는 적재 단계에서 Linux 커널의 BPF 적재 검사가 판정합니다.

## 6. PolyASM으로 컴파일하기

```sh
cargo run -p wasm-direct-example-polyasm-examples -- xdp \
  --toolchain polyasm-stage1 --backend cranelift
```

산출물은 `target/polyasm-examples/wasm_direct_example_polyasm_xdp_guest.poly`입니다. `.poly`는 PolyASM 컨테이너이므로 Polytime의 eBPF machine이 명령을 내리고 Linux machine이 적재와 link 수명을 담당합니다.

`build --machine xdp`가 만든 `.bpf` 파일은 같은 machine의 `run`과 `bench`로 직접 실행합니다. 원시 `.bpf`에는 함수 목록이 없으므로 `--machine-record` 없이 실행합니다. 측정 파일 이름은 `PERF.csv`입니다.

## Rust runner

```sh
cargo run -p wasm-direct-example-polyasm-xdp -- FRAME.bin
```
