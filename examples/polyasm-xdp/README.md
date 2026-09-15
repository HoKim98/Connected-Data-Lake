# PolyASM XDP: IPv4 패킷 필터

```sh
just example polyasm-xdp
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


[이 예제](guest/src/lib.rs)는 Ethernet 프레임의 IPv4 여부를 판정합니다. 짧은 프레임과 IPv4는 버리고, ARP·IPv6 등은 통과시킵니다. VLAN 내부의 IPv4는 해석하지 않습니다.

## 1. 패킷 받기

함수의 입력은 패킷 바이트입니다.

```rust
pub fn filter(packet: &[u8]) -> Action
```

`Action::Drop`은 버리기, `Action::Pass`는 통과시키기입니다. 두 값은 각각 XDP 반환값 `1`, `2`에 해당합니다.

## 2. 길이 확인하기

Ethernet 헤더는 14바이트입니다. 헤더가 없는 패킷에서는 바이트를 읽지 않습니다.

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

실행기가 빌려준 `PacketContext`에서 연속된 14바이트를 확인합니다.
성공한 경우 같은 `filter`에 그 헤더를 넘깁니다.

```rust
pub fn polyasm_entry(context: &polyasm::PacketContext) -> u32 {
    let Some(header) = context.bytes().first_chunk::<14>() else {
        return Action::Drop as u32;
    };
    filter(header) as u32
}
```

`PacketContext`는 사용자 코드가 주소를 조합해서 만드는 구조체가 아닙니다.
빌린 바이트의 수명은 컨텍스트보다 길 수 없습니다. 반환값은 Linux XDP 값
`1` 또는 `2`입니다.

## 5. 컴파일 시점 증명

이식 가능한 `filter`와 실제 진입점 모두에 컴파일러 증명을 요구합니다.

```rust
require_always::<XDP, arch::Xdp, _>(filter);
require_always::<XDP, arch::Xdp, _>(polyasm_entry);
```

XDP가 지원하지 않는 연산이 함수에 들어오면 `.poly` 빌드가 실패합니다. 실제 패킷 주소와 모든 실행 경로의 범위는 이어지는 Linux verifier가 다시 거부 또는 승인합니다.

## 6. Rust 판정 확인하기

```sh
cargo test --locked --offline \
  -p polyasm-examples --all-features --test programs xdp_
```

길이 0~13의 패킷, IPv4, ARP, IPv6, VLAN과 바이트 순서가 뒤집힌 EtherType을 검사합니다. 이 명령은 Rust 함수의 판정을 검증합니다.

## 7. PolyASM으로 컴파일하기

```sh
cargo run -p polyasm-examples --features std -- xdp \
  --toolchain polyasm-stage1 --backend cranelift
```

산출물은 `target/polyasm-examples/polyasm_xdp_example.poly`입니다. `.poly`는 ELF 객체가 아니므로 `ip link ... obj`에 직접 넘기지 않습니다. Polytime의 eBPF machine이 명령을 내리고 Linux machine이 적재와 link 수명을 담당합니다.

`build --machine xdp`가 만든 `.bpf` 파일은 같은 machine의 `run`과 `bench`로
직접 실행할 수 있습니다. 원시 `.bpf`에는 함수 목록이 없으므로
`--machine-record`를 지정하지 않습니다. 측정 파일 이름은 `PERF.csv`입니다.

## 8. 실제 Linux XDP에서 예제 실행하기

다음 시험은 이 `lib.rs`를 다시 `.poly`로 만들고, 공개 CLI로 eBPF에 내린 뒤 실제 커널에서 IPv4·ARP·IPv6 결과를 확인합니다.

```sh
cargo test --locked --offline \
  -p polyasm-examples --features std,compiler-tests \
  --test xdp -- --nocapture
```

시험은 passwordless `sudo`, `ip`, veth와 eBPF 가능 커널을 요구합니다. XDP program load, test run, native-mode veth attach, FD close detach를 모두 실제 커널에 요청하며 조건이 없을 때 조용히 통과하지 않습니다.

## 9. eBPF machine만 확인하기

```sh
cargo test --locked --offline \
  -p polytime-machine-ebpf --test xdp -- --nocapture
```

이 최소 시험은 예제 컴파일을 제외하고 eBPF machine의 적재·실행·부착 경계만 빠르게 검사합니다.

실제 `filter`와 진입점의 `Always` 증명은 LLVM·Cranelift의 O0/O3에서
확인했습니다. Cranelift 산출물의 해석기 실행도 통과했습니다.
위 Linux 통합 시험은 native 레지스터 배치와 명령 선택을 연결해 검증 중입니다.

## Rust runner

```sh
cargo run -p polyasm-xdp-runner -- FRAME.bin
```
