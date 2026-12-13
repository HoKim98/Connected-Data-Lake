//! The identity and the name of the host a program runs on, read once from
//! the operating system on wasm-direct-core eDMA.
#![no_std]

extern crate alloc;

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한
// 물리적 값들을 활용해 재현가능한 UUID 를 사용하라."
pub mod host;
#[cfg(target_os = "linux")]
pub mod mounts;
// 교시: "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두
// 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다. os mod 는 일반
// mod 가 아니고 "os mod" 라는 별도의 원칙을 가진다."
mod os;
