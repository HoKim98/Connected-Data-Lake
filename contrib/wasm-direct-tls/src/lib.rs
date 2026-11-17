//! The TLS and WebSocket connections of Connected Data Lake on
//! wasm-direct-core eDMA.
#![no_std]

extern crate alloc;

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
pub mod certificate;
pub mod client;
pub mod der;
pub mod hello;
// 교시: "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두
// 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다. os mod 는 일반
// mod 가 아니고 "os mod" 라는 별도의 원칙을 가진다."
mod os;
pub mod pem;
pub mod record;
pub mod response;
pub mod schedule;
// 교시: "Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다." and "릴레이 서버는 https://relay.mobilex.kr/local/<key> WS endpoint
// 를 가진다." and "버전은 get.mobilex.kr 에서 공표하며"
pub mod trust;
pub mod websocket;
pub mod wss;
