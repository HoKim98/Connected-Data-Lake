//! FS-over-WebSocket: the file commands of a mount and their completions in
//! the NVMe queue entries of wasm-direct-core, one command or one completion
//! in each binary message of a WebSocket.
#![no_std]

extern crate alloc;

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
// 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
// 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
pub mod command;
// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
// 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
// 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
pub mod completion;
// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
// 가능하고, 예외는 없다."
pub mod controller;
// 교시: "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두
// 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다. os mod 는 일반
// mod 가 아니고 "os mod" 라는 별도의 원칙을 가진다."
mod os;
// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
// 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
// 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
pub mod record;
pub mod space;
