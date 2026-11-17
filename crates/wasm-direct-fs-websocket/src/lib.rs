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
// 예외는 없다." and "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의
// 벤치마킹 시 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야
// 하며, 여기서 성능이란 대역폭과 지연시간을 의미한다."
pub mod record;
