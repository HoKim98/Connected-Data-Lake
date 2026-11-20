//! An NVMe target on the eDMA sockets and files of wasm-direct-core: the
//! NVMe/TCP transport through which the NVMe host driver of a kernel reaches a
//! namespace, and the namespace that answers the NVM command set on a file or
//! a block device.
#![no_std]

extern crate alloc;

// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "데몬셋 배포 환경에서는 비어있는 디스크에 대한
// NVMe-over-WebSocket 검증을 수행해야 한다"
pub mod namespace;
// 교시: "NVMe-over-WebSocket 과 FS-over-WebSocket 은 로컬에서의 벤치마킹 시
// 각각 H/W 성능과 드라이버 성능을 거의 동일하게 최대한 낼 수 있어야 하며,
// 여기서 성능이란 대역폭과 지연시간을 의미한다."
pub mod tcp;
