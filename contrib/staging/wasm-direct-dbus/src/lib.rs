//! Messages of the D-Bus wire protocol and a connection to a message bus
//! over a unix socket of wasm-direct-core eDMA.
#![no_std]

extern crate alloc;

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
// 가능하고, 예외는 없다."
pub mod bus;
// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다."
pub mod message;
