//! The mount driver of FS-over-WebSocket: the drive of a resource of a
//! controller on the machine, each file work of the drive one command of a
//! WebSocket to that controller.
#![no_std]

extern crate alloc;

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라. 마운트 드라이버는
// NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다." and
// "Windows 에서는 D: 와 같이 드라이브로, Linux 에서는 gvfs 를 우선 사용하되
// 없으면 /run (root) 혹은 /run/user/<uid> (user) 등에서 적절한 하위 디렉토리
// 구성을 하여 마운트하라."
cfg_select! {
    any(target_os = "linux", target_os = "macos") => {
        pub mod fuse;
    }
    _ => {}
}
// 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고,
// 예외는 없다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만
// 가능하고, 예외는 없다."
pub mod link;
// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라." and "Windows 에서는 D: 와
// 같이 드라이브로"
cfg_select! {
    windows => {
        pub mod winfsp;
    }
    _ => {}
}
// 교시: "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두
// 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다. os mod 는 일반
// mod 가 아니고 "os mod" 라는 별도의 원칙을 가진다."
cfg_select! {
    any(target_os = "linux", target_os = "macos", windows) => {
        mod os;
    }
    _ => {}
}
