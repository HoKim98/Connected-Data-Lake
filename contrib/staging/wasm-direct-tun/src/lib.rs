//! The virtual network interface of a tunnel, each IP packet one eDMA read or
//! one eDMA write of wasm-direct-core.
#![no_std]

extern crate alloc;

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "모든 I/O 와 프로세스 작업은 오직 eDMA 를
// 통해서만 가능하고, 예외는 없다."
cfg_select! {
    target_os = "linux" => {
        pub mod tun;
    }
    target_os = "macos" => {
        pub mod utun;
    }
    target_os = "windows" => {
        pub mod tap;
    }
    _ => {}
}
// 교시: "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두
// 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다. os mod 는 일반
// mod 가 아니고 "os mod" 라는 별도의 원칙을 가진다."
cfg_select! {
    any(target_os = "linux", target_os = "macos", target_os = "windows") => {
        mod os;
    }
    _ => {}
}
