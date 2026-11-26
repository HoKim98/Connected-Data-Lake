//! The capacity of the machine a program runs on, its logical cores, its
//! memory and the space of its volumes, read from the operating system on
//! wasm-direct-core eDMA.
#![no_std]

extern crate alloc;

// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고" and "인지가능한 모든 리소스를 등록해야
// 하므로, 클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를
// 사용자가 직접 하는 경우가 없어야 한다."
pub mod capacity;
cfg_select! {
    target_os = "linux" => {
        // 교시: "데몬셋 배포 환경에서는 비어있는 디스크에 대한
        // NVMe-over-WebSocket 검증을 수행해야 한다"
        pub mod disk;
    }
    _ => {}
}
// 교시: "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두
// 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대
// 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다. os mod 는 일반
// mod 가 아니고 "os mod" 라는 별도의 원칙을 가진다."
mod os;
// 교시: "내 Windows PC 에서 브라우저로 console 에 접속하면 로컬/원격의 모든
// 등록된 디스크를 드라이브 문자 형태로 마운트할 수 있어야 한다."
pub mod usage;
pub mod volume;
