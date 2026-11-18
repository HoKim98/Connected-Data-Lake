//! Data Pond, the controller of one machine on wasm-direct-core eDMA: one
//! owner task per subsystem, each behind its feature and its Clap switch.
#![no_std]

extern crate alloc;

// 교시: "사용자가 콘솔에 로그인하면, 컨트롤러는 해당 계정에 등록된다. 이
// 정보는 로컬 컨트롤러에 있다."
#[cfg(feature = "account")]
pub mod account;
// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다. std::env
// 사용을 원천금지한다."
pub mod args;
// 교시: "즉, 각 task 는 VPN, 파일시스템 등 각각의 전문분야를 가지는
// 서브시스템이기도 하다." and "파일시스템 탭의 루트 디렉토리 화면도 일반
// 디렉토리처럼 구성해야 한다."
#[cfg(feature = "filesystem")]
pub mod filesystem;
// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP
// 프로토콜 상에서 통신하는 것을 원칙으로 한다."
#[cfg(feature = "http")]
pub mod http;
// 교시: "여기서 key 값은 컨트롤러의 UUID 를 사용한다." "해당 UUID 는 당연히
// 머신별 고유값이어야 한다."
#[cfg(feature = "http")]
pub mod identity;
// 교시: "로그 파일은 실행 시 1개가 자동 생성되며, 생애주기와 함께해야 하며,
// plain 으로 저장해야 하고, 용량이 MiB 로 가는 일이 없어야 하며, 오류 등 중요
// 진단 정보만 포함해야 한다."
pub mod log;
// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라. 마운트 드라이버는
// NVMe-over-WebSocket, FS-over-WebSocket 만 허용하고, 예외는 없다."
#[cfg(feature = "mount")]
pub mod mount;
// 교시: "이후, 해당 컨트롤러는 콘솔의 릴레이 서버에 등록된다."
#[cfg(feature = "relay")]
pub mod relay;
// 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다. 즉, 아무런
// 서브시스템 feature 도 활성화하지 않으면, 컨트롤러는 아무것도 하지 않고 무한히
// 대기만 하는 상태가 된다."
pub mod root;
// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그 파일밖에
// 없어야 한다."
pub mod settings;
// 교시: "(3) Ops 는 등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
// 얻는다."
#[cfg(feature = "share")]
pub mod share;
// 교시: "제거 과정엔 종료 과정이 당연히 포함된다."
#[cfg(target_os = "linux")]
pub mod signal;
// 교시: "트레이 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을 순서대로 두어야
// 한다." and "모든 권한과 기능이 콘솔에서 제어할 수 있어야 하며"
#[cfg(feature = "http")]
pub mod stop;
// 교시: "하단 바 (VPN 연결 수, 원격 데스크톱 세션 숫자, 파일시스템 마운트 수
// 등 수량을 아주 간단히 보여주고"
#[cfg(feature = "http")]
pub mod telemetry;
// 교시: "즉, 하나의 계정이 그 자체로 하나의 클러스터가 되는 것이다."
#[cfg(feature = "workspace")]
pub mod workspace;
