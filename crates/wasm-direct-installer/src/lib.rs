//! The GUI-free installer of Data Pond on Windows: one program that carries
//! the MSIX package of the controller behind itself, run by WinGet.
#![no_std]

extern crate alloc;

// 교시: "Windows 설치의 경우, Winget 으로 패키징하라. 서명은 추후 교시할
// 때까지 사용하지 않는다. Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를
// 따르는 것을 원칙으로 한다."
#[cfg(windows)]
pub mod deployment;
// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이
// 일절 없어야 한다."
#[cfg(windows)]
pub mod driver;
mod os;
// 교시: "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천
// 불가능하면, msix 대신 exe 설치 파일로 구성한다. 이 경우에도 관리 체계는
// MSIX 와 동일하게 따르는 것을 원칙으로 한다, 즉 MSIX 가 아닐 뿐이다. GUI 도
// 없다."
pub mod package;
