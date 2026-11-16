//! WinGet runs the unsigned, windowless Windows package installer.
//!
//! 교시: "exe 파일은 별도 crate 여야 한다"
//!
//! 교시: "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천
//! 불가능하면, msix 대신 exe 설치 파일로 구성한다. 이 경우에도 관리
//! 체계는 MSIX 와 동일하게 따르는 것을 원칙으로 한다, 즉 MSIX 가
//! 아닐 뿐이다. GUI 도 없다."

#![cfg_attr(windows, windows_subsystem = "windows")]
#![cfg_attr(windows, feature(windows_process_exit_code_from))]

cfg_select! {
    windows => {
        mod consts;
        mod windows;

        fn main() -> std::process::ExitCode {
            windows::run()
        }
    }
    _ => {
        fn main() {}
    }
}
