//! The VS Code extension of Data Pond: the rules of its status bar item, its
//! side panel and its dashboard in Rust, beside an extension entry that
//! holds the bindings of the VS Code API alone.
#![no_std]

extern crate alloc;

// 교시: "vscode 지원을 추가한다. 즉, vscode extension 형태로도 컨트롤러를
// 설치하고, 콘솔 제어가 가능하게 한다." and "VSCode 작업은 가상머신에서만
// 검증한다."
pub mod dashboard;
pub mod install;
pub mod status;
