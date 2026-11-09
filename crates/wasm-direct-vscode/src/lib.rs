//! Data Pond's Windows VS Code console and native installation owner.

#![cfg_attr(
    all(windows, any(feature = "console", feature = "installer")),
    feature(const_default, const_trait_impl, thread_local)
)]

extern crate alloc;

#[cfg(all(windows, feature = "console"))]
mod connection;
#[cfg(feature = "console")]
mod console;
mod consts;
#[cfg(all(windows, feature = "filesystem"))]
mod filesystem;
#[cfg(all(windows, feature = "installer"))]
mod installer;

use napi_derive::napi;

#[cfg(feature = "console")]
#[napi]
pub fn console_options() -> String {
    consts::CONSOLE_OPTIONS.into()
}

// 교시: "vscode 지원을 추가한다. 즉, vscode extension 형태로도 컨트롤러를
// 설치하고, 콘솔 제어가 가능하게 한다."
#[napi(object)]
pub struct Console {
    pub title: String,
    pub command: String,
    pub focus: String,
    pub view: String,
    pub label: String,
    pub tooltip: String,
    pub install_question: String,
    pub install_accept: String,
    pub install_reject: String,
    pub install_progress: String,
    pub install_command: String,
    pub install_declined: String,
    pub install_notice: String,
}

#[cfg(feature = "console")]
#[napi]
pub fn console() -> Console {
    Console {
        title: consts::TITLE.into(),
        command: consts::COMMAND.into(),
        focus: consts::FOCUS.into(),
        view: consts::VIEW.into(),
        label: consts::LABEL.into(),
        tooltip: consts::TOOLTIP.into(),
        install_question: consts::INSTALL_QUESTION.into(),
        install_accept: consts::INSTALL_ACCEPT.into(),
        install_reject: consts::INSTALL_REJECT.into(),
        install_progress: consts::INSTALL_PROGRESS.into(),
        install_command: consts::INSTALL_COMMAND.into(),
        install_declined: consts::INSTALL_DECLINED.into(),
        install_notice: consts::INSTALL_NOTICE.into(),
    }
}
