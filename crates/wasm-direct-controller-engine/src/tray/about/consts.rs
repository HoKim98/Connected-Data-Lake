// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const TITLE: &str = "About Data Pond";
pub(super) const CONTENT: &str = concat!(
    "Data Pond\r\nVersion ",
    env!("CARGO_PKG_VERSION"),
    "\r\n\r\nFiles, drives and remote desktop control from your console.",
    "\r\n\r\nCopyright (c) 2026 Ho Kim. All rights reserved.",
    "\r\nGPL-3.0-or-later WITH Classpath-exception-2.0",
);
pub(super) const LANGUAGE: u16 = 0x0409;
// 교시: "기타 모든 종류의 아이콘은 투명이어야 한다."
pub(super) const APPLICATIONS: &str = "shell:AppsFolder\\";
pub(super) const APPLICATION: &str = "!DataPond";
pub(super) const ICONS: windows_sys::core::PCWSTR =
    windows_sys::core::w!("DataPond.About.Icons");
