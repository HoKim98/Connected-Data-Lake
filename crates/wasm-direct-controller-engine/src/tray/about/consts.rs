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
