// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(super) const GNOME_FILES: &str = "x-special/gnome-copied-files";
pub(super) const URI_LIST: &str = "text/uri-list";
pub(super) const UTF8_STRING: &str = "UTF8_STRING";
pub(super) const UTF8_TEXT: &str = "text/plain;charset=utf-8";
pub(super) const CLIPBOARD_TARGETS: [&str; 5] =
    [GNOME_FILES, URI_LIST, UTF8_STRING, UTF8_TEXT, "STRING"];
