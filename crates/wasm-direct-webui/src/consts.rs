// 교시: "모든 상수값들은 crate 별로 consts.rs 에 모두 모아야 한다."
pub(crate) const EVENT_WAIT: u64 = 20;
pub(crate) const EVENT_BACKLOG: i32 = 128;
pub(crate) const STREAM_AUTH_MAXIMUM: usize = 4096;

// 교시: "extension 형태의 콘솔 제어는 console.mobilex.kr 화면을
// webview 형태로 띄우는 것을 기본으로 하고"
pub(crate) const EDITOR_ANCESTORS: &str =
    "vscode-webview: vscode-file://vscode-app";

// 교시: "HTTP 307 로 https://get.mobilex.kr/downloads/blobs/<sha256sum>.blob
// 를 실제로 다운로드하게 하고"
pub(crate) const DOWNLOAD_PREFIX: &str = "/downloads/";
pub(crate) const DOWNLOAD_BLOBS: &str = "blobs/";
pub(crate) const DOWNLOAD_BLOB_SUFFIX: &str = ".blob";
pub(crate) const DOWNLOAD_CATALOG: &str = "downloads/installers.tsv";
pub(crate) const DOWNLOAD_REDIRECT: u16 = 307;
pub(crate) const DOWNLOAD_COLUMNS: usize = 7;
pub(crate) const DOWNLOAD_DIGEST_COLUMN: usize = 5;
pub(crate) const DOWNLOAD_FILENAME_COLUMN: usize = 6;
pub(crate) const DOWNLOAD_DIGEST_LENGTH: usize = 64;
