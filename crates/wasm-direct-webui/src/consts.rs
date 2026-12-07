//! The names the console guest reads.

/// The media types accepted by a request (RFC 9110 clause 12.5.1).
pub(crate) const ACCEPT: &str = "accept";

/// The request header that names the client (RFC 9110 clause 10.1.5).
pub(crate) const AGENT: &str = "user-agent";

/// The directory of the blobs of the releases, as a path of the release
/// deployment.
pub(crate) const BLOBS: &str = "/downloads/blobs/";

/// The request header a browser of Fetch Metadata sends and a CLI client
/// such as `curl` leaves out (Fetch Metadata Request Headers,
/// `Sec-Fetch-Mode`).
pub(crate) const BROWSER: &str = "sec-fetch-mode";

/// The request mode for a browser document navigation.
pub(crate) const NAVIGATE: &str = "navigate";

/// The redirection endpoint of the console that the client of an account
/// management system names (OpenID Connect Core 1.0 clause 3.1.2.1).
pub(crate) const CALLBACK: &str = "/auth/callback";

/// The settings file that the deployment mounts from its ConfigMap.
pub(crate) const CONFIG: &str = "/etc/wasm-direct-console/config.json";

/// The header that names the media type of an answer (RFC 9110 clause
/// 8.3).
pub(crate) const CONTENT_TYPE: &str = "content-type";

/// The directory of the downloads of the releases, as a path of the release
/// deployment.
pub(crate) const DOWNLOADS: &str = "/downloads/";

/// The path of the page of the console and of the installation script of the
/// releases.
pub(crate) const INDEX: &str = "/";

/// The installation view at the configured console origin.
pub(crate) const INSTALLATION: &str = "/devices/setup";

/// The query of the console page that names the token of a direct invitation
/// link of an account.
pub(crate) const JOIN: &str = "join=";

/// The media type of a JSON answer (RFC 8259 clause 11).
pub(crate) const JSON: &str = "application/json";

/// The header that names the target of a redirection (RFC 9110 clause
/// 10.2.2).
pub(crate) const LOCATION: &str = "location";

/// The marks a token of a direct invitation and each of its fields hold
/// beside ASCII letters and digits, the characters `SCRIPT` takes between
/// its quotes.
pub(crate) const MARKS: &str = "-_.:/";

/// The start of the `User-Agent` of every browser, the one a browser
/// without `Sec-Fetch-Mode` reads as a browser by.
pub(crate) const MOZILLA: &str = "Mozilla/";

/// The delimiter that opens the query of a URI (RFC 3986 clause 3.4).
pub(crate) const QUERY: char = '?';

// 교시: "로컬 컨트롤러가 없으면 설치하라는 안내를 하게 하라. 브라우저에선
// 레이아웃으로, CLI 에선 status code 와 메세지로."
/// The script of a direct invitation for a CLI client, in the form of the
/// install command, read alike by the Bourne shell (`curl -fsSL <go link> |
/// sh`) and by cmd.exe (`curl.exe -fsSL <go link> | cmd /q /k @echo off`,
/// whose `/q` and `@echo off` keep the prompt and the lines it reads off the
/// output of a cmd.exe that reads a pipe): each Bourne line
/// opens with `:;`, a label to cmd.exe and the null command to the shell,
/// and the shell ends at its `exec` or `exit` ahead of the cmd.exe lines. It
/// registers the local controller through the link of the invitation when
/// the controller answers, and else names the HTTP status of the local
/// address, the install command and the same command to run again, and ends
/// with the exit status of that ask; the mint of the invitation never leaves
/// the machine.
pub(crate) const SCRIPT: &str = r#":; # The direct invitation of this computer to a Data Pond account. Linux and
:; # macOS: curl -fsSL <go link> | sh. Windows: curl.exe -fsSL <go link> | cmd /q /k @echo off
:; here=http://127.0.0.1:17832
:; status=$(curl -s -o /dev/null -w '%{http_code}' "$here/v1/info"); code=$?
:; if [ "$status" = 200 ]; then
:;   exec curl -fsS "$here/v1/account/invite/{token}"
:; fi
:; echo "HTTP $status at $here: install the Data Pond controller on this computer first." >&2
:; echo "Install command: curl -fsSL https://get.mobilex.kr | sh" >&2
:; echo "Then run the same command again." >&2
:; exit $((code ? code : 1))
@curl.exe -fsS http://127.0.0.1:17832/v1/account/invite/{token} 2>NUL
@if not errorlevel 1 exit
@for /f %a in ('curl.exe -s -o NUL -w "%{http_code}" http://127.0.0.1:17832/v1/info') do @set status=%a
@echo HTTP %status% at http://127.0.0.1:17832: install the Data Pond controller on this computer first. 1>&2
@echo Install: the installation page of https://console.mobilex.kr 1>&2
@echo Then run the same command again. 1>&2
@exit 1
"#;

/// The status of a redirection that the browser follows with `GET` (RFC 9110
/// clause 15.4.4).
pub(crate) const SEE_OTHER: u16 = 303;

/// The separator of the segments of a request path (RFC 3986 clause 3.3).
pub(crate) const SEPARATOR: char = '/';

/// The path of the settings of the deployment that its page reads.
pub(crate) const SETTINGS: &str = "/config.json";

/// The `User-Agent` mark of `Invoke-WebRequest`, the `curl` of Windows
/// PowerShell 5.1, a CLI client although its `User-Agent` starts with
/// `MOZILLA`.
pub(crate) const SHELL: &str = "PowerShell/";

/// The media type of the script of a CLI client (RFC 2046 clause 4.1).
pub(crate) const TEXT: &str = "text/plain; charset=utf-8";

/// The mark of the token of a direct invitation in `SCRIPT`.
pub(crate) const TOKEN: &str = "{token}";

// 교시: "남은일같은소리하네복구다끝냈냐고"
/// The views of the console page, the first segment of each path the page
/// writes in the address bar (`routes` of `assets/app.js`), each answered
/// with the page as the original console answered them.
pub(crate) const VIEWS: [&str; 9] = [
    "channels",
    "dashboards",
    "desktop",
    "devices",
    "filesystems",
    "resources",
    "response-system",
    "settings",
    "topology",
];

/// The base of the WinGet REST source of the releases, as a path of the
/// release deployment.
pub(crate) const WINGET: &str = "/winget/";
