/// The name of the 64-bit Arm architecture on a card.
pub(super) const AARCH64: &str = "aarch64";

/// The route of the workspace of the local controller with the query of the
/// generation its page shows, which the controller answers once its
/// generation moves past it.
pub(super) const AFTER: &str = "/v1/workspace?after=";

/// The characters that HTML gives a meaning, each with the reference that
/// writes it as text.
pub(super) const ENTITIES: [(char, &str); 5] = [
    ('"', "&quot;"),
    ('&', "&amp;"),
    ('\'', "&#39;"),
    ('<', "&lt;"),
    ('>', "&gt;"),
];

/// The start of the page of the webview: zero scripts and the inline style
/// alone under its content security policy, every color from the theme of
/// VS Code.
pub(super) const HEAD: &str = concat!(
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src ",
    "'none'; style-src 'unsafe-inline'\"><style>",
    "body{color:var(--vscode-foreground);",
    "font-family:var(--vscode-font-family)}",
    "main{display:grid;gap:12px;",
    "grid-template-columns:repeat(auto-fill,minmax(240px,1fr))}",
    "article{background:var(--vscode-editorWidget-background);",
    "border:1px solid var(--vscode-widget-border);border-radius:4px;",
    "padding:12px}",
    ".stopped{opacity:.5}",
    "h2{font-size:1.1em;margin:0 0 6px}",
    "p{color:var(--vscode-descriptionForeground);display:flex;",
    "flex-wrap:wrap;gap:8px;margin:0 0 6px}",
    "ul{list-style:none;margin:0;padding:0}",
    "li{display:grid;gap:2px;margin-top:6px}",
    "</style></head><body><main>",
);

/// The factor between two units of `UNITS`.
pub(super) const KIBI: u64 = 1024;

/// The name of the Linux platform on a card.
pub(super) const LINUX: &str = "Linux";

/// The name of the macOS platform on a card.
pub(super) const MACOS: &str = "macOS";

/// The class attribute of the card of a controller that stopped, dimmed by
/// `.stopped` of `HEAD`.
pub(super) const STOPPED: &str = " class=\"stopped\"";

/// The end of the page of the webview.
pub(super) const TAIL: &str = "</main></body></html>";

/// The units of a size in bytes, as the dashboard of the console writes
/// them.
pub(super) const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

/// The name of the Windows platform on a card.
pub(super) const WINDOWS: &str = "Windows";

/// The route of the workspace of the local controller, the console
/// `Document` of every controller of the account.
pub(super) const WORKSPACE: &str = "/v1/workspace";

/// The name of the 64-bit x86 architecture on a card.
pub(super) const X86_64: &str = "x86_64";
