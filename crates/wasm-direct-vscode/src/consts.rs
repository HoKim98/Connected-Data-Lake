use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

/// The argument of the generation of the workspace the dashboard shows,
/// past which the next page of the dashboard comes.
pub(crate) const AFTER: &str = "after";

/// The address of the local HTTP owner of the controller, the
/// `controllerUrl` of the console, `http://127.0.0.1:17832`.
pub(crate) const CONTROLLER: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 17_832));

/// The switch that prints the page of the dashboard in place of the text of
/// the status bar item.
pub(crate) const DASHBOARD: &str = "dashboard";

/// The name of the program the extension entry runs.
pub(crate) const NAME: &str = "wasm-direct-vscode";
