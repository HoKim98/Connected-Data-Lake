cfg_select! {
    windows => {
        /// The arguments of each command of the install, the Windows branch
        /// of the one-line entry `hack/controller/install.sh`: the source of
        /// Data Pond at get.mobilex.kr, then the package of the controller
        /// from that source, installed again over an installed one.
        pub(super) const COMMANDS: [&[&str]; 2] = [
            &[
                "source",
                "add",
                "--name",
                "DataPond",
                "--arg",
                "https://get.mobilex.kr/winget",
                "--type",
                "Microsoft.Rest",
                "--trust-level",
                "trusted",
                "--accept-source-agreements",
                "--disable-interactivity",
            ],
            &[
                "install",
                "--id",
                "HoKim.DataPond",
                "--exact",
                "--source",
                "DataPond",
                "--silent",
                "--force",
                "--accept-package-agreements",
                "--accept-source-agreements",
                "--disable-interactivity",
            ],
        ];

        /// The argument of the working directory for the install commands.
        pub(super) const DATA: &str = "local-app-data";

        /// The environment value of the local application data of the user.
        pub(super) const LOCAL: &str = "LOCALAPPDATA";

        /// The executable searched on the current account's PATH.
        pub(super) const PROGRAM: &str = "winget.exe";

        pub(super) const SEARCH: &str = "install-search-path";
    }
    _ => {
        /// The arguments of the shell that runs the one-line entry of the
        /// console installation page, `curl -fL https://get.mobilex.kr | sh`.
        pub(super) const COMMANDS: [&[&str]; 1] =
            [&["-c", "curl -fL https://get.mobilex.kr | sh"]];

        /// The name of the Bourne shell.
        pub(super) const PROGRAM: &str = "sh";

        /// The working-directory argument and the account source for it.
        pub(super) const HOME: &str = "HOME";
        pub(super) const WORKING: &str = "install-working-directory";
    }
}

/// The switch of the install.
pub(super) const ID: &str = "install";

/// The milliseconds of one round of the wait of each command, the limit
/// of the process wait of wasm-direct-core on Windows.
pub(super) const WAIT: u32 = 120_000;
