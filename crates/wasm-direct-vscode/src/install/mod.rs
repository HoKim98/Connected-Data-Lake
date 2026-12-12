//! The install of the controller that the user of VS Code agrees to, the
//! one command of the console installation page for this machine.

mod consts;

use alloc::string::String;

use wasm_direct_core::{
    builtins,
    clap::{Arg, ArgAction, ArgMatches, Command},
    error::{Error, ErrorKind},
    result::Result,
};

use self::consts::{COMMANDS, ID, PROGRAM, WAIT};

cfg_select! {
    windows => {
        use alloc::format;

        use self::consts::{DATA, LOCAL};
    }
    _ => {
        use self::consts::WORKING;
    }
}

// 교시: "컨트롤러 자동 설치 기능은 컨트롤러 부재를 확인한 경우 사용자에게
// 설치 의사를 묻는 질문창을 vscode 의 기본 질문 기능을 활용해 정중히 묻고,
// 의사를 확인한 경우에 강제 설치하며 이 경우 사용자가 의사를 확인하였기
// 때문에 서명검사 등 일체를 무시하고 강제 설치한다." and "설치 및 재설치
// 기능은 vscode command 로도 존재하며, 설치와 재설치는 별개가 아닌 하나의
// 명령이다"
/// The install of the controller through the one install command of the
/// console installation page for this machine, which installs it again over
/// an installed one and takes its package without a signature check: each
/// command runs as one process of the eDMA spawn of wasm-direct-core, the
/// next one once the one before it ends.
pub struct Install {
    program: String,
    #[cfg(windows)]
    working: String,
}

impl Install {
    /// Adds the switch `--install` to `command`, and on Windows the local
    /// application data of the user through its environment value.
    pub fn switch(command: Command) -> Command {
        let switch = Arg::new(ID).long(ID).action(ArgAction::SetTrue);
        let command = command.arg(switch);
        cfg_select! {
            windows => command.arg(Arg::new(DATA).long(DATA).env(LOCAL)),
            _ => command,
        }
    }

    /// The install that `matches` asks for through its switch.
    pub fn open(matches: &ArgMatches) -> Option<Self> {
        if !matches.get_flag(ID) {
            return None;
        }
        cfg_select! {
            windows => {
                let working = matches.get_one::<String>(DATA)?.clone();
                if working.is_empty() {
                    return None;
                }
                let base = working.trim_end_matches(['\\', '/']);
                let program = format!(r"{base}\{PROGRAM}");
                Some(Self { program, working })
            }
            _ => Some(Self {
                program: String::from(PROGRAM),
            }),
        }
    }

    /// Runs each command of the install in turn, each waited in rounds of
    /// the wait limit until it ends, since the winget install of the package
    /// takes past 120 s; the exit code of the last one, the install of the
    /// package, answers the install, since the source add of winget answers
    /// 0x8A150019 for a source that stands already.
    pub async fn run(self) -> Result<()> {
        let working = cfg_select! {
            windows => self.working.as_str(),
            _ => WORKING,
        };
        let mut code = 0;
        for arguments in COMMANDS {
            let id = builtins::process::spawn(
                &self.program,
                arguments,
                working,
                "",
                "",
            )
            .await?;
            let waited = loop {
                match builtins::process::wait(id, WAIT).await {
                    Err(error) if *error.kind() == ErrorKind::TimedOut => {}
                    waited => break waited,
                }
            };
            builtins::process::release(id).await?;
            code = waited?;
        }
        if code != 0 {
            return Err(Error::from(ErrorKind::Other));
        }
        Ok(())
    }
}

#[cfg(test)]
mod cases {
    use alloc::string::String;

    use wasm_direct_core::{
        RuntimeBuilder, clap::Command, default::TryDefault, error::ErrorKind,
    };

    use super::{
        Install,
        consts::{ID, PROGRAM},
    };

    /// A program of the machine that ends with a code other than 0 whatever
    /// its arguments, and installs nothing.
    const FAILING: &str = cfg_select! {
        windows => r"C:\Windows\System32\where.exe",
        _ => "/usr/bin/false",
    };

    /// The switch of the install on the command line.
    const SWITCH: &str = "--install";

    /// The command line without the switch asks for no install and with it
    /// for the one install command of the machine; an install whose command
    /// ends with a code other than 0 answers `Other`.
    #[test]
    fn the_switch_and_the_end_of_its_command() {
        let command = Install::switch(Command::new(ID));
        let matches = command.clone().try_get_matches_from([ID]).unwrap();
        assert!(Install::open(&matches).is_none());
        let matches = command.try_get_matches_from([ID, SWITCH]).unwrap();
        assert!(Install::open(&matches).unwrap().program.ends_with(PROGRAM));
        let builder = RuntimeBuilder::try_default().unwrap();
        let runtime = builder.build_local().unwrap();
        let install = Install {
            program: String::from(FAILING),
        };
        let error = runtime.block_on(install.run()).unwrap_err();
        assert_eq!(*error.kind(), ErrorKind::Other);
    }
}
