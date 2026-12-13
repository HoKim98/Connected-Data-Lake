//! The arguments of the controller.

mod consts;

#[cfg(windows)]
use alloc::format;
use alloc::string::String;

use wasm_direct_core::{
    clap::{Arg, ArgMatches, Command, parser::ValueSource},
    path::PathBuf,
    result::Result,
};

use self::consts::{
    FORMER_COMMANDS, FORMER_IDS, LOGS, LOGS_ENV, LOGS_ID, NAME, PROGRAMS,
    PROGRAMS_ID, SERVICE, SETTINGS, SETTINGS_ENV, SETTINGS_ID,
};

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다. std::env
// 사용을 원천금지한다." and "Clap CLI 명령인자(환경변수도 지원) 로 명시적으로
// 특정 서브시스템만 활성화하는 방식으로 각 에이전트가 절대 충돌할 일이 없도록
// 구현할 수 있다." and "Windows 에서 컨트롤러는 Program Files/wasm-direct/
// Data Pond 에 설치된다. 로그 파일, 설정 파일도 모두 여기에 존재하며, 로그
// 파일의 경우 logs 하위 디렉토리에서 관리한다."
/// The arguments of the controller through Clap, each one also taken from
/// its environment value, with the paths of its platform by default.
pub struct Args {
    /// The single JSON settings file of the controller.
    pub settings: PathBuf,
    /// The directory of the log files of the controller.
    pub logs: PathBuf,
}

impl Args {
    /// Parses the arguments of the process through Clap, with the switches
    /// `extend` adds to the command for the subsystem owners, and answers the
    /// rest of the answer of Clap, where each subsystem owner takes its own
    /// switch; an argument out of form ends the process with the answer of
    /// Clap.
    pub fn parse(
        extend: impl FnOnce(Command) -> Command,
    ) -> Result<(Self, ArgMatches)> {
        let (args, matches, _) = Self::parse_for_engine(extend)?;
        Ok((args, matches))
    }

    /// Also returns the account settings directory when startup must create it.
    pub(crate) fn parse_for_engine(
        extend: impl FnOnce(Command) -> Command,
    ) -> Result<(Self, ArgMatches, Option<PathBuf>)> {
        let mut command = extend(Self::command());
        let given = command.get_matches_mut();
        let mut matches = Self::service(command, given);
        let (args, directory) = Self::of(&mut matches)?;
        Ok((args, matches, directory))
    }

    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로 컨트롤러를
    // 무중단 배포하라."
    /// Answers `given`, or, for an answer with an argument of an earlier
    /// package, the answer of `command` to the arguments of the service
    /// definition of this package, so an earlier controller and its service
    /// definition start this one with its subsystems.
    fn service(command: Command, given: ArgMatches) -> ArgMatches {
        if FORMER_IDS.iter().any(|id| given.contains_id(id)) {
            command.get_matches_from(SERVICE)
        } else {
            given
        }
    }

    /// The Clap command of the controller.
    fn command() -> Command {
        let settings = Arg::new(SETTINGS_ID)
            .long(SETTINGS_ID)
            .env(SETTINGS_ENV)
            .default_value(SETTINGS);
        let logs = Arg::new(LOGS_ID)
            .long(LOGS_ID)
            .env(LOGS_ENV)
            .default_value(LOGS);
        let former = FORMER_IDS.map(|id| Arg::new(id).long(id));
        let programs = PROGRAMS
            .map(|(env, _)| Arg::new(PROGRAMS_ID).long(PROGRAMS_ID).env(env));
        let command = Command::new(NAME)
            .arg(settings)
            .arg(logs)
            .args(programs)
            .args(former)
            .subcommands(FORMER_COMMANDS.map(Command::new));
        #[cfg(target_os = "linux")]
        let command =
            command
                .args(consts::SERVICE_DIRECTORIES.map(|(id, env)| {
                    Arg::new(id).long(id).env(env).hide(true)
                }));
        #[cfg(not(any(windows, target_os = "macos")))]
        let command =
            command
                .args(consts::ACCOUNT_DIRECTORIES.map(|(id, env)| {
                    Arg::new(id).long(id).env(env).hide(true)
                }));
        command
    }

    // 교시: "단하나의하드코딩도용납안한다" A default path of Windows stands
    // under the folder of programs the system names, on whatever volume it
    // installed to, in place of a volume written here.
    /// Takes the paths out of the answer `matches` of Clap, each default one
    /// under the folder of programs of the platform where it names one.
    fn of(matches: &mut ArgMatches) -> Result<(Self, Option<PathBuf>)> {
        #[cfg(target_os = "linux")]
        let [state, logs] = consts::SERVICE_DIRECTORIES.map(|(id, _)| {
            matches.remove_one::<String>(id).and_then(|path| {
                let path = path.split(':').next()?;
                path.starts_with('/').then(|| String::from(path))
            })
        });
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        let (state, logs) = (None::<String>, None::<String>);
        #[cfg(not(any(windows, target_os = "macos")))]
        let [account_state, account_home] =
            consts::ACCOUNT_DIRECTORIES.map(|(id, _)| {
                matches
                    .remove_one::<String>(id)
                    .filter(|path| path.starts_with('/'))
            });
        #[cfg(not(any(windows, target_os = "macos")))]
        let mut settings_directory = None;
        #[cfg(any(windows, target_os = "macos"))]
        let settings_directory = None;
        #[cfg(windows)]
        let programs = match matches.remove_one::<String>(PROGRAMS_ID) {
            Some(folder) => Some(folder),
            None if [SETTINGS_ID, LOGS_ID].iter().any(|id| {
                matches.value_source(id) == Some(ValueSource::DefaultValue)
            }) =>
            {
                Some(crate::os::windows::program_files()?)
            }
            None => None,
        };
        let mut take = |id| {
            let default =
                matches.value_source(id) == Some(ValueSource::DefaultValue);
            let value = matches.remove_one::<String>(id).unwrap_or_default();
            #[cfg(not(any(windows, target_os = "macos")))]
            if default {
                if id == LOGS_ID
                    && let Some(logs) = logs.as_deref()
                {
                    return PathBuf::try_from(logs);
                }
                let directory = if let Some(state) = state.as_deref() {
                    PathBuf::try_from(state)?
                } else if let Some(state) = account_state.as_deref() {
                    PathBuf::try_from(state)?.join(NAME)
                } else {
                    let home = account_home
                        .as_deref()
                        .ok_or(wasm_direct_core::error::ErrorKind::NotFound)?;
                    PathBuf::try_from(home)?.join(".local/state").join(NAME)
                };
                if id == SETTINGS_ID && state.is_none() {
                    settings_directory = Some(directory.clone());
                }
                return Ok(directory.join(value.as_str()));
            }
            #[cfg(target_os = "macos")]
            if default {
                use crate::os::macos::{LocalDirectory, local_directory};

                let directory = match id {
                    SETTINGS_ID => LocalDirectory::ApplicationSupport,
                    _ => LocalDirectory::Library,
                };
                return Ok(local_directory(directory)?.join(value.as_str()));
            }
            #[cfg(windows)]
            if let (true, Some((_, separator)), Some(folder)) =
                (default, PROGRAMS, programs.as_deref())
            {
                return PathBuf::try_from(format!(
                    "{folder}{separator}{value}"
                ));
            }
            PathBuf::try_from(value)
        };
        let args = Self {
            settings: take(SETTINGS_ID)?,
            logs: take(LOGS_ID)?,
        };
        Ok((args, settings_directory))
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::clap::{Arg, ArgAction};

    use super::{
        Args,
        consts::{LOGS, NAME, SERVICE, SETTINGS},
    };

    fn default_paths(args: &Args) {
        #[cfg(target_os = "macos")]
        {
            use crate::os::macos::{LocalDirectory, local_directory};

            assert_eq!(
                args.settings,
                local_directory(LocalDirectory::ApplicationSupport)
                    .unwrap()
                    .join(SETTINGS),
            );
            assert_eq!(
                args.logs,
                local_directory(LocalDirectory::Library).unwrap().join(LOGS),
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(args.settings.ends_with(SETTINGS));
            assert!(args.logs.ends_with(LOGS));
        }
    }

    /// The paths of the platform stand by default, each argument takes the
    /// place of its default, an argument outside the set or without its
    /// value ends the parse, and a switch a subsystem owner adds stays in the
    /// rest of the answer.
    #[test]
    fn arguments_of_starts() {
        let parse = |given: &[&str]| {
            let matches = Args::command().try_get_matches_from(given);
            matches.map(|mut matches| Args::of(&mut matches).unwrap().0)
        };
        let args = parse(&[NAME]).unwrap();
        default_paths(&args);
        let given = [
            NAME,
            "--settings",
            "/srv/pond/settings.json",
            "--logs",
            "/srv/pond/logs",
        ];
        let args = parse(&given).unwrap();
        let paths = ("/srv/pond/settings.json", "/srv/pond/logs");
        assert_eq!((&**args.settings, &**args.logs), paths);
        assert!(parse(&[NAME, "--tray"]).is_err());
        assert!(parse(&[NAME, "--logs"]).is_err());
        let switch = Arg::new("http").long("http").action(ArgAction::SetTrue);
        let command = Args::command().arg(switch);
        let mut matches = command.try_get_matches_from([NAME, "--http"]);
        let matches = matches.as_mut().unwrap();
        let (args, _) = Args::of(matches).unwrap();
        default_paths(&args);
        assert!(matches.get_flag("http"));
    }

    /// An answer with an argument of an earlier package, from its service
    /// definition with either command or from its successor start, takes
    /// every switch of the service definition of this package with the paths
    /// of the platform, and an answer without one stays.
    #[test]
    fn arguments_of_former_services() {
        let switches = SERVICE[1..].iter().map(|&switch| {
            let id = switch.trim_start_matches("--");
            Arg::new(id).long(id).action(ArgAction::SetTrue)
        });
        let command = Args::command().args(switches);
        let adopt = r#"--adopt={"sessions":[],"mounts":[],"tunnel":null}"#;
        let starts: [&[&str]; 3] = [
            &[
                NAME,
                "--subsystem",
                "vpn",
                "--state",
                "/var/lib/pond",
                "activate",
            ],
            &[
                NAME,
                "--subsystem",
                "vpn",
                "--config",
                "/etc/pond.json",
                "daemon",
            ],
            &[NAME, "--subsystem=vpn", "--config=/etc/pond.json", adopt],
        ];
        for given in starts {
            let given = command.clone().try_get_matches_from(given).unwrap();
            let mut matches = Args::service(command.clone(), given);
            let (args, _) = Args::of(&mut matches).unwrap();
            default_paths(&args);
            let mut ids = SERVICE[1..].iter().map(|id| &id[2..]);
            assert!(ids.all(|id| matches.get_flag(id)));
        }
        let given = command.clone().try_get_matches_from([NAME, "--http"]);
        let matches = Args::service(command, given.unwrap());
        assert!(matches.get_flag("http") && !matches.get_flag("vpn"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn service_directories_supply_defaults() {
        let given = [
            NAME,
            "--state-directory",
            "/run/example-state:/run/example-secondary",
            "--logs-directory",
            "/run/example-logs",
        ];
        let mut matches = Args::command().try_get_matches_from(given).unwrap();
        let (args, _) = Args::of(&mut matches).unwrap();
        assert_eq!(&**args.settings, "/run/example-state/settings.json");
        assert_eq!(&**args.logs, "/run/example-logs");

        let mut command = given.to_vec();
        command.extend(["--settings", "/run/override.json"]);
        let mut matches =
            Args::command().try_get_matches_from(command).unwrap();
        let (args, _) = Args::of(&mut matches).unwrap();
        assert_eq!(&**args.settings, "/run/override.json");
        assert_eq!(&**args.logs, "/run/example-logs");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn account_state_supplies_defaults() {
        let given = [
            NAME,
            "--state-directory",
            "",
            "--logs-directory",
            "",
            "--account-state",
            "/tmp/custom-state",
            "--account-home",
            "/tmp/example-account",
        ];
        let mut matches = Args::command().try_get_matches_from(given).unwrap();
        let (args, settings_directory) = Args::of(&mut matches).unwrap();
        assert_eq!(
            &**args.settings,
            "/tmp/custom-state/wasm-direct-controller/settings.json"
        );
        assert_eq!(
            &**args.logs,
            "/tmp/custom-state/wasm-direct-controller/logs"
        );
        assert_eq!(
            settings_directory.as_deref().map(|path| &**path),
            Some("/tmp/custom-state/wasm-direct-controller")
        );
    }
}
