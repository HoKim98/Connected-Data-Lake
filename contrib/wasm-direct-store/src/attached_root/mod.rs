//! The Attached Root setting of a process through the Clap of
//! wasm-direct-core.

mod consts;

use alloc::string::String;
use core::result;

use wasm_direct_core::clap::{
    Arg, ArgMatches, Args, Command, Error, FromArgMatches,
};

use crate::default_root::DefaultRoot;

use self::consts::{
    CACHE_HOME, CACHE_HOME_ENV, HOME, HOME_ENV, ROOT, ROOT_ENV,
};

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다. std::env
// 사용을 원천금지한다."
/// The Attached Root setting of a process through Clap: the root directory
/// of the Root setting, else the Default Root of the Cache Home and Home
/// settings, each setting taken from its argument or its environment value.
/// A Clap command of the caller takes the settings through `flatten`, and the
/// caller hands the root to each part of the process that reaches the store.
pub struct AttachedRoot {
    root: Option<String>,
}

impl AttachedRoot {
    // 교시: "원칙을 위반한 인터페이스들은 모두 원칙을 준수하는 구조로
    // 재정립한다."
    /// Answers the root directory of the process, and zero roots once every
    /// setting stands empty or absent.
    pub fn root(&self) -> Option<&str> {
        self.root.as_deref()
    }
}

impl Args for AttachedRoot {
    fn augment_args(command: Command) -> Command {
        let setting = |id: &'static str, env: &'static str| {
            Arg::new(id).long(id).env(env).global(true)
        };
        command
            .arg(setting(ROOT, ROOT_ENV))
            .arg(setting(CACHE_HOME, CACHE_HOME_ENV))
            .arg(setting(HOME, HOME_ENV))
    }

    fn augment_args_for_update(command: Command) -> Command {
        Self::augment_args(command)
    }
}

impl FromArgMatches for AttachedRoot {
    fn from_arg_matches(matches: &ArgMatches) -> result::Result<Self, Error> {
        let setting = |id| matches.get_one::<String>(id).map(String::as_str);
        let root = match setting(ROOT) {
            Some(root) if !root.is_empty() => Some(root.into()),
            _ => DefaultRoot::new(setting(CACHE_HOME), setting(HOME))
                .map(|root| String::from(&*root)),
        };
        Ok(Self { root })
    }

    fn update_from_arg_matches(
        &mut self,
        matches: &ArgMatches,
    ) -> result::Result<(), Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

#[cfg(test)]
mod cases {
    use wasm_direct_core::clap::{Args, Command, FromArgMatches};

    use super::AttachedRoot;

    #[test]
    fn roots_of_settings() {
        let parse = |given: &[&str]| {
            let command = Command::new("w").subcommand(Command::new("gateway"));
            let matches = AttachedRoot::augment_args(command)
                .try_get_matches_from(given)?;
            AttachedRoot::from_arg_matches(&matches)
        };
        for (given, root) in [
            (&["w", "--store-root", "/r"][..], Some("/r")),
            (&["w", "gateway", "--store-root", "/r"], Some("/r")),
            (
                &["w", "--store-root", "", "--cache-home", "/c"],
                Some("/c/wasm-direct-fs"),
            ),
            (
                &["w", "--store-root", "", "--cache-home", "", "--home", "/h"],
                Some("/h/.cache/wasm-direct-fs"),
            ),
            (
                &["w", "--store-root", "", "--cache-home", "", "--home", ""],
                None,
            ),
        ] {
            assert_eq!(parse(given).unwrap().root(), root);
        }
        assert!(parse(&["w", "--store-root"]).is_err());
        assert!(parse(&["w", "--root", "/r"]).is_err());
    }
}
