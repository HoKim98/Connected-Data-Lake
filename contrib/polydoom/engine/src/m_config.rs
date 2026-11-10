use alloc::string::String;
use alloc::string::ToString;

use crate::console::doom_println;
use crate::consts::d_iwad::DIR_SEPARATOR_S;
use crate::filesystem::DoomFileSystem;
use crate::options::Options;
use crate::platform::DoomPlatform;

/// The configuration directory and the main configuration file name. The
/// engine announces the configuration files on the console and keeps every
/// variable at its built-in default.
#[derive(Default)]
pub struct MConfigState {
    configdir: String,
    default_main_config: &'static str,
}

pub fn set_config_filename(
    state: &mut MConfigState,
    main_config: &'static str,
) {
    state.default_main_config = main_config;
}
pub fn load_defaults(
    options: &Options,
    m_config: &MConfigState,
    platform: &mut dyn DoomPlatform,
) {
    let main_file = if let Some(file) = &options.config {
        doom_println!(platform, "\tdefault file: {}", file);
        file.clone()
    } else {
        format!("{}{}", m_config.configdir, m_config.default_main_config)
    };
    doom_println!(platform, "saving config in {}", main_file);
    if let Some(file) = &options.extraconfig {
        doom_println!(platform, "        extra configuration file: {}", file);
    }
}
fn get_default_config_dir() -> String {
    ".".to_string()
}
pub fn set_config_dir(
    state: &mut MConfigState,
    fs: &mut dyn DoomFileSystem,
    platform: &mut dyn DoomPlatform,
    dir: Option<&str>,
) {
    if let Some(dir) = dir {
        state.configdir = dir.to_string();
    } else {
        state.configdir = get_default_config_dir();
    }
    if !state.configdir.is_empty() {
        doom_println!(
            platform,
            "Using {} for configuration and saves",
            state.configdir
        );
    }
    fs.create_dir(&state.configdir);
}
pub fn get_save_game_dir(
    state: &MConfigState,
    fs: &mut dyn DoomFileSystem,
    platform: &mut dyn DoomPlatform,
    _iwadname: &'static str,
) -> String {
    if state.configdir.is_empty() {
        String::new()
    } else {
        let savegamedir =
            format!("{}{}.savegame/", state.configdir, DIR_SEPARATOR_S);
        fs.create_dir(&savegamedir);
        doom_println!(platform, "Using {} for savegames", savegamedir);
        savegamedir
    }
}
