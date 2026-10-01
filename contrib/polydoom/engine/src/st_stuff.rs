use crate::am_map::{AM_MSGENTERED, AM_MSGEXITED, AM_MSGHEADER};
use crate::d_event::EvType;
use crate::d_event::Event;
use crate::d_items::WEAPONINFO;
use crate::d_mode::GameMission;
use crate::d_mode::GameMode;
use crate::d_mode::{GameVersion, SkillType};
use crate::d_player::CheatFlags;
use crate::d_player::PlayerId;
use crate::d_player::PowerType;
use crate::d_player::{AmmoType, NUMAMMO};
use crate::d_player::{WeaponType, NUMWEAPONS};
use crate::doomdef::MAXPLAYERS;
use crate::doomdef::SCREENHEIGHT;
use crate::doomdef::SCREENWIDTH;
use crate::doomdef::TICRATE;
use crate::g_game::defered_init_new;
use crate::g_game::GGameState;
use crate::game_state::GameState;
use crate::i_video::set_palette;
use crate::index::ToIndex;
use crate::m_cheat::cht_check_cheat;
use crate::m_cheat::CheatSeq;
use crate::m_random::m_random;
use crate::p_inter::give_power;
use crate::p_inter::NUMCARDS;
use crate::p_mobj::PMobjState;
use crate::r_main::point_to_angle2;
use crate::s_sound::change_music;
use crate::sounds::MusicName;
use crate::st_lib::stlib_init;
use crate::st_lib::stlib_init_bin_icon;
use crate::st_lib::stlib_init_mult_icon;
use crate::st_lib::stlib_init_num;
use crate::st_lib::stlib_init_percent;
use crate::st_lib::stlib_update_bin_icon;
use crate::st_lib::stlib_update_mult_icon;
use crate::st_lib::stlib_update_num;
use crate::st_lib::stlib_update_percent;
use crate::st_lib::StDigitSet;
use crate::st_lib::{StBinIcon, StMultiIcon, StNumber, StPercent};
use crate::v_video::Screen;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::tables::Angle;
use crate::tables::ANG180;
use crate::tables::ANG45;
use crate::v_video::cache_loaded_patch;
use crate::v_video::copy_rect;
use crate::v_video::draw_patch;
use crate::w_wad::get_num_for_name;
use crate::w_wad::lump_bytes;
use crate::w_wad::LumpNum;

pub struct StStuffState {
    pub st_backing_screen: Vec<u8>,
    pub plyr: PlayerId,
    pub st_firsttime: bool,
    pub lu_palette: LumpNum,
    pub st_clock: u32,
    pub st_msgcounter: i32,
    pub st_chatstate: StChatStateEnum,
    pub st_gamestate: StStateEnum,
    pub st_statusbaron: bool,
    pub st_chat: bool,
    pub st_oldchat: bool,
    pub st_cursoron: bool,
    pub st_notdeathmatch: bool,
    pub st_armson: bool,
    pub st_fragson: bool,
    pub sbar: Option<LumpNum>,
    pub tallnum: [Option<LumpNum>; 10],
    pub tallpercent: Option<LumpNum>,
    pub shortnum: [Option<LumpNum>; 10],
    pub keys: [Option<LumpNum>; 6],
    pub faces: [Option<LumpNum>; 42],
    pub faceback: Option<LumpNum>,
    pub armsbg: Option<LumpNum>,
    pub arms: [[Option<LumpNum>; 2]; 6],
    pub w_ready: StNumber,
    pub w_frags: StNumber,
    pub w_health: StPercent,
    pub w_armsbg: StBinIcon,
    pub w_arms_owned: [i32; 6],
    pub w_arms: [StMultiIcon; 6],
    pub w_faces: StMultiIcon,
    pub w_keyboxes: [StMultiIcon; 3],
    pub w_armor: StPercent,
    pub w_ammo: [StNumber; 4],
    pub w_maxammo: [StNumber; 4],
    pub st_fragscount: i32,
    pub st_oldhealth: i32,
    pub oldweaponsowned: [bool; 9],
    pub st_facecount: i32,
    pub st_faceindex: i32,
    pub keyboxes: [i32; 3],
    pub st_randomnumber: i32,
    pub cheat_mus: CheatSeq,
    pub cheat_god: CheatSeq,
    pub cheat_ammo: CheatSeq,
    pub cheat_ammonokey: CheatSeq,
    pub cheat_noclip: CheatSeq,
    pub cheat_commercial_noclip: CheatSeq,
    pub cheat_powerup: [CheatSeq; 7],
    pub cheat_choppers: CheatSeq,
    pub cheat_clev: CheatSeq,
    pub cheat_mypos: CheatSeq,
    pub st_calcpainoffset_lastcalc: i32,
    pub st_calcpainoffset_oldhealth: Option<i32>,
    /// Tics left until the rampage face, while the fire button is held.
    pub st_updatefacewidget_lastattackdown: Option<i32>,
    pub st_updatefacewidget_priority: i32,
    pub st_palette: i32,
    pub st_stopped: bool,
}

impl Default for StStuffState {
    #[expect(
        clippy::too_many_lines,
        reason = "the body holds one initial value per status bar field"
    )]
    fn default() -> Self {
        Self {
            st_backing_screen: Vec::new(),
            plyr: PlayerId(0),
            st_firsttime: false,
            lu_palette: LumpNum(0),
            st_clock: 0,
            st_msgcounter: 0,
            st_chatstate: StChatStateEnum::Start,
            st_gamestate: StStateEnum::AutomapState,
            st_statusbaron: false,
            st_chat: false,
            st_oldchat: false,
            st_cursoron: false,
            st_notdeathmatch: false,
            st_armson: false,
            st_fragson: false,
            sbar: None,
            tallnum: [None; 10],
            tallpercent: None,
            shortnum: [None; 10],
            keys: [None; 6],
            faces: [None; 42],
            faceback: None,
            armsbg: None,
            arms: [[None; 2]; 6],
            w_ready: StNumber {
                x: 0,
                y: 0,
                width: 0,
                oldnum: 0,
                p: StDigitSet::TallNum,
                data: 0,
            },
            w_frags: StNumber {
                x: 0,
                y: 0,
                width: 0,
                oldnum: 0,
                p: StDigitSet::TallNum,
                data: 0,
            },
            w_health: StPercent {
                n: StNumber {
                    x: 0,
                    y: 0,
                    width: 0,
                    oldnum: 0,
                    p: StDigitSet::TallNum,
                    data: 0,
                },
                p: None,
            },
            w_armsbg: StBinIcon {
                x: 0,
                y: 0,
                oldval: false,
                p: None,
                data: 0,
            },
            w_arms_owned: [0; 6],
            w_arms: [StMultiIcon {
                x: 0,
                y: 0,
                oldinum: 0,
                p: StDigitSet::TallNum,
                data: 0,
            }; 6],
            w_faces: StMultiIcon {
                x: 0,
                y: 0,
                oldinum: 0,
                p: StDigitSet::TallNum,
                data: 0,
            },
            w_keyboxes: [StMultiIcon {
                x: 0,
                y: 0,
                oldinum: 0,
                p: StDigitSet::TallNum,
                data: 0,
            }; 3],
            w_armor: StPercent {
                n: StNumber {
                    x: 0,
                    y: 0,
                    width: 0,
                    oldnum: 0,
                    p: StDigitSet::TallNum,
                    data: 0,
                },
                p: None,
            },
            w_ammo: [StNumber {
                x: 0,
                y: 0,
                width: 0,
                oldnum: 0,
                p: StDigitSet::TallNum,
                data: 0,
            }; 4],
            w_maxammo: [StNumber {
                x: 0,
                y: 0,
                width: 0,
                oldnum: 0,
                p: StDigitSet::TallNum,
                data: 0,
            }; 4],
            st_fragscount: 0,
            st_oldhealth: -1,
            oldweaponsowned: [false; 9],
            st_facecount: 0,
            st_faceindex: 0,
            keyboxes: [0; 3],
            st_randomnumber: 0,
            cheat_mus: CheatSeq::new("idmus", 2),
            cheat_god: CheatSeq::new("iddqd", 0),
            cheat_ammo: CheatSeq::new("idkfa", 0),
            cheat_ammonokey: CheatSeq::new("idfa", 0),
            cheat_noclip: CheatSeq::new("idspispopd", 0),
            cheat_commercial_noclip: CheatSeq::new("idclip", 0),
            cheat_powerup: [
                CheatSeq::new("idbeholdv", 0),
                CheatSeq::new("idbeholds", 0),
                CheatSeq::new("idbeholdi", 0),
                CheatSeq::new("idbeholdr", 0),
                CheatSeq::new("idbeholda", 0),
                CheatSeq::new("idbeholdl", 0),
                CheatSeq::new("idbehold", 0),
            ],
            cheat_choppers: CheatSeq::new("idchoppers", 0),
            cheat_clev: CheatSeq::new("idclev", 2),
            cheat_mypos: CheatSeq::new("idmypos", 0),
            st_calcpainoffset_lastcalc: 0,
            st_calcpainoffset_oldhealth: None,
            st_updatefacewidget_lastattackdown: None,
            st_updatefacewidget_priority: 0,
            st_palette: 0,
            st_stopped: true,
        }
    }
}

impl StStuffState {
    pub fn digit_set(&self, id: StDigitSet) -> &[Option<LumpNum>] {
        match id {
            StDigitSet::TallNum => &self.tallnum,
            StDigitSet::ShortNum => &self.shortnum,
            StDigitSet::Faces => &self.faces,
            StDigitSet::Arms(i) => &self.arms[i],
            StDigitSet::Keys => &self.keys,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum StStateEnum {
    AutomapState,
    FirstPersonState,
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum StChatStateEnum {
    Start,
    WaitDest,
    Get,
}
/// Called for every graphic of a screen: loads it and returns its lump number, or (when the screen
/// is being torn down) releases it and returns `None`.
pub type LoadCallback = fn(&mut GameState, &str) -> Option<LumpNum>;
pub const DEH_DEFAULT_GOD_MODE_HEALTH: i32 = 100;
pub const DEH_DEFAULT_IDFA_ARMOR: i32 = 200;
pub const DEH_DEFAULT_IDFA_ARMOR_CLASS: i32 = 2;
pub const DEH_DEFAULT_IDKFA_ARMOR: i32 = 200;
pub const DEH_DEFAULT_IDKFA_ARMOR_CLASS: i32 = 2;
pub const DEH_GOD_MODE_HEALTH: i32 = DEH_DEFAULT_GOD_MODE_HEALTH;
pub const DEH_IDFA_ARMOR: i32 = DEH_DEFAULT_IDFA_ARMOR;
pub const DEH_IDFA_ARMOR_CLASS: i32 = DEH_DEFAULT_IDFA_ARMOR_CLASS;
pub const DEH_IDKFA_ARMOR: i32 = DEH_DEFAULT_IDKFA_ARMOR;
pub const DEH_IDKFA_ARMOR_CLASS: i32 = DEH_DEFAULT_IDKFA_ARMOR_CLASS;
pub const ST_HEIGHT: i32 = 32;
pub const ST_WIDTH: i32 = SCREENWIDTH;
pub const ST_Y: i32 = SCREENHEIGHT - ST_HEIGHT;
pub const STARTREDPALS: i32 = 1;
pub const STARTBONUSPALS: i32 = 9;
pub const NUMREDPALS: i32 = 8;
pub const NUMBONUSPALS: i32 = 4;
pub const RADIATIONPAL: i32 = 13;
pub const ST_X: i32 = 0;
pub const ST_FX: i32 = 143;
pub const ST_NUMPAINFACES: i32 = 5;
pub const ST_NUMSTRAIGHTFACES: i32 = 3;
pub const ST_NUMTURNFACES: i32 = 2;
pub const ST_NUMSPECIALFACES: i32 = 3;
pub const ST_FACESTRIDE: i32 = ST_NUMSTRAIGHTFACES + ST_NUMTURNFACES + ST_NUMSPECIALFACES;
pub const ST_TURNOFFSET: i32 = 3;
pub const ST_OUCHOFFSET: i32 = ST_TURNOFFSET + ST_NUMTURNFACES;
pub const ST_EVILGRINOFFSET: i32 = ST_OUCHOFFSET + 1;
pub const ST_RAMPAGEOFFSET: i32 = ST_EVILGRINOFFSET + 1;
pub const ST_GODFACE: i32 = ST_NUMPAINFACES * ST_FACESTRIDE;
pub const ST_DEADFACE: i32 = ST_GODFACE + 1;
pub const ST_FACESX: i32 = 143;
pub const ST_FACESY: i32 = 168;
pub const ST_EVILGRINCOUNT: i32 = 2 * TICRATE;
pub const ST_STRAIGHTFACECOUNT: i32 = TICRATE / 2;
pub const ST_TURNCOUNT: i32 = TICRATE;
pub const ST_RAMPAGEDELAY: i32 = 2 * TICRATE;
pub const ST_MUCHPAIN: i32 = 20;
pub const ST_AMMOWIDTH: i32 = 3;
pub const ST_AMMOX: i32 = 44;
pub const ST_AMMOY: i32 = 171;
pub const ST_HEALTHX: i32 = 90;
pub const ST_HEALTHY: i32 = 171;
pub const ST_ARMSX: i32 = 111;
pub const ST_ARMSY: i32 = 172;
pub const ST_ARMSBGX: i32 = 104;
pub const ST_ARMSBGY: i32 = 168;
pub const ST_ARMSXSPACE: i32 = 12;
pub const ST_ARMSYSPACE: i32 = 10;
pub const ST_FRAGSX: i32 = 138;
pub const ST_FRAGSY: i32 = 171;
pub const ST_FRAGSWIDTH: i32 = 2;
pub const ST_ARMORX: i32 = 221;
pub const ST_ARMORY: i32 = 171;
pub const ST_KEY0X: i32 = 239;
pub const ST_KEY0Y: i32 = 171;
pub const ST_KEY1X: i32 = 239;
pub const ST_KEY1Y: i32 = 181;
pub const ST_KEY2X: i32 = 239;
pub const ST_KEY2Y: i32 = 191;
pub const ST_AMMO0WIDTH: i32 = 3;
pub const ST_AMMO0X: i32 = 288;
pub const ST_AMMO0Y: i32 = 173;
pub const ST_AMMO1WIDTH: i32 = ST_AMMO0WIDTH;
pub const ST_AMMO1X: i32 = 288;
pub const ST_AMMO1Y: i32 = 179;
pub const ST_AMMO2WIDTH: i32 = ST_AMMO0WIDTH;
pub const ST_AMMO2X: i32 = 288;
pub const ST_AMMO2Y: i32 = 191;
pub const ST_AMMO3WIDTH: i32 = ST_AMMO0WIDTH;
pub const ST_AMMO3X: i32 = 288;
pub const ST_AMMO3Y: i32 = 185;
pub const ST_MAXAMMO0WIDTH: i32 = 3;
pub const ST_MAXAMMO0X: i32 = 314;
pub const ST_MAXAMMO0Y: i32 = 173;
pub const ST_MAXAMMO1WIDTH: i32 = ST_MAXAMMO0WIDTH;
pub const ST_MAXAMMO1X: i32 = 314;
pub const ST_MAXAMMO1Y: i32 = 179;
pub const ST_MAXAMMO2WIDTH: i32 = ST_MAXAMMO0WIDTH;
pub const ST_MAXAMMO2X: i32 = 314;
pub const ST_MAXAMMO2Y: i32 = 191;
pub const ST_MAXAMMO3WIDTH: i32 = ST_MAXAMMO0WIDTH;
pub const ST_MAXAMMO3X: i32 = 314;
pub const ST_MAXAMMO3Y: i32 = 185;
pub fn refresh_background(state: &mut GameState) {
    if state.ui.st_stuff.st_statusbaron {
        let st_backing_screen = Screen::StatusBar;
        let sbar_patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            state.ui.st_stuff.sbar,
        );
        draw_patch(state, st_backing_screen, ST_X, 0, &sbar_patch);
        if state.game.g_game.netgame {
            let faceback_patch = cache_loaded_patch(
                &*state.assets.fs,
                &mut state.assets.w_wad,
                state.ui.st_stuff.faceback,
            );
            draw_patch(state, st_backing_screen, ST_FX, 0, &faceback_patch);
        }
        let dest_screen = Screen::Video;
        copy_rect(
            state,
            dest_screen,
            ST_X,
            0,
            st_backing_screen,
            ST_WIDTH,
            ST_HEIGHT,
            ST_X,
            ST_Y,
        );
    }
}
/// `IDDQD`: toggles god mode.
fn cheat_god_mode(state: &mut GameState) {
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).cheats ^= CheatFlags::GODMODE;
    if state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .cheats
        .contains(CheatFlags::GODMODE)
    {
        if let Some(mo_id) = state.game.g_game.player_mut(state.ui.st_stuff.plyr).mo {
            state.world.p_mobj.mo_mut(mo_id).health = 100;
        }
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).health = DEH_GOD_MODE_HEALTH;
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
            Some("Degreelessness Mode On".to_string());
    } else {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
            Some("Degreelessness Mode Off".to_string());
    }
}

/// `IDFA`: all weapons, full ammo and armour.
fn cheat_ammo_without_keys(state: &mut GameState) {
    state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .armorpoints = DEH_IDFA_ARMOR;
    state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .armortype = DEH_IDFA_ARMOR_CLASS;
    for i in 0..NUMWEAPONS {
        state
            .game
            .g_game
            .player_mut(state.ui.st_stuff.plyr)
            .weaponowned[i] = true;
    }
    for i in 0..NUMAMMO {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).ammo[i] =
            state.game.g_game.player_mut(state.ui.st_stuff.plyr).maxammo[i];
    }
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
        Some("Ammo (no keys) Added".to_string());
}

/// `IDKFA`: IDFA and every key.
fn cheat_ammo_with_keys(state: &mut GameState) {
    state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .armorpoints = DEH_IDKFA_ARMOR;
    state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .armortype = DEH_IDKFA_ARMOR_CLASS;
    for i in 0..NUMWEAPONS {
        state
            .game
            .g_game
            .player_mut(state.ui.st_stuff.plyr)
            .weaponowned[i] = true;
    }
    for i in 0..NUMAMMO {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).ammo[i] =
            state.game.g_game.player_mut(state.ui.st_stuff.plyr).maxammo[i];
    }
    for i in 0..NUMCARDS {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).cards[i] = true;
    }
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
        Some("Very Happy Ammo Added".to_string());
}

/// `IDMUSxy`: plays another music track.
fn cheat_change_music(state: &mut GameState) {
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).message = Some("Music Change".to_string());
    let buf: [u8; 2] = [
        state.ui.st_stuff.cheat_mus.param()[0],
        state.ui.st_stuff.cheat_mus.param()[1],
    ];
    if state.game.doomstat.gamemode == GameMode::Commercial
        || !state.game.doomstat.gameversion.is_ultimate_or_higher()
    {
        let musnum: i32 =
            MusicName::Runnin as i32 + (i32::from(buf[0]) - '0' as i32) * 10 + i32::from(buf[1])
                - '0' as i32
                - 1;
        if (i32::from(buf[0]) - '0' as i32) * 10 + i32::from(buf[1]) - '0' as i32 > 35 {
            state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
                Some("IMPOSSIBLE SELECTION".to_string());
        } else {
            change_music(state, musnum, true);
        }
    } else {
        let musnum: i32 = MusicName::E1m1 as i32
            + (i32::from(buf[0]) - '1' as i32) * 9
            + (i32::from(buf[1]) - '1' as i32);
        if (i32::from(buf[0]) - '1' as i32) * 9 + i32::from(buf[1]) - '1' as i32 > 31 {
            state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
                Some("IMPOSSIBLE SELECTION".to_string());
        } else {
            change_music(state, musnum, true);
        }
    }
}

/// IDCLIP / IDSPISPOPD: toggles walking through walls.
fn cheat_noclip(state: &mut GameState) {
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).cheats ^= CheatFlags::NOCLIP;
    if state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .cheats
        .contains(CheatFlags::NOCLIP)
    {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
            Some("No Clipping Mode ON".to_string());
    } else {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
            Some("No Clipping Mode OFF".to_string());
    }
}

/// `IDBEHOLDx`: gives a power-up, or takes it away again.
fn cheat_toggle_power(state: &mut GameState, power: PowerType) {
    if state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers[power] == 0 {
        give_power(
            &mut state.game.g_game,
            &mut state.world.p_mobj,
            state.ui.st_stuff.plyr,
            power,
        );
    } else if power != PowerType::Strength {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers[power] = 1;
    } else {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers[power] = 0;
    }
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
        Some("Power-up Toggled".to_string());
}

/// `IDCHOPPERS`: a chainsaw and a moment of invulnerability.
fn cheat_choppers(state: &mut GameState) {
    state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .weaponowned[WeaponType::Chainsaw] = true;
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers
        [PowerType::Invulnerability as usize] = 1;
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
        Some("... doesn't suck - GM".to_string());
}

/// `IDMYPOS`: shows where the player is.
fn cheat_show_position(state: &mut GameState) {
    let cp_mo_id = state.game.g_game.players[state.game.g_game.consoleplayer].mobj();
    let cp_mo = state.world.p_mobj.mo(cp_mo_id);
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).message = Some(format!(
        "ang=0x{:x};x,y=(0x{:x},0x{:x})",
        cp_mo.angle.to_bits(),
        cp_mo.x.to_bits(),
        cp_mo.y.to_bits(),
    ));
}

/// `IDCLEVxy`: starts another level, if it exists in this game.
fn cheat_change_level(state: &mut GameState) {
    let digits: [u8; 2] = [
        state.ui.st_stuff.cheat_clev.param()[0],
        state.ui.st_stuff.cheat_clev.param()[1],
    ];
    let (episode, map): (i32, i32) = if state.game.doomstat.gamemode == GameMode::Commercial {
        (
            1,
            (i32::from(digits[0]) - '0' as i32) * 10 + i32::from(digits[1]) - '0' as i32,
        )
    } else {
        (
            i32::from(digits[0]) - '0' as i32,
            i32::from(digits[1]) - '0' as i32,
        )
    };
    let epsd: i32 = if state.game.doomstat.gameversion == GameVersion::Chex {
        1
    } else {
        episode
    };
    if epsd < 1 {
        return;
    }
    if map < 1 {
        return;
    }
    if state.game.doomstat.gamemode == GameMode::Retail && (epsd > 4 || map > 9) {
        return;
    }
    if state.game.doomstat.gamemode == GameMode::Registered && (epsd > 3 || map > 9) {
        return;
    }
    if state.game.doomstat.gamemode == GameMode::Shareware && (epsd > 1 || map > 9) {
        return;
    }
    if state.game.doomstat.gamemode == GameMode::Commercial && (epsd > 1 || map > 40) {
        return;
    }
    state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
        Some("Changing Level...".to_string());
    let gameskill = state.game.g_game.gameskill;
    defered_init_new(&mut state.game.g_game, gameskill, epsd, map);
}

pub fn st_responder(state: &mut GameState, ev: &Event) -> bool {
    if ev.kind == EvType::Keyup && ev.data1.cast_unsigned() & 0xffff0000 == AM_MSGHEADER as u32 {
        match ev.data1 {
            AM_MSGENTERED => {
                state.ui.st_stuff.st_gamestate = StStateEnum::AutomapState;
                state.ui.st_stuff.st_firsttime = true;
            }
            AM_MSGEXITED => {
                state.ui.st_stuff.st_gamestate = StStateEnum::FirstPersonState;
            }
            _ => {}
        }
    } else if ev.kind == EvType::Keydown {
        if !state.game.g_game.netgame && state.game.g_game.gameskill != SkillType::Nightmare {
            if cht_check_cheat(
                &mut state.ui.st_stuff.cheat_god,
                ev.data2.cast_unsigned() as u8,
            ) {
                cheat_god_mode(state);
            } else if cht_check_cheat(
                &mut state.ui.st_stuff.cheat_ammonokey,
                ev.data2.cast_unsigned() as u8,
            ) {
                cheat_ammo_without_keys(state);
            } else if cht_check_cheat(
                &mut state.ui.st_stuff.cheat_ammo,
                ev.data2.cast_unsigned() as u8,
            ) {
                cheat_ammo_with_keys(state);
            } else if cht_check_cheat(
                &mut state.ui.st_stuff.cheat_mus,
                ev.data2.cast_unsigned() as u8,
            ) {
                cheat_change_music(state);
            } else if state.game.doomstat.gamemission.base() == GameMission::Doom
                && cht_check_cheat(
                    &mut state.ui.st_stuff.cheat_noclip,
                    ev.data2.cast_unsigned() as u8,
                )
                || state.game.doomstat.gamemission.base() != GameMission::Doom
                    && cht_check_cheat(
                        &mut state.ui.st_stuff.cheat_commercial_noclip,
                        ev.data2.cast_unsigned() as u8,
                    )
            {
                cheat_noclip(state);
            }
            for (i, power) in PowerType::ALL.into_iter().enumerate() {
                if cht_check_cheat(
                    &mut state.ui.st_stuff.cheat_powerup[i],
                    ev.data2.cast_unsigned() as u8,
                ) {
                    cheat_toggle_power(state, power);
                }
            }
            if cht_check_cheat(
                &mut state.ui.st_stuff.cheat_powerup[6],
                ev.data2.cast_unsigned() as u8,
            ) {
                state.game.g_game.player_mut(state.ui.st_stuff.plyr).message =
                    Some("inVuln, Str, Inviso, Rad, Allmap, or Lite-amp".to_string());
            } else if cht_check_cheat(
                &mut state.ui.st_stuff.cheat_choppers,
                ev.data2.cast_unsigned() as u8,
            ) {
                cheat_choppers(state);
            } else if cht_check_cheat(
                &mut state.ui.st_stuff.cheat_mypos,
                ev.data2.cast_unsigned() as u8,
            ) {
                cheat_show_position(state);
            }
        }
        if !state.game.g_game.netgame
            && cht_check_cheat(
                &mut state.ui.st_stuff.cheat_clev,
                ev.data2.cast_unsigned() as u8,
            )
        {
            cheat_change_level(state);
        }
    }
    false
}
pub fn calc_pain_offset(g_game: &mut GGameState, st_stuff: &mut StStuffState) -> i32 {
    let health: i32 = if g_game.player_mut(st_stuff.plyr).health > 100 {
        100
    } else {
        g_game.player_mut(st_stuff.plyr).health
    };
    if Some(health) != st_stuff.st_calcpainoffset_oldhealth {
        st_stuff.st_calcpainoffset_lastcalc =
            ST_FACESTRIDE * ((100 - health) * ST_NUMPAINFACES / 101);
        st_stuff.st_calcpainoffset_oldhealth = Some(health);
    }
    st_stuff.st_calcpainoffset_lastcalc
}
/// The face grins when the player picks up a weapon.
fn face_evil_grin(g_game: &mut GGameState, st_stuff: &mut StStuffState) {
    if st_stuff.st_updatefacewidget_priority < 9 && g_game.player_mut(st_stuff.plyr).bonuscount != 0
    {
        let mut doevilgrin: bool = false;
        for i in 0..NUMWEAPONS {
            if st_stuff.oldweaponsowned[i] != g_game.player_mut(st_stuff.plyr).weaponowned[i] {
                doevilgrin = true;
                st_stuff.oldweaponsowned[i] = g_game.player_mut(st_stuff.plyr).weaponowned[i];
            }
        }
        if doevilgrin {
            st_stuff.st_updatefacewidget_priority = 8;
            st_stuff.st_facecount = ST_EVILGRINCOUNT;
            st_stuff.st_faceindex = calc_pain_offset(g_game, st_stuff) + ST_EVILGRINOFFSET;
        }
    }
}

/// The face looks at whoever just hurt the player, or winces when the hit was heavy.
fn face_reacts_to_attacker(
    g_game: &mut GGameState,
    p_mobj: &PMobjState,
    st_stuff: &mut StStuffState,
) {
    if st_stuff.st_updatefacewidget_priority < 8 {
        let plyr_attacker_id = g_game.player_mut(st_stuff.plyr).attacker;
        if let Some(attacker_id) = plyr_attacker_id.filter(|&a| {
            g_game.player_mut(st_stuff.plyr).damagecount != 0
                && Some(a) != g_game.player_mut(st_stuff.plyr).mo
        }) {
            st_stuff.st_updatefacewidget_priority = 7;
            let plyr_mo = p_mobj.mo(g_game.player_mut(st_stuff.plyr).mobj());
            let (plyr_mo_x, plyr_mo_y, plyr_mo_angle) = (plyr_mo.x, plyr_mo.y, plyr_mo.angle);
            if g_game.player_mut(st_stuff.plyr).health - st_stuff.st_oldhealth > ST_MUCHPAIN {
                st_stuff.st_facecount = ST_TURNCOUNT;
                st_stuff.st_faceindex = calc_pain_offset(g_game, st_stuff) + ST_OUCHOFFSET;
            } else {
                let plyr_attacker = p_mobj.mo(attacker_id);
                let (attacker_x, attacker_y) = (plyr_attacker.x, plyr_attacker.y);
                let badguyangle: Angle =
                    point_to_angle2(plyr_mo_x, plyr_mo_y, attacker_x, attacker_y);
                let (diffang, turn_right): (Angle, bool) = if badguyangle > plyr_mo_angle {
                    let diffang = badguyangle - plyr_mo_angle;
                    (diffang, diffang > ANG180)
                } else {
                    let diffang = plyr_mo_angle - badguyangle;
                    (diffang, diffang <= ANG180)
                };
                st_stuff.st_facecount = ST_TURNCOUNT;
                st_stuff.st_faceindex = calc_pain_offset(g_game, st_stuff);
                if diffang < ANG45 {
                    st_stuff.st_faceindex += ST_RAMPAGEOFFSET;
                } else if turn_right {
                    st_stuff.st_faceindex += ST_TURNOFFSET;
                } else {
                    st_stuff.st_faceindex += ST_TURNOFFSET + 1;
                }
            }
        }
    }
}

pub fn update_face_widget(
    g_game: &mut GGameState,
    p_mobj: &PMobjState,
    st_stuff: &mut StStuffState,
) {
    if st_stuff.st_updatefacewidget_priority < 10 && g_game.player_mut(st_stuff.plyr).health == 0 {
        st_stuff.st_updatefacewidget_priority = 9;
        st_stuff.st_faceindex = ST_DEADFACE;
        st_stuff.st_facecount = 1;
    }
    face_evil_grin(g_game, st_stuff);
    face_reacts_to_attacker(g_game, p_mobj, st_stuff);
    if st_stuff.st_updatefacewidget_priority < 7
        && g_game.player_mut(st_stuff.plyr).damagecount != 0
    {
        if g_game.player_mut(st_stuff.plyr).health - st_stuff.st_oldhealth > ST_MUCHPAIN {
            st_stuff.st_updatefacewidget_priority = 7;
            st_stuff.st_facecount = ST_TURNCOUNT;
            st_stuff.st_faceindex = calc_pain_offset(g_game, st_stuff) + ST_OUCHOFFSET;
        } else {
            st_stuff.st_updatefacewidget_priority = 6;
            st_stuff.st_facecount = ST_TURNCOUNT;
            st_stuff.st_faceindex = calc_pain_offset(g_game, st_stuff) + ST_RAMPAGEOFFSET;
        }
    }
    if st_stuff.st_updatefacewidget_priority < 6 {
        if g_game.player_mut(st_stuff.plyr).attackdown {
            match st_stuff.st_updatefacewidget_lastattackdown {
                None => st_stuff.st_updatefacewidget_lastattackdown = Some(ST_RAMPAGEDELAY),
                Some(tics) => {
                    st_stuff.st_updatefacewidget_lastattackdown = Some(tics - 1);
                    if tics - 1 == 0 {
                        st_stuff.st_updatefacewidget_priority = 5;
                        st_stuff.st_faceindex =
                            calc_pain_offset(g_game, st_stuff) + ST_RAMPAGEOFFSET;
                        st_stuff.st_facecount = 1;
                        st_stuff.st_updatefacewidget_lastattackdown = Some(1);
                    }
                }
            }
        } else {
            st_stuff.st_updatefacewidget_lastattackdown = None;
        }
    }
    if st_stuff.st_updatefacewidget_priority < 5
        && (g_game
            .player_mut(st_stuff.plyr)
            .cheats
            .contains(CheatFlags::GODMODE)
            || g_game.player_mut(st_stuff.plyr).powers[PowerType::Invulnerability as usize] != 0)
    {
        st_stuff.st_updatefacewidget_priority = 4;
        st_stuff.st_faceindex = ST_GODFACE;
        st_stuff.st_facecount = 1;
    }
    if st_stuff.st_facecount == 0 {
        st_stuff.st_faceindex = calc_pain_offset(g_game, st_stuff) + st_stuff.st_randomnumber % 3;
        st_stuff.st_facecount = ST_STRAIGHTFACECOUNT;
        st_stuff.st_updatefacewidget_priority = 0;
    }
    st_stuff.st_facecount -= 1;
}
pub fn update_widgets(g_game: &mut GGameState, p_mobj: &PMobjState, st_stuff: &mut StStuffState) {
    st_stuff.w_ready.data = g_game.player_mut(st_stuff.plyr).readyweapon as i32;
    for i in 0..6 {
        st_stuff.w_arms_owned[i.idx()] =
            i32::from(g_game.player_mut(st_stuff.plyr).weaponowned[(i + 1).idx()]);
    }
    for i in 0..3 {
        st_stuff.keyboxes[i.idx()] = if g_game.player_mut(st_stuff.plyr).cards[i.idx()] {
            i
        } else {
            -1
        };
        if g_game.player_mut(st_stuff.plyr).cards[(i + 3).idx()] {
            st_stuff.keyboxes[i.idx()] = i + 3;
        }
    }
    update_face_widget(g_game, p_mobj, st_stuff);
    st_stuff.st_notdeathmatch = g_game.deathmatch == 0;
    st_stuff.st_armson = st_stuff.st_statusbaron && g_game.deathmatch == 0;
    st_stuff.st_fragson = g_game.deathmatch != 0 && st_stuff.st_statusbaron;
    st_stuff.st_fragscount = 0;
    for i in 0..MAXPLAYERS {
        if i == g_game.consoleplayer.slot() {
            st_stuff.st_fragscount -= g_game.player_mut(st_stuff.plyr).frags[i];
        } else {
            st_stuff.st_fragscount += g_game.player_mut(st_stuff.plyr).frags[i];
        }
    }
    st_stuff.st_msgcounter -= 1;
    if st_stuff.st_msgcounter == 0 {
        st_stuff.st_chat = st_stuff.st_oldchat;
    }
}
pub fn st_ticker(state: &mut GameState) {
    state.ui.st_stuff.st_clock = state.ui.st_stuff.st_clock.wrapping_add(1);
    state.ui.st_stuff.st_randomnumber = m_random(&mut state.world.m_random);
    update_widgets(
        &mut state.game.g_game,
        &state.world.p_mobj,
        &mut state.ui.st_stuff,
    );
    state.ui.st_stuff.st_oldhealth = state.game.g_game.player_mut(state.ui.st_stuff.plyr).health;
}
pub fn do_palette_stuff(state: &mut GameState) {
    let mut cnt: i32 = state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .damagecount;
    if state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers[PowerType::Strength] != 0 {
        let bzc: i32 = 12
            - (state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers
                [PowerType::Strength as usize]
                >> 6);
        if bzc > cnt {
            cnt = bzc;
        }
    }
    let mut palette: i32 = if cnt != 0 {
        ((cnt + 7) >> 3).min(NUMREDPALS - 1) + STARTREDPALS
    } else if state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .bonuscount
        != 0
    {
        let palette = (state
            .game
            .g_game
            .player_mut(state.ui.st_stuff.plyr)
            .bonuscount
            + 7)
            >> 3;
        palette.min(NUMBONUSPALS - 1) + STARTBONUSPALS
    } else if state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers
        [PowerType::Ironfeet as usize]
        > 4 * 32
        || state.game.g_game.player_mut(state.ui.st_stuff.plyr).powers[PowerType::Ironfeet] & 8 != 0
    {
        RADIATIONPAL
    } else {
        0
    };
    if state.game.doomstat.gameversion == GameVersion::Chex
        && (STARTREDPALS..STARTREDPALS + NUMREDPALS).contains(&palette)
    {
        palette = RADIATIONPAL;
    }
    if palette != state.ui.st_stuff.st_palette {
        state.ui.st_stuff.st_palette = palette;
        let pal = lump_bytes(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            state.ui.st_stuff.lu_palette,
        );
        let offset = (palette * 768).idx();
        set_palette(&mut state.io.i_video, &pal[offset..offset + 768]);
    }
}
pub fn draw_widgets(state: &mut GameState, refresh: bool) {
    state.ui.st_stuff.st_armson =
        state.ui.st_stuff.st_statusbaron && state.game.g_game.deathmatch == 0;
    state.ui.st_stuff.st_fragson =
        state.game.g_game.deathmatch != 0 && state.ui.st_stuff.st_statusbaron;
    let statusbaron = state.ui.st_stuff.st_statusbaron;
    let ready_weapon_ammo = WEAPONINFO[state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .readyweapon]
        .ammo;
    let ready_ammo_num = if ready_weapon_ammo == AmmoType::Noammo {
        1994
    } else {
        state.game.g_game.player_mut(state.ui.st_stuff.plyr).ammo[ready_weapon_ammo]
    };
    let mut w_ready = state.ui.st_stuff.w_ready;
    stlib_update_num(state, &mut w_ready, ready_ammo_num, statusbaron);
    state.ui.st_stuff.w_ready = w_ready;
    for i in 0..4 {
        let ammo_num = state.game.g_game.player_mut(state.ui.st_stuff.plyr).ammo[i];
        let mut w_ammo = state.ui.st_stuff.w_ammo[i];
        stlib_update_num(state, &mut w_ammo, ammo_num, statusbaron);
        state.ui.st_stuff.w_ammo[i] = w_ammo;
        let maxammo_num = state.game.g_game.player_mut(state.ui.st_stuff.plyr).maxammo[i];
        let mut w_maxammo = state.ui.st_stuff.w_maxammo[i];
        stlib_update_num(state, &mut w_maxammo, maxammo_num, statusbaron);
        state.ui.st_stuff.w_maxammo[i] = w_maxammo;
    }
    let health_num = state.game.g_game.player_mut(state.ui.st_stuff.plyr).health;
    let mut w_health = state.ui.st_stuff.w_health;
    stlib_update_percent(
        state,
        &mut w_health,
        health_num,
        statusbaron,
        i32::from(refresh),
    );
    state.ui.st_stuff.w_health = w_health;
    let armor_num = state
        .game
        .g_game
        .player_mut(state.ui.st_stuff.plyr)
        .armorpoints;
    let mut w_armor = state.ui.st_stuff.w_armor;
    stlib_update_percent(
        state,
        &mut w_armor,
        armor_num,
        statusbaron,
        i32::from(refresh),
    );
    state.ui.st_stuff.w_armor = w_armor;
    let notdeathmatch = state.ui.st_stuff.st_notdeathmatch;
    let mut w_armsbg = state.ui.st_stuff.w_armsbg;
    stlib_update_bin_icon(state, &mut w_armsbg, notdeathmatch, statusbaron, refresh);
    state.ui.st_stuff.w_armsbg = w_armsbg;
    let armson = state.ui.st_stuff.st_armson;
    for i in 0..6 {
        let arms_owned = state.ui.st_stuff.w_arms_owned[i];
        let mut w_arms = state.ui.st_stuff.w_arms[i];
        stlib_update_mult_icon(state, &mut w_arms, arms_owned, armson, refresh);
        state.ui.st_stuff.w_arms[i] = w_arms;
    }
    let faceindex = state.ui.st_stuff.st_faceindex;
    let mut w_faces = state.ui.st_stuff.w_faces;
    stlib_update_mult_icon(state, &mut w_faces, faceindex, statusbaron, refresh);
    state.ui.st_stuff.w_faces = w_faces;
    for i in 0..3 {
        let keybox = state.ui.st_stuff.keyboxes[i];
        let mut w_keyboxes = state.ui.st_stuff.w_keyboxes[i];
        stlib_update_mult_icon(state, &mut w_keyboxes, keybox, statusbaron, refresh);
        state.ui.st_stuff.w_keyboxes[i] = w_keyboxes;
    }
    let fragscount = state.ui.st_stuff.st_fragscount;
    let fragson = state.ui.st_stuff.st_fragson;
    let mut w_frags = state.ui.st_stuff.w_frags;
    stlib_update_num(state, &mut w_frags, fragscount, fragson);
    state.ui.st_stuff.w_frags = w_frags;
}
pub fn do_refresh(state: &mut GameState) {
    state.ui.st_stuff.st_firsttime = false;
    refresh_background(state);
    draw_widgets(state, true);
}
pub fn diff_draw(state: &mut GameState) {
    draw_widgets(state, false);
}
pub fn st_drawer(state: &mut GameState, fullscreen: bool, refresh: bool) {
    state.ui.st_stuff.st_statusbaron = !fullscreen || state.ui.am_map.automapactive;
    state.ui.st_stuff.st_firsttime = state.ui.st_stuff.st_firsttime || refresh;
    do_palette_stuff(state);
    if state.ui.st_stuff.st_firsttime {
        do_refresh(state);
    } else {
        diff_draw(state);
    }
}
fn load_unload_graphics(state: &mut GameState, callback: LoadCallback) {
    for i in 0..10_usize {
        state.ui.st_stuff.tallnum[i] = callback(state, &format!("STTNUM{i}"));
        state.ui.st_stuff.shortnum[i] = callback(state, &format!("STYSNUM{i}"));
    }
    state.ui.st_stuff.tallpercent = callback(state, "STTPRCNT");
    for i in 0..NUMCARDS {
        state.ui.st_stuff.keys[i] = callback(state, &format!("STKEYS{i}"));
    }
    state.ui.st_stuff.armsbg = callback(state, "STARMS");
    for i in 0..6_usize {
        state.ui.st_stuff.arms[i][0] = callback(state, &format!("STGNUM{}", i + 2));
        state.ui.st_stuff.arms[i][1] = state.ui.st_stuff.shortnum[i + 2];
    }
    state.ui.st_stuff.faceback =
        callback(state, &format!("STFB{}", state.game.g_game.consoleplayer.0));
    state.ui.st_stuff.sbar = callback(state, "STBAR");
    let mut facenum = 0_usize;
    for i in 0..ST_NUMPAINFACES {
        for j in 0..ST_NUMSTRAIGHTFACES {
            state.ui.st_stuff.faces[facenum] = callback(state, &format!("STFST{i}{j}"));
            facenum += 1;
        }
        for name in [
            format!("STFTR{i}0"),
            format!("STFTL{i}0"),
            format!("STFOUCH{i}"),
            format!("STFEVL{i}"),
            format!("STFKILL{i}"),
        ] {
            state.ui.st_stuff.faces[facenum] = callback(state, &name);
            facenum += 1;
        }
    }
    state.ui.st_stuff.faces[facenum] = callback(state, "STFGOD0");
    facenum += 1;
    state.ui.st_stuff.faces[facenum] = callback(state, "STFDEAD0");
}
fn st_load_callback(state: &mut GameState, lumpname: &str) -> Option<LumpNum> {
    let lumpnum = get_num_for_name(&state.assets.w_wad, lumpname);
    lump_bytes(&*state.assets.fs, &mut state.assets.w_wad, lumpnum);
    Some(lumpnum)
}
pub fn load_graphics(state: &mut GameState) {
    load_unload_graphics(state, st_load_callback);
}
pub fn st_load_data(state: &mut GameState) {
    state.ui.st_stuff.lu_palette = get_num_for_name(&state.assets.w_wad, "PLAYPAL");
    load_graphics(state);
}
pub fn st_init_data(state: &mut GameState) {
    state.ui.st_stuff.st_firsttime = true;
    state.ui.st_stuff.plyr = state.game.g_game.consoleplayer;
    state.ui.st_stuff.st_clock = 0;
    state.ui.st_stuff.st_chatstate = StChatStateEnum::Start;
    state.ui.st_stuff.st_gamestate = StStateEnum::FirstPersonState;
    state.ui.st_stuff.st_statusbaron = true;
    state.ui.st_stuff.st_chat = false;
    state.ui.st_stuff.st_oldchat = state.ui.st_stuff.st_chat;
    state.ui.st_stuff.st_cursoron = false;
    state.ui.st_stuff.st_faceindex = 0;
    state.ui.st_stuff.st_palette = -1;
    state.ui.st_stuff.st_oldhealth = -1;
    for i in 0..NUMWEAPONS {
        state.ui.st_stuff.oldweaponsowned[i] = state
            .game
            .g_game
            .player_mut(state.ui.st_stuff.plyr)
            .weaponowned[i];
    }
    for i in 0..3 {
        state.ui.st_stuff.keyboxes[i] = -1;
    }
    stlib_init(
        &*state.assets.fs,
        &mut state.ui.st_lib,
        &mut state.assets.w_wad,
    );
}
/// Where the three key boxes go on the status bar.
const KEYBOX_POSITIONS: [(i32, i32); 3] = [
    (ST_KEY0X, ST_KEY0Y),
    (ST_KEY1X, ST_KEY1Y),
    (ST_KEY2X, ST_KEY2Y),
];
/// Position and width of the current-ammo number of each ammo type.
const AMMO_WIDGETS: [(i32, i32, i32); 4] = [
    (ST_AMMO0X, ST_AMMO0Y, ST_AMMO0WIDTH),
    (ST_AMMO1X, ST_AMMO1Y, ST_AMMO1WIDTH),
    (ST_AMMO2X, ST_AMMO2Y, ST_AMMO2WIDTH),
    (ST_AMMO3X, ST_AMMO3Y, ST_AMMO3WIDTH),
];
/// Position and width of the maximum-ammo number of each ammo type.
const MAXAMMO_WIDGETS: [(i32, i32, i32); 4] = [
    (ST_MAXAMMO0X, ST_MAXAMMO0Y, ST_MAXAMMO0WIDTH),
    (ST_MAXAMMO1X, ST_MAXAMMO1Y, ST_MAXAMMO1WIDTH),
    (ST_MAXAMMO2X, ST_MAXAMMO2Y, ST_MAXAMMO2WIDTH),
    (ST_MAXAMMO3X, ST_MAXAMMO3Y, ST_MAXAMMO3WIDTH),
];

pub fn create_widgets(g_game: &mut GGameState, st_stuff: &mut StStuffState) {
    stlib_init_num(
        &mut st_stuff.w_ready,
        ST_AMMOX,
        ST_AMMOY,
        StDigitSet::TallNum,
        ST_AMMOWIDTH,
    );
    st_stuff.w_ready.data = g_game.player_mut(st_stuff.plyr).readyweapon as i32;
    stlib_init_percent(
        &mut st_stuff.w_health,
        ST_HEALTHX,
        ST_HEALTHY,
        StDigitSet::TallNum,
        st_stuff.tallpercent,
    );
    stlib_init_bin_icon(
        &mut st_stuff.w_armsbg,
        ST_ARMSBGX,
        ST_ARMSBGY,
        st_stuff.armsbg,
    );
    for i in 0..6 {
        stlib_init_mult_icon(
            &mut st_stuff.w_arms[i.idx()],
            ST_ARMSX + i % 3 * ST_ARMSXSPACE,
            ST_ARMSY + i / 3 * ST_ARMSYSPACE,
            StDigitSet::Arms(i.idx()),
        );
    }
    stlib_init_num(
        &mut st_stuff.w_frags,
        ST_FRAGSX,
        ST_FRAGSY,
        StDigitSet::TallNum,
        ST_FRAGSWIDTH,
    );
    stlib_init_mult_icon(
        &mut st_stuff.w_faces,
        ST_FACESX,
        ST_FACESY,
        StDigitSet::Faces,
    );
    stlib_init_percent(
        &mut st_stuff.w_armor,
        ST_ARMORX,
        ST_ARMORY,
        StDigitSet::TallNum,
        st_stuff.tallpercent,
    );
    for (keybox, (x, y)) in st_stuff.w_keyboxes.iter_mut().zip(KEYBOX_POSITIONS) {
        stlib_init_mult_icon(keybox, x, y, StDigitSet::Keys);
    }
    for (widget, (x, y, width)) in st_stuff.w_ammo.iter_mut().zip(AMMO_WIDGETS) {
        stlib_init_num(widget, x, y, StDigitSet::ShortNum, width);
    }
    for (widget, (x, y, width)) in st_stuff.w_maxammo.iter_mut().zip(MAXAMMO_WIDGETS) {
        stlib_init_num(widget, x, y, StDigitSet::ShortNum, width);
    }
}
pub fn st_start(state: &mut GameState) {
    if !state.ui.st_stuff.st_stopped {
        st_stop(state);
    }
    st_init_data(state);
    create_widgets(&mut state.game.g_game, &mut state.ui.st_stuff);
    state.ui.st_stuff.st_stopped = false;
}
pub fn st_stop(state: &mut GameState) {
    if state.ui.st_stuff.st_stopped {
        return;
    }
    let pal = lump_bytes(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.st_stuff.lu_palette,
    );
    set_palette(&mut state.io.i_video, &pal[..768]);
    state.ui.st_stuff.st_stopped = true;
}
pub fn st_init(state: &mut GameState) {
    st_load_data(state);
    state.ui.st_stuff.st_backing_screen = vec![0u8; (ST_WIDTH * ST_HEIGHT) as usize];
}
