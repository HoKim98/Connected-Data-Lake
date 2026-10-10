use crate::d_event::EvType;
use crate::d_event::Event;
use crate::d_event::GameAction;
use crate::d_event::GameScreenState;
use crate::d_mode::GameMission;
use crate::d_mode::GameMode;
use crate::d_mode::GameVersion;
use crate::d_player::PlayerId;
use crate::doomdef::SCREENHEIGHT;
use crate::doomdef::SCREENWIDTH;
use crate::game_state::GameState;
use crate::hu_stuff::HU_FONTSIZE;
use crate::hu_stuff::HU_FONTSTART;
use crate::i_video::IVideoState;
use crate::index::ToIndex;
use crate::info::StateId;
use crate::patch::Patch;
use crate::v_video::Screen;
use crate::v_video::cache_patch_name;

use crate::p_mobj::MobjType;
use crate::p_mobj::StateNum;

use crate::r_defs::SpriteImage;
use crate::r_things::FF_FRAMEMASK;
use crate::s_sound::SoundOrigin;
use crate::s_sound::change_music;
use crate::s_sound::s_start_sound;
use crate::s_sound::start_music;
use crate::sounds::MusicName;
use crate::sounds::SfxName;

use crate::consts::f_finale::{INITIAL_CASTORDER, INITIAL_TEXTSCREENS};
pub use crate::consts::f_finale::{TEXTSPEED, TEXTWAIT};
use crate::v_video::cache_loaded_patch;
use crate::v_video::cache_patch_num;
use crate::v_video::draw_patch;
use crate::v_video::draw_patch_flipped;
use crate::v_video::mark_rect;
use crate::w_wad::lump_bytes_name;

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum FinaleStage {
    Text,
    ArtScreen,
    Cast,
}
#[derive(Copy, Clone)]
pub struct TextScreen {
    pub mission: GameMission,
    pub episode: i32,
    pub level: i32,
    pub background: &'static str,
    pub text: &'static str,
}
#[derive(Copy, Clone)]
pub struct CastInfo {
    pub name: Option<&'static str>,
    pub kind: MobjType,
}

pub struct FFinaleState {
    finalestage: FinaleStage,
    pub(crate) finalecount: u32,
    textscreens: [TextScreen; 22],
    finaletext: &'static str,
    finaleflat: &'static str,
    pub(crate) castorder: [CastInfo; 18],
    pub(crate) castnum: i32,
    pub(crate) casttics: i32,
    pub(crate) caststate: Option<StateId>,
    pub(crate) castdeath: bool,
    pub(crate) castframes: i32,
    pub(crate) castonmelee: i32,
    pub(crate) castattacking: bool,
    laststage: i32,
}

impl FFinaleState {
    /// The state the cast member on stage is in (set when the cast call
    /// starts).
    fn caststate(&self) -> StateId {
        self.caststate.expect("no cast member on stage")
    }
}

impl Default for FFinaleState {
    fn default() -> Self {
        Self {
            finalestage: FinaleStage::Text,
            finalecount: 0,
            textscreens: INITIAL_TEXTSCREENS,
            finaletext: "",
            finaleflat: "",
            castorder: INITIAL_CASTORDER,
            castnum: 0,
            casttics: 0,
            caststate: None,
            castdeath: false,
            castframes: 0,
            castonmelee: 0,
            castattacking: false,
            laststage: 0,
        }
    }
}

pub fn f_start_finale(state: &mut GameState) {
    state.game.g_game.gameaction = GameAction::Nothing;
    state.game.g_game.gamestate = GameScreenState::Finale;
    state.game.g_game.viewactive = false;
    state.ui.am_map.automapactive = false;
    if state.game.doomstat.gamemission.base() == GameMission::Doom {
        change_music(state, MusicName::Victor as i32, true);
    } else {
        change_music(state, MusicName::ReadM as i32, true);
    }
    let gamemission =
        if state.game.doomstat.gamemission == GameMission::PackChex {
            GameMission::Doom
        } else if state.game.doomstat.gamemission == GameMission::PackHacx {
            GameMission::Doom2
        } else {
            state.game.doomstat.gamemission
        };
    for screen in &mut state.ui.f_finale.textscreens {
        if state.game.doomstat.gameversion == GameVersion::Chex
            && screen.mission == GameMission::Doom
        {
            screen.level = 5;
        }
        if gamemission == screen.mission
            && (gamemission != GameMission::Doom
                || state.game.g_game.gameepisode == screen.episode)
            && state.game.g_game.gamemap == screen.level
        {
            state.ui.f_finale.finaletext = screen.text;
            state.ui.f_finale.finaleflat = screen.background;
        }
    }
    state.ui.f_finale.finalestage = FinaleStage::Text;
    state.ui.f_finale.finalecount = 0;
}
pub fn f_responder(state: &mut GameState, event: &Event) -> bool {
    if state.ui.f_finale.finalestage == FinaleStage::Cast {
        return cast_responder(state, event);
    }
    false
}
pub fn f_ticker(state: &mut GameState) {
    if state.game.doomstat.gamemode == GameMode::Commercial
        && state.ui.f_finale.finalecount > 50
    {
        let anyone_pressing = PlayerId::all()
            .any(|p| state.game.g_game.players[p].cmd.buttons != 0);
        if anyone_pressing {
            if state.game.g_game.gamemap == 30 {
                start_cast(state);
            } else {
                state.game.g_game.gameaction = GameAction::WorldDone;
            }
        }
    }
    state.ui.f_finale.finalecount =
        state.ui.f_finale.finalecount.wrapping_add(1);
    if state.ui.f_finale.finalestage == FinaleStage::Cast {
        cast_ticker(state);
        return;
    }
    if state.game.doomstat.gamemode == GameMode::Commercial {
        return;
    }
    if state.ui.f_finale.finalestage == FinaleStage::Text
        && state.ui.f_finale.finalecount as usize
            > state
                .ui
                .f_finale
                .finaletext
                .len()
                .wrapping_mul(TEXTSPEED as usize)
                .wrapping_add(TEXTWAIT)
    {
        state.ui.f_finale.finalecount = 0;
        state.ui.f_finale.finalestage = FinaleStage::ArtScreen;
        state.game.d_main.wipegamestate = GameScreenState::Wipped;
        if state.game.g_game.gameepisode == 3 {
            start_music(state, MusicName::Bunny as i32);
        }
    }
}
pub fn text_write(state: &mut GameState) {
    let flat = lump_bytes_name(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.f_finale.finaleflat,
    );
    let video = &mut state.io.i_video.i_video_buffer;
    for y in 0..SCREENHEIGHT as usize {
        let row = &flat[(y & 63) << 6..][..64];
        let line =
            &mut video[y * SCREENWIDTH as usize..][..SCREENWIDTH as usize];
        for chunk in line.chunks_mut(64) {
            chunk.copy_from_slice(&row[..chunk.len()]);
        }
    }
    let dest_screen = Screen::Video;
    mark_rect(
        &mut state.io.v_video,
        dest_screen,
        0,
        0,
        SCREENWIDTH,
        SCREENHEIGHT,
    );
    let mut cx: i32 = 10;
    let mut cy: i32 = 10;
    let mut chars = state.ui.f_finale.finaletext.bytes();
    let count: i32 =
        ((state.ui.f_finale.finalecount as i32 - 10) / TEXTSPEED).max(0);
    for _ in 0..count {
        let mut c: i32 = match chars.next() {
            Some(b) => i32::from(b),
            None => break,
        };
        if c == '\n' as i32 {
            cx = 10;
            cy += 11;
        } else {
            c = i32::from((c.cast_unsigned() as u8).to_ascii_uppercase())
                - HU_FONTSTART;
            if (0..=HU_FONTSIZE).contains(&c) {
                let font_patch = cache_loaded_patch(
                    &*state.assets.fs,
                    &mut state.assets.w_wad,
                    state.ui.hu_stuff.hu_font[c.idx()],
                );
                let w: i32 = font_patch.width();
                if cx + w > SCREENWIDTH {
                    break;
                }
                let dest_screen = Screen::Video;
                draw_patch(state, dest_screen, cx, cy, &font_patch);
                cx += w;
            } else {
                cx += 4;
            }
        }
    }
}
pub fn start_cast(state: &mut GameState) {
    state.game.d_main.wipegamestate = GameScreenState::Wipped;
    state.ui.f_finale.castnum = 0;
    let cast_type =
        state.ui.f_finale.castorder[state.ui.f_finale.castnum.idx()].kind;
    state.ui.f_finale.caststate = Some(StateId(
        state.assets.info.mobjinfo[cast_type as usize].seestate as u32,
    ));
    state.ui.f_finale.casttics = state
        .assets
        .info
        .state_mut(state.ui.f_finale.caststate())
        .tics;
    state.ui.f_finale.castdeath = false;
    state.ui.f_finale.finalestage = FinaleStage::Cast;
    state.ui.f_finale.castframes = 0;
    state.ui.f_finale.castonmelee = 0;
    state.ui.f_finale.castattacking = false;
    change_music(state, MusicName::Evil as i32, true);
}
/// The sound that starts when the cast member's animation enters `state` (none
/// for most states).
fn cast_attack_sound(state: StateNum) -> SfxName {
    match state {
        StateNum::PlayAtk1 => SfxName::Dshtgn,
        StateNum::PossAtk2 => SfxName::Pistol,
        StateNum::SposAtk2
        | StateNum::CposAtk2
        | StateNum::CposAtk3
        | StateNum::CposAtk4
        | StateNum::SpidAtk2
        | StateNum::SpidAtk3 => SfxName::Shotgn,
        StateNum::VileAtk2 => SfxName::Vilatk,
        StateNum::SkelFist2 => SfxName::Skeswg,
        StateNum::SkelFist4 => SfxName::Skepch,
        StateNum::SkelMiss2 => SfxName::Skeatk,
        StateNum::FattAtk8
        | StateNum::FattAtk5
        | StateNum::FattAtk2
        | StateNum::BossAtk2
        | StateNum::Bos2Atk2
        | StateNum::HeadAtk2 => SfxName::Firsht,
        StateNum::TrooAtk3 => SfxName::Claw,
        StateNum::SargAtk2 => SfxName::Sgtatk,
        StateNum::SkullAtk2 | StateNum::PainAtk3 => SfxName::Sklatk,
        StateNum::BspiAtk2 => SfxName::Plasma,
        StateNum::CyberAtk2 | StateNum::CyberAtk4 | StateNum::CyberAtk6 => {
            SfxName::Rlaunc
        }
        _ => SfxName::SfxNone,
    }
}

pub fn cast_ticker(state: &mut GameState) {
    state.ui.f_finale.casttics -= 1;
    if state.ui.f_finale.casttics > 0 {
        return;
    }
    let mut stop_attack = false;
    let cur_caststate =
        state.assets.info.state_mut(state.ui.f_finale.caststate());
    if cur_caststate.tics == -1
        || cur_caststate.nextstate as u32
            == (StateNum::Null as i32).cast_unsigned()
    {
        state.ui.f_finale.castnum += 1;
        state.ui.f_finale.castdeath = false;
        if state.ui.f_finale.castorder[state.ui.f_finale.castnum.idx()]
            .name
            .is_none()
        {
            state.ui.f_finale.castnum = 0;
        }
        if state.assets.info.mobjinfo[state.ui.f_finale.castorder
            [state.ui.f_finale.castnum.idx()]
        .kind as usize]
            .seesound
            != SfxName::SfxNone
        {
            s_start_sound(
                state,
                SoundOrigin::None,
                state.assets.info.mobjinfo[state.ui.f_finale.castorder
                    [state.ui.f_finale.castnum.idx()]
                .kind as usize]
                    .seesound,
            );
        }
        let cast_type =
            state.ui.f_finale.castorder[state.ui.f_finale.castnum.idx()].kind;
        state.ui.f_finale.caststate = Some(StateId(
            state.assets.info.mobjinfo[cast_type as usize].seestate as u32,
        ));
        state.ui.f_finale.castframes = 0;
    } else if state.ui.f_finale.caststate
        == Some(StateId(StateNum::PlayAtk1 as u32))
    {
        // The player's attack frame ends the attack at once.
        stop_attack = true;
    } else {
        let st = cur_caststate.nextstate as i32;
        state.ui.f_finale.caststate = Some(StateId(st.cast_unsigned()));
        state.ui.f_finale.castframes += 1;
        let sfx = cast_attack_sound(cur_caststate.nextstate);
        if sfx != SfxName::SfxNone {
            s_start_sound(state, SoundOrigin::None, sfx);
        }
    }
    if !stop_attack {
        let cast_type =
            state.ui.f_finale.castorder[state.ui.f_finale.castnum.idx()].kind;
        let cast_info = state.assets.info.mobjinfo[cast_type as usize];
        if state.ui.f_finale.castframes == 12 {
            state.ui.f_finale.castattacking = true;
            if state.ui.f_finale.castonmelee != 0 {
                state.ui.f_finale.caststate =
                    Some(StateId(cast_info.meleestate as u32));
            } else {
                state.ui.f_finale.caststate =
                    Some(StateId(cast_info.missilestate as u32));
            }
            state.ui.f_finale.castonmelee ^= 1;
            if state.ui.f_finale.caststate
                == Some(StateId(StateNum::Null as u32))
            {
                if state.ui.f_finale.castonmelee != 0 {
                    state.ui.f_finale.caststate =
                        Some(StateId(cast_info.meleestate as u32));
                } else {
                    state.ui.f_finale.caststate =
                        Some(StateId(cast_info.missilestate as u32));
                }
            }
        }
        stop_attack = state.ui.f_finale.castattacking
            && (state.ui.f_finale.castframes == 24
                || state.ui.f_finale.caststate
                    == Some(StateId(cast_info.seestate as u32)));
    }
    if stop_attack {
        state.ui.f_finale.castattacking = false;
        state.ui.f_finale.castframes = 0;
        let cast_type =
            state.ui.f_finale.castorder[state.ui.f_finale.castnum.idx()].kind;
        state.ui.f_finale.caststate = Some(StateId(
            state.assets.info.mobjinfo[cast_type as usize].seestate as u32,
        ));
    }
    state.ui.f_finale.casttics = state
        .assets
        .info
        .state_mut(state.ui.f_finale.caststate())
        .tics;
    if state.ui.f_finale.casttics == -1 {
        state.ui.f_finale.casttics = 15;
    }
}
pub fn cast_responder(state: &mut GameState, ev: &Event) -> bool {
    if ev.kind != EvType::Keydown {
        return false;
    }
    if state.ui.f_finale.castdeath {
        return true;
    }
    state.ui.f_finale.castdeath = true;
    let cast_type =
        state.ui.f_finale.castorder[state.ui.f_finale.castnum.idx()].kind;
    state.ui.f_finale.caststate = Some(StateId(
        state.assets.info.mobjinfo[cast_type as usize].deathstate as u32,
    ));
    state.ui.f_finale.casttics = state
        .assets
        .info
        .state_mut(state.ui.f_finale.caststate())
        .tics;
    state.ui.f_finale.castframes = 0;
    state.ui.f_finale.castattacking = false;
    if state.assets.info.mobjinfo[state.ui.f_finale.castorder
        [state.ui.f_finale.castnum.idx()]
    .kind as usize]
        .deathsound
        != SfxName::SfxNone
    {
        s_start_sound(
            state,
            SoundOrigin::None,
            state.assets.info.mobjinfo[state.ui.f_finale.castorder
                [state.ui.f_finale.castnum.idx()]
            .kind as usize]
                .deathsound,
        );
    }
    true
}
pub fn cast_print(state: &mut GameState, text: &str) {
    let mut width: i32 = 0;
    for b in text.bytes() {
        let c: i32 = i32::from(b.to_ascii_uppercase()) - HU_FONTSTART;
        if (0..=HU_FONTSIZE).contains(&c) {
            let w: i32 = cache_loaded_patch(
                &*state.assets.fs,
                &mut state.assets.w_wad,
                state.ui.hu_stuff.hu_font[c.idx()],
            )
            .width();
            width += w;
        } else {
            width += 4;
        }
    }
    let mut cx: i32 = 160 - width / 2;
    for b in text.bytes() {
        let c: i32 = i32::from(b.to_ascii_uppercase()) - HU_FONTSTART;
        if (0..=HU_FONTSIZE).contains(&c) {
            let font_patch = cache_loaded_patch(
                &*state.assets.fs,
                &mut state.assets.w_wad,
                state.ui.hu_stuff.hu_font[c.idx()],
            );
            let w: i32 = font_patch.width();
            let dest_screen = Screen::Video;
            draw_patch(state, dest_screen, cx, 180, &font_patch);
            cx += w;
        } else {
            cx += 4;
        }
    }
}
pub fn cast_drawer(state: &mut GameState) {
    let __wcache865_4 = cache_patch_name(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        "BOSSBACK",
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, 0, 0, &__wcache865_4);
    let cast_name = state.ui.f_finale.castorder
        [state.ui.f_finale.castnum.idx()]
    .name
    .expect("the cast list is terminated only after its last entry");
    cast_print(state, cast_name);
    let cur_caststate =
        state.assets.info.state_mut(state.ui.f_finale.caststate());
    let sprframe = &state.render.r_things.sprites
        [cur_caststate.sprite as usize]
        .spriteframes[(cur_caststate.frame & FF_FRAMEMASK).idx()];
    let SpriteImage { lump, flip } = sprframe.image(0);
    let patch: Patch = cache_patch_num(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        lump.lump_num(state.render.r_data.firstspritelump),
    );
    let dest_screen = Screen::Video;
    if flip {
        draw_patch_flipped(state, dest_screen, 160, 170, &patch);
    } else {
        draw_patch(state, dest_screen, 160, 170, &patch);
    }
}
fn draw_patch_col(state: &mut IVideoState, x: i32, patch: &Patch, col: i32) {
    for post in patch.posts(col) {
        let mut dest = post.topdelta * SCREENWIDTH as usize + x.idx();
        for &pixel in post.pixels {
            state.i_video_buffer[dest] = pixel;
            dest += SCREENWIDTH as usize;
        }
    }
}
pub fn bunny_scroll(state: &mut GameState) {
    let p1: Patch =
        cache_patch_name(&*state.assets.fs, &mut state.assets.w_wad, "PFUB2");
    let p2: Patch =
        cache_patch_name(&*state.assets.fs, &mut state.assets.w_wad, "PFUB1");
    let dest_screen = Screen::Video;
    mark_rect(
        &mut state.io.v_video,
        dest_screen,
        0,
        0,
        SCREENWIDTH,
        SCREENHEIGHT,
    );
    let mut scrolled: i32 =
        320 - (state.ui.f_finale.finalecount as i32 - 230) / 2;
    scrolled = scrolled.clamp(0, 320);
    for x in 0..SCREENWIDTH {
        if x + scrolled < 320 {
            draw_patch_col(&mut state.io.i_video, x, &p1, x + scrolled);
        } else {
            draw_patch_col(&mut state.io.i_video, x, &p2, x + scrolled - 320);
        }
    }
    if state.ui.f_finale.finalecount < 1130 {
        return;
    }
    if state.ui.f_finale.finalecount < 1180 {
        let __wcache963_3 = cache_patch_name(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            "END0",
        );
        let dest_screen = Screen::Video;
        draw_patch(
            state,
            dest_screen,
            (SCREENWIDTH - 13 * 8) / 2,
            (SCREENHEIGHT - 8 * 8) / 2,
            &__wcache963_3,
        );
        state.ui.f_finale.laststage = 0;
        return;
    }
    let mut stage: i32 = state
        .ui
        .f_finale
        .finalecount
        .wrapping_sub(1180)
        .wrapping_div(5) as i32;
    if stage > 6 {
        stage = 6;
    }
    if stage > state.ui.f_finale.laststage {
        s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        state.ui.f_finale.laststage = stage;
    }
    let name = format!("END{stage}");
    let __wcache990_2 =
        cache_patch_name(&*state.assets.fs, &mut state.assets.w_wad, &name);
    let dest_screen = Screen::Video;
    draw_patch(
        state,
        dest_screen,
        (SCREENWIDTH - 13 * 8) / 2,
        (SCREENHEIGHT - 8 * 8) / 2,
        &__wcache990_2,
    );
}
fn art_screen_drawer(state: &mut GameState) {
    if state.game.g_game.gameepisode == 3 {
        bunny_scroll(state);
    } else {
        let lumpname: &str = match state.game.g_game.gameepisode {
            1 => {
                if state.game.doomstat.gamemode == GameMode::Retail {
                    "CREDIT"
                } else {
                    "HELP2"
                }
            }
            2 => "VICTORY2",
            4 => "ENDPIC",
            _ => return,
        };
        let __wcache1026_1 = cache_patch_name(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            lumpname,
        );
        let dest_screen = Screen::Video;
        draw_patch(state, dest_screen, 0, 0, &__wcache1026_1);
    }
}
pub fn f_drawer(state: &mut GameState) {
    match state.ui.f_finale.finalestage {
        FinaleStage::Cast => {
            cast_drawer(state);
        }
        FinaleStage::Text => {
            text_write(state);
        }
        FinaleStage::ArtScreen => {
            art_screen_drawer(state);
        }
    }
}
