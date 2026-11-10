use alloc::string::ToString;
use alloc::vec::Vec;

use crate::console::doom_print;
pub use crate::consts::wi_stuff::{
    DM_KILLERSX, DM_KILLERSY, DM_MATRIXX, DM_MATRIXY, DM_SPACINGX, DM_TOTALSX,
    DM_VICTIMSX, DM_VICTIMSY, NG_SPACINGX, NG_STATSY, NUMMAPS,
    SHOWNEXTLOCDELAY, SP_STATSX, SP_STATSY, SP_TIMEX, SP_TIMEY, WI_SPACINGY,
    WI_TITLEY,
};
use crate::d_mode::GameMode;
use crate::d_ticcmd::{BT_ATTACK, BT_USE};
use crate::doomdef::MAXPLAYERS;
use crate::doomdef::SCREENHEIGHT;
use crate::doomdef::SCREENWIDTH;
use crate::doomdef::TICRATE;
use crate::g_game::GGameState;
use crate::g_game::world_done;
use crate::game_state::GameState;
use crate::index::ToIndex;
use crate::m_random::m_random;
use crate::s_sound::SoundOrigin;
use crate::s_sound::change_music;
use crate::s_sound::s_start_sound;
use crate::sounds::MusicName;
use crate::sounds::SfxName;
use crate::st_stuff::LoadCallback;
use crate::v_video::Screen;
use crate::v_video::cache_loaded_patch;
use crate::v_video::draw_patch;
use crate::w_wad::LumpNum;
use crate::w_wad::{
    check_num_for_name, get_num_for_name, lump_bytes, release_lump_name,
};

pub struct WiStuffState {
    pub epsd0animinfo: [Anim; 10],
    pub epsd1animinfo: [Anim; 9],
    pub epsd2animinfo: [Anim; 6],
    pub numanims: [i32; 4],
    pub accel_stage: bool,
    pub me: usize,
    pub state: StateEnum,
    pub cnt: i32,
    pub bcnt: i32,
    pub firstrefresh: bool,
    pub cnt_kills: [i32; MAXPLAYERS],
    pub cnt_items: [i32; MAXPLAYERS],
    pub cnt_secret: [i32; MAXPLAYERS],
    pub cnt_time: i32,
    pub cnt_par: i32,
    pub cnt_pause: i32,
    pub numcmaps: i32,
    pub yah: [Option<LumpNum>; 3],
    pub splat: [Option<LumpNum>; 2],
    pub percent: Option<LumpNum>,
    pub colon: Option<LumpNum>,
    pub num: [Option<LumpNum>; 10],
    pub wiminus: Option<LumpNum>,
    pub finished: Option<LumpNum>,
    pub entering: Option<LumpNum>,
    pub sp_secret: Option<LumpNum>,
    pub kills: Option<LumpNum>,
    pub secret: Option<LumpNum>,
    pub items: Option<LumpNum>,
    pub frags: Option<LumpNum>,
    pub timepatch: Option<LumpNum>,
    pub par: Option<LumpNum>,
    pub sucks: Option<LumpNum>,
    pub killers: Option<LumpNum>,
    pub victims: Option<LumpNum>,
    pub total: Option<LumpNum>,
    pub star: Option<LumpNum>,
    pub bstar: Option<LumpNum>,
    pub p: [Option<LumpNum>; MAXPLAYERS],
    pub bp: [Option<LumpNum>; MAXPLAYERS],
    pub lnames: Vec<Option<LumpNum>>,
    pub background: Option<LumpNum>,
    pub snl_pointeron: bool,
    pub dm_state: i32,
    pub dm_frags: [[i32; MAXPLAYERS]; MAXPLAYERS],
    pub dm_totals: [i32; MAXPLAYERS],
    pub cnt_frags: [i32; MAXPLAYERS],
    pub dofrags: bool,
    pub ng_state: i32,
    pub sp_state: i32,
}

impl Default for WiStuffState {
    #[expect(
        clippy::too_many_lines,
        reason = "the body is the intermission animation tables, one literal per animation"
    )]
    fn default() -> Self {
        Self {
            epsd0animinfo: [
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 224, y: 104 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 184, y: 160 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 112, y: 136 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 72, y: 112 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 88, y: 96 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 64, y: 48 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 192, y: 40 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 136, y: 16 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 80, y: 16 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 64, y: 24 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
            ],
            epsd1animinfo: [
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 1,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 2,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 3,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 4,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 5,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 6,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 7,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 192, y: 144 },
                    data1: 8,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Level,
                    period: 35 / 3,
                    nanims: 1,
                    loc: Point { x: 128, y: 136 },
                    data1: 8,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
            ],
            epsd2animinfo: [
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 104, y: 168 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 40, y: 136 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 160, y: 96 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 104, y: 80 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 3,
                    nanims: 3,
                    loc: Point { x: 120, y: 32 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
                Anim {
                    kind: AnimEnum::Always,
                    period: 35 / 4,
                    nanims: 3,
                    loc: Point { x: 40, y: 0 },
                    data1: 0,
                    data2: 0,
                    p: [None; 3],
                    nexttic: 0,
                    lastdrawn: 0,
                    ctr: 0,
                    state: 0,
                },
            ],
            numanims: [0; 4],
            accel_stage: false,
            me: 0,
            state: StateEnum::StatCount,
            cnt: 0,
            bcnt: 0,
            firstrefresh: false,
            cnt_kills: [0; MAXPLAYERS],
            cnt_items: [0; MAXPLAYERS],
            cnt_secret: [0; MAXPLAYERS],
            cnt_time: 0,
            cnt_par: 0,
            cnt_pause: 0,
            numcmaps: 0,
            yah: [None; 3],
            splat: [None; 2],
            percent: None,
            colon: None,
            num: [None; 10],
            wiminus: None,
            finished: None,
            entering: None,
            sp_secret: None,
            kills: None,
            secret: None,
            items: None,
            frags: None,
            timepatch: None,
            par: None,
            sucks: None,
            killers: None,
            victims: None,
            total: None,
            star: None,
            bstar: None,
            p: [None; MAXPLAYERS],
            bp: [None; MAXPLAYERS],
            lnames: Vec::new(),
            background: None,
            snl_pointeron: false,
            dm_state: 0,
            dm_frags: [[0; MAXPLAYERS]; MAXPLAYERS],
            dm_totals: [0; MAXPLAYERS],
            cnt_frags: [0; MAXPLAYERS],
            dofrags: false,
            ng_state: 0,
            sp_state: 0,
        }
    }
}

impl WiStuffState {
    pub fn anims(&mut self) -> [&mut [Anim]; 4] {
        [
            &mut self.epsd0animinfo,
            &mut self.epsd1animinfo,
            &mut self.epsd2animinfo,
            &mut [],
        ]
    }
}

#[derive(Copy, Clone)]
pub struct WbPlayerStruct {
    pub intercept: bool,
    pub skills: i32,
    pub sitems: i32,
    pub ssecret: i32,
    pub stime: i32,
    pub frags: [i32; MAXPLAYERS],
    pub score: i32,
}
#[derive(Copy, Clone)]
pub struct WbStartStruct {
    pub epsd: i32,
    pub didsecret: bool,
    pub last: i32,
    pub next: i32,
    pub maxkills: i32,
    pub maxitems: i32,
    pub maxsecret: i32,
    pub maxfrags: i32,
    pub partime: i32,
    pub pnum: usize,
    pub plyr: [WbPlayerStruct; MAXPLAYERS],
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum StateEnum {
    NoState,
    StatCount,
    ShowNextLoc,
}
#[derive(Copy, Clone)]
pub struct Anim {
    pub kind: AnimEnum,
    pub period: i32,
    pub nanims: i32,
    pub loc: Point,
    pub data1: i32,
    pub data2: i32,
    pub p: [Option<LumpNum>; 3],
    pub nexttic: i32,
    pub lastdrawn: i32,
    pub ctr: i32,
    pub state: i32,
}
#[derive(Copy, Clone)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum AnimEnum {
    Always,
    Random,
    Level,
}
static LNODES: [[Point; 9]; 4] = [
    [
        Point { x: 185, y: 164 },
        Point { x: 148, y: 143 },
        Point { x: 69, y: 122 },
        Point { x: 209, y: 102 },
        Point { x: 116, y: 89 },
        Point { x: 166, y: 55 },
        Point { x: 71, y: 56 },
        Point { x: 135, y: 29 },
        Point { x: 71, y: 24 },
    ],
    [
        Point { x: 254, y: 25 },
        Point { x: 97, y: 50 },
        Point { x: 188, y: 64 },
        Point { x: 128, y: 78 },
        Point { x: 214, y: 92 },
        Point { x: 133, y: 130 },
        Point { x: 208, y: 136 },
        Point { x: 148, y: 140 },
        Point { x: 235, y: 158 },
    ],
    [
        Point { x: 156, y: 168 },
        Point { x: 48, y: 154 },
        Point { x: 174, y: 95 },
        Point { x: 265, y: 75 },
        Point { x: 130, y: 48 },
        Point { x: 279, y: 23 },
        Point { x: 198, y: 48 },
        Point { x: 140, y: 25 },
        Point { x: 281, y: 136 },
    ],
    [Point { x: 0, y: 0 }; 9],
];
pub fn slam_background(state: &mut GameState) {
    let patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.background,
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, 0, 0, &patch);
}
pub fn draw_lf(state: &mut GameState) {
    let mut y: i32 = WI_TITLEY;
    if state.game.doomstat.gamemode != GameMode::Commercial
        || state.wbs().last < state.ui.wi_stuff.numcmaps
    {
        let index = state.wbs().last.idx();
        let last_lump = state.ui.wi_stuff.lnames[index];
        let last_patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            last_lump,
        );
        let dest_screen = Screen::Video;
        draw_patch(
            state,
            dest_screen,
            (SCREENWIDTH - last_patch.width()) / 2,
            y,
            &last_patch,
        );
        y += 5 * last_patch.height() / 4;
        let finished_patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            state.ui.wi_stuff.finished,
        );
        let dest_screen = Screen::Video;
        draw_patch(
            state,
            dest_screen,
            (SCREENWIDTH - finished_patch.width()) / 2,
            y,
            &finished_patch,
        );
    }
}
pub fn draw_el(state: &mut GameState) {
    let mut y: i32 = WI_TITLEY;
    let entering_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.entering,
    );
    let dest_screen = Screen::Video;
    draw_patch(
        state,
        dest_screen,
        (SCREENWIDTH - entering_patch.width()) / 2,
        y,
        &entering_patch,
    );
    let index = state.wbs().next.idx();
    let next_lump = state.ui.wi_stuff.lnames[index];
    let next_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        next_lump,
    );
    y += 5 * next_patch.height() / 4;
    let dest_screen = Screen::Video;
    draw_patch(
        state,
        dest_screen,
        (SCREENWIDTH - next_patch.width()) / 2,
        y,
        &next_patch,
    );
}
pub fn draw_on_lnode(state: &mut GameState, n: i32, c: &[Option<LumpNum>]) {
    let mut fits: bool = false;
    let mut i: i32 = 0;
    loop {
        let patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            c[i.idx()],
        );
        let left: i32 =
            LNODES[state.wbs().epsd.idx()][n.idx()].x - patch.leftoffset();
        let top: i32 =
            LNODES[state.wbs().epsd.idx()][n.idx()].y - patch.topoffset();
        let right: i32 = left + patch.width();
        let bottom: i32 = top + patch.height();
        if left >= 0 && right < SCREENWIDTH && top >= 0 && bottom < SCREENHEIGHT
        {
            fits = true;
        } else {
            i += 1;
        }
        if !(!fits && i != 2 && c[i.idx()].is_some()) {
            break;
        }
    }
    if fits && i < 2 {
        let patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            c[i.idx()],
        );
        let index = state.wbs().epsd.idx();
        let dest_screen = Screen::Video;
        draw_patch(
            state,
            dest_screen,
            LNODES[index][n.idx()].x,
            LNODES[index][n.idx()].y,
            &patch,
        );
    } else {
        doom_print!(
            state.io.platform,
            "Could not place patch on level {}",
            n + 1
        );
    }
}
pub fn init_animated_back(state: &mut GameState) {
    if state.game.doomstat.gamemode == GameMode::Commercial {
        return;
    }
    if state.wbs().epsd > 2 {
        return;
    }
    for i in 0..state.ui.wi_stuff.numanims[state.wbs().epsd.idx()] {
        let index = state.wbs().epsd.idx();
        let mut a = state.ui.wi_stuff.anims()[index][i.idx()];
        a.ctr = -1;
        if a.kind == AnimEnum::Always {
            a.nexttic = state.ui.wi_stuff.bcnt
                + 1
                + m_random(&mut state.world.m_random) % a.period;
        } else if a.kind == AnimEnum::Random {
            a.nexttic = state.ui.wi_stuff.bcnt
                + 1
                + a.data2
                + m_random(&mut state.world.m_random) % a.data1;
        } else if a.kind == AnimEnum::Level {
            a.nexttic = state.ui.wi_stuff.bcnt + 1;
        }
        state.ui.wi_stuff.anims()[index][i.idx()] = a;
    }
}
pub fn update_animated_back(state: &mut GameState) {
    if state.game.doomstat.gamemode == GameMode::Commercial {
        return;
    }
    if state.wbs().epsd > 2 {
        return;
    }
    for i in 0..state.ui.wi_stuff.numanims[state.wbs().epsd.idx()] {
        let index = state.wbs().epsd.idx();
        let mut a = state.ui.wi_stuff.anims()[index][i.idx()];
        if state.ui.wi_stuff.bcnt == a.nexttic {
            match a.kind as u32 {
                0 => {
                    a.ctr += 1;
                    if a.ctr >= a.nanims {
                        a.ctr = 0;
                    }
                    a.nexttic = state.ui.wi_stuff.bcnt + a.period;
                }
                1 => {
                    a.ctr += 1;
                    if a.ctr == a.nanims {
                        a.ctr = -1;
                        a.nexttic = state.ui.wi_stuff.bcnt
                            + a.data2
                            + m_random(&mut state.world.m_random) % a.data1;
                    } else {
                        a.nexttic = state.ui.wi_stuff.bcnt + a.period;
                    }
                }
                2 if !(state.ui.wi_stuff.state == StateEnum::StatCount
                    && i == 7)
                    && state.wbs().next == a.data1 =>
                {
                    a.ctr += 1;
                    if a.ctr == a.nanims {
                        a.ctr -= 1;
                    }
                    a.nexttic = state.ui.wi_stuff.bcnt + a.period;
                }
                _ => {}
            }
        }
        state.ui.wi_stuff.anims()[index][i.idx()] = a;
    }
}
pub fn draw_animated_back(state: &mut GameState) {
    if state.game.doomstat.gamemode == GameMode::Commercial {
        return;
    }
    if state.wbs().epsd > 2 {
        return;
    }
    for i in 0..state.ui.wi_stuff.numanims[state.wbs().epsd.idx()] {
        let index = state.wbs().epsd.idx();
        let a = state.ui.wi_stuff.anims()[index][i.idx()];
        if a.ctr >= 0 {
            let patch = cache_loaded_patch(
                &*state.assets.fs,
                &mut state.assets.w_wad,
                a.p[a.ctr.idx()],
            );
            let dest_screen = Screen::Video;
            draw_patch(state, dest_screen, a.loc.x, a.loc.y, &patch);
        }
    }
}
pub fn draw_num(
    state: &mut GameState,
    mut x: i32,
    y: i32,
    mut n: i32,
    mut digits: i32,
) -> i32 {
    let zero_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.num[0],
    );
    let fontwidth: i32 = zero_patch.width();

    if digits < 0 {
        if n == 0 {
            digits = 1;
        } else {
            digits = 0;
            let mut temp: i32 = n;
            while temp != 0 {
                temp /= 10;
                digits += 1;
            }
        }
    }
    let neg: i32 = i32::from(n < 0);
    if neg != 0 {
        n = -n;
    }
    if n == 1994 {
        return 0;
    }
    for _ in 0..digits {
        x -= fontwidth;
        let digit_patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            state.ui.wi_stuff.num[(n % 10).idx()],
        );
        let dest_screen = Screen::Video;
        draw_patch(state, dest_screen, x, y, &digit_patch);
        n /= 10;
    }
    if neg != 0 {
        x -= 8;
        let minus_patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            state.ui.wi_stuff.wiminus,
        );
        let dest_screen = Screen::Video;
        draw_patch(state, dest_screen, x, y, &minus_patch);
    }
    x
}
pub fn draw_percent(state: &mut GameState, x: i32, y: i32, percent: i32) {
    if percent < 0 {
        return;
    }
    let percent_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.percent,
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, x, y, &percent_patch);
    draw_num(state, x, y, percent, -1);
}
pub fn draw_time(state: &mut GameState, mut x: i32, y: i32, t: i32) {
    if t < 0 {
        return;
    }
    if t <= 61 * 59 {
        let mut div: i32 = 1;
        loop {
            let n: i32 = t / div % 60;
            let colon_patch = cache_loaded_patch(
                &*state.assets.fs,
                &mut state.assets.w_wad,
                state.ui.wi_stuff.colon,
            );
            x = draw_num(state, x, y, n, 2) - colon_patch.width();
            div *= 60;
            if div == 60 || t / div != 0 {
                let dest_screen = Screen::Video;
                draw_patch(state, dest_screen, x, y, &colon_patch);
            }
            if t / div == 0 {
                break;
            }
        }
    } else {
        let sucks_patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            state.ui.wi_stuff.sucks,
        );
        let dest_screen = Screen::Video;
        draw_patch(
            state,
            dest_screen,
            x - sucks_patch.width(),
            y,
            &sucks_patch,
        );
    }
}
pub fn wi_end(state: &mut GameState) {
    load_unload_data(state, unload_callback);
}
pub fn init_no_state(wi_stuff: &mut WiStuffState) {
    wi_stuff.state = StateEnum::NoState;
    wi_stuff.accel_stage = false;
    wi_stuff.cnt = 10;
}
pub fn update_no_state(state: &mut GameState) {
    update_animated_back(state);
    state.ui.wi_stuff.cnt -= 1;
    if state.ui.wi_stuff.cnt == 0 {
        world_done(state);
    }
}
pub fn init_show_next_loc(state: &mut GameState) {
    state.ui.wi_stuff.state = StateEnum::ShowNextLoc;
    state.ui.wi_stuff.accel_stage = false;
    state.ui.wi_stuff.cnt = SHOWNEXTLOCDELAY * TICRATE;
    init_animated_back(state);
}
pub fn update_show_next_loc(state: &mut GameState) {
    update_animated_back(state);
    state.ui.wi_stuff.cnt -= 1;
    if state.ui.wi_stuff.cnt == 0 || state.ui.wi_stuff.accel_stage {
        init_no_state(&mut state.ui.wi_stuff);
    } else {
        state.ui.wi_stuff.snl_pointeron = (state.ui.wi_stuff.cnt & 31) < 20;
    }
}
pub fn draw_show_next_loc(state: &mut GameState) {
    slam_background(state);
    draw_animated_back(state);
    if state.game.doomstat.gamemode != GameMode::Commercial {
        if state.wbs().epsd > 2 {
            draw_el(state);
            return;
        }
        let last: i32 = if state.wbs().last == 8 {
            state.wbs().next - 1
        } else {
            state.wbs().last
        };
        for i in 0..=last {
            let splat = state.ui.wi_stuff.splat;
            draw_on_lnode(state, i, &splat);
        }
        if state.wbs().didsecret {
            let splat = state.ui.wi_stuff.splat;
            draw_on_lnode(state, 8, &splat);
        }
        if state.ui.wi_stuff.snl_pointeron {
            let next = state.wbs().next;
            let yah = state.ui.wi_stuff.yah;
            draw_on_lnode(state, next, &yah);
        }
    }
    if state.game.doomstat.gamemode != GameMode::Commercial
        || state.wbs().next != 30
    {
        draw_el(state);
    }
}
pub fn draw_no_state(state: &mut GameState) {
    state.ui.wi_stuff.snl_pointeron = true;
    draw_show_next_loc(state);
}
pub fn frag_sum(state: &mut GameState, playernum: usize) -> i32 {
    let mut total: i32 = 0;
    for i in 0..MAXPLAYERS {
        if state.game.g_game.playeringame[i] && i != playernum {
            total += state.plyr_index(playernum).frags[i];
        }
    }
    total -= state.plyr_index(playernum).frags[playernum];
    total
}
pub fn init_deathmatch_stats(state: &mut GameState) {
    state.ui.wi_stuff.state = StateEnum::StatCount;
    state.ui.wi_stuff.accel_stage = false;
    state.ui.wi_stuff.dm_state = 1;
    state.ui.wi_stuff.cnt_pause = TICRATE;
    for i in 0..MAXPLAYERS {
        if state.game.g_game.playeringame[i] {
            for j in 0..MAXPLAYERS {
                if state.game.g_game.playeringame[j] {
                    state.ui.wi_stuff.dm_frags[i][j] = 0;
                }
            }
            state.ui.wi_stuff.dm_totals[i] = 0;
        }
    }
    init_animated_back(state);
}
pub fn update_deathmatch_stats(state: &mut GameState) {
    update_animated_back(state);
    if state.ui.wi_stuff.accel_stage && state.ui.wi_stuff.dm_state != 4 {
        state.ui.wi_stuff.accel_stage = false;
        for i in 0..MAXPLAYERS {
            if state.game.g_game.playeringame[i] {
                for j in 0..MAXPLAYERS {
                    if state.game.g_game.playeringame[j] {
                        state.ui.wi_stuff.dm_frags[i][j] =
                            state.plyr_index(i).frags[j];
                    }
                }
                state.ui.wi_stuff.dm_totals[i] = frag_sum(state, i);
            }
        }
        s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
        state.ui.wi_stuff.dm_state = 4;
    }
    if state.ui.wi_stuff.dm_state == 2 {
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        let mut stillticking: bool = false;
        for i in 0..MAXPLAYERS {
            if state.game.g_game.playeringame[i] {
                for j in 0..MAXPLAYERS {
                    if state.game.g_game.playeringame[j]
                        && state.ui.wi_stuff.dm_frags[i][j]
                            != state.plyr_index(i).frags[j]
                    {
                        if state.plyr_index(i).frags[j] < 0 {
                            state.ui.wi_stuff.dm_frags[i][j] -= 1;
                        } else {
                            state.ui.wi_stuff.dm_frags[i][j] += 1;
                        }
                        let frag = &mut state.ui.wi_stuff.dm_frags[i][j];
                        *frag = (*frag).clamp(-99, 99);
                        stillticking = true;
                    }
                }
                state.ui.wi_stuff.dm_totals[i] = frag_sum(state, i);
                let total = &mut state.ui.wi_stuff.dm_totals[i];
                *total = (*total).clamp(-99, 99);
            }
        }
        if !stillticking {
            s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
            state.ui.wi_stuff.dm_state += 1;
        }
    } else if state.ui.wi_stuff.dm_state == 4 {
        if state.ui.wi_stuff.accel_stage {
            s_start_sound(state, SoundOrigin::None, SfxName::Slop);
            if state.game.doomstat.gamemode == GameMode::Commercial {
                init_no_state(&mut state.ui.wi_stuff);
            } else {
                init_show_next_loc(state);
            }
        }
    } else if state.ui.wi_stuff.dm_state & 1 != 0 {
        state.ui.wi_stuff.cnt_pause -= 1;
        if state.ui.wi_stuff.cnt_pause == 0 {
            state.ui.wi_stuff.dm_state += 1;
            state.ui.wi_stuff.cnt_pause = TICRATE;
        }
    }
}
/// The TOTAL, KILLERS and VICTIMS headings of the deathmatch matrix.
fn draw_dm_headings(state: &mut GameState) {
    let total_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.total,
    );
    let dest_screen = Screen::Video;
    draw_patch(
        state,
        dest_screen,
        DM_TOTALSX - total_patch.width() / 2,
        DM_MATRIXY - WI_SPACINGY + 10,
        &total_patch,
    );
    let killers_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.killers,
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, DM_KILLERSX, DM_KILLERSY, &killers_patch);
    let victims_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.victims,
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, DM_VICTIMSX, DM_VICTIMSY, &victims_patch);
}

/// The players' faces along the top and down the left of the deathmatch matrix,
/// the viewer's marked with a star.
fn draw_dm_player_labels(state: &mut GameState) {
    let mut x: i32 = DM_MATRIXX + DM_SPACINGX;
    let mut y: i32 = DM_MATRIXY;
    for i in 0..MAXPLAYERS {
        if state.game.g_game.playeringame[i] {
            let p_patch = cache_loaded_patch(
                &*state.assets.fs,
                &mut state.assets.w_wad,
                state.ui.wi_stuff.p[i],
            );
            let dest_screen = Screen::Video;
            draw_patch(
                state,
                dest_screen,
                x - p_patch.width() / 2,
                DM_MATRIXY - WI_SPACINGY,
                &p_patch,
            );
            let dest_screen = Screen::Video;
            draw_patch(
                state,
                dest_screen,
                DM_MATRIXX - p_patch.width() / 2,
                y,
                &p_patch,
            );
            if i == state.ui.wi_stuff.me {
                let bstar_patch = cache_loaded_patch(
                    &*state.assets.fs,
                    &mut state.assets.w_wad,
                    state.ui.wi_stuff.bstar,
                );
                let dest_screen = Screen::Video;
                draw_patch(
                    state,
                    dest_screen,
                    x - p_patch.width() / 2,
                    DM_MATRIXY - WI_SPACINGY,
                    &bstar_patch,
                );
                let star_patch = cache_loaded_patch(
                    &*state.assets.fs,
                    &mut state.assets.w_wad,
                    state.ui.wi_stuff.star,
                );
                let dest_screen = Screen::Video;
                draw_patch(
                    state,
                    dest_screen,
                    DM_MATRIXX - p_patch.width() / 2,
                    y,
                    &star_patch,
                );
            }
        }
        x += DM_SPACINGX;
        y += WI_SPACINGY;
    }
}

pub fn draw_deathmatch_stats(state: &mut GameState) {
    slam_background(state);
    draw_animated_back(state);
    draw_lf(state);
    draw_dm_headings(state);
    draw_dm_player_labels(state);
    let mut y: i32 = DM_MATRIXY + 10;
    let zero_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.num[0],
    );
    let w: i32 = zero_patch.width();
    for i in 0..MAXPLAYERS {
        let mut x = DM_MATRIXX + DM_SPACINGX;
        if state.game.g_game.playeringame[i] {
            for j in 0..MAXPLAYERS {
                if state.game.g_game.playeringame[j] {
                    let dm_frags = state.ui.wi_stuff.dm_frags[i][j];
                    draw_num(state, x + w, y, dm_frags, 2);
                }
                x += DM_SPACINGX;
            }
            let dm_totals = state.ui.wi_stuff.dm_totals[i];
            draw_num(state, DM_TOTALSX + w, y, dm_totals, 2);
        }
        y += WI_SPACINGY;
    }
}
pub fn init_netgame_stats(state: &mut GameState) {
    state.ui.wi_stuff.state = StateEnum::StatCount;
    state.ui.wi_stuff.accel_stage = false;
    state.ui.wi_stuff.ng_state = 1;
    state.ui.wi_stuff.cnt_pause = TICRATE;
    let mut total_frags = 0;
    for i in 0..MAXPLAYERS {
        if state.game.g_game.playeringame[i] {
            state.ui.wi_stuff.cnt_frags[i] = 0;
            state.ui.wi_stuff.cnt_secret[i] = state.ui.wi_stuff.cnt_frags[i];
            state.ui.wi_stuff.cnt_items[i] = state.ui.wi_stuff.cnt_secret[i];
            state.ui.wi_stuff.cnt_kills[i] = state.ui.wi_stuff.cnt_items[i];
            total_frags += frag_sum(state, i);
        }
    }
    state.ui.wi_stuff.dofrags = total_frags != 0;
    init_animated_back(state);
}
/// One of the three percentages the netgame intermission counts up.
#[derive(Copy, Clone)]
enum NetStat {
    Kills,
    Items,
    Secret,
}

/// Player `i`'s final percentage of `stat`.
fn stat_percent(state: &mut GameState, i: usize, stat: NetStat) -> i32 {
    let (found, total) = match stat {
        NetStat::Kills => (state.plyr_index(i).skills, state.wbs().maxkills),
        NetStat::Items => (state.plyr_index(i).sitems, state.wbs().maxitems),
        NetStat::Secret => (state.plyr_index(i).ssecret, state.wbs().maxsecret),
    };
    found * 100 / total
}

/// Counts every player's `stat` up by two towards its final value. Returns
/// whether any player is still counting.
fn count_up_stat(state: &mut GameState, stat: NetStat) -> bool {
    let mut stillticking = false;
    for i in 0..MAXPLAYERS {
        if state.game.g_game.playeringame[i] {
            let target = stat_percent(state, i, stat);
            let count = match stat {
                NetStat::Kills => &mut state.ui.wi_stuff.cnt_kills[i],
                NetStat::Items => &mut state.ui.wi_stuff.cnt_items[i],
                NetStat::Secret => &mut state.ui.wi_stuff.cnt_secret[i],
            };
            *count += 2;
            if *count >= target {
                *count = target;
            } else {
                stillticking = true;
            }
        }
    }
    stillticking
}

pub fn update_netgame_stats(state: &mut GameState) {
    update_animated_back(state);
    if state.ui.wi_stuff.accel_stage && state.ui.wi_stuff.ng_state != 10 {
        state.ui.wi_stuff.accel_stage = false;
        for i in 0..MAXPLAYERS {
            if state.game.g_game.playeringame[i] {
                state.ui.wi_stuff.cnt_kills[i] =
                    stat_percent(state, i, NetStat::Kills);
                state.ui.wi_stuff.cnt_items[i] =
                    stat_percent(state, i, NetStat::Items);
                state.ui.wi_stuff.cnt_secret[i] =
                    stat_percent(state, i, NetStat::Secret);
                if state.ui.wi_stuff.dofrags {
                    state.ui.wi_stuff.cnt_frags[i] = frag_sum(state, i);
                }
            }
        }
        s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
        state.ui.wi_stuff.ng_state = 10;
    }
    if state.ui.wi_stuff.ng_state == 2 {
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        let stillticking = count_up_stat(state, NetStat::Kills);
        if !stillticking {
            s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
            state.ui.wi_stuff.ng_state += 1;
        }
    } else if state.ui.wi_stuff.ng_state == 4 {
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        let stillticking = count_up_stat(state, NetStat::Items);
        if !stillticking {
            s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
            state.ui.wi_stuff.ng_state += 1;
        }
    } else if state.ui.wi_stuff.ng_state == 6 {
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        let stillticking = count_up_stat(state, NetStat::Secret);
        if !stillticking {
            s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
            state.ui.wi_stuff.ng_state +=
                1 + 2 * i32::from(!state.ui.wi_stuff.dofrags);
        }
    } else if state.ui.wi_stuff.ng_state == 8 {
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        let mut stillticking: bool = false;
        for i in 0..MAXPLAYERS {
            if state.game.g_game.playeringame[i] {
                state.ui.wi_stuff.cnt_frags[i] += 1;
                let fsum: i32 = frag_sum(state, i);
                if state.ui.wi_stuff.cnt_frags[i] >= fsum {
                    state.ui.wi_stuff.cnt_frags[i] = fsum;
                } else {
                    stillticking = true;
                }
            }
        }
        if !stillticking {
            s_start_sound(state, SoundOrigin::None, SfxName::Pldeth);
            state.ui.wi_stuff.ng_state += 1;
        }
    } else if state.ui.wi_stuff.ng_state == 10 {
        if state.ui.wi_stuff.accel_stage {
            s_start_sound(state, SoundOrigin::None, SfxName::Sgcock);
            if state.game.doomstat.gamemode == GameMode::Commercial {
                init_no_state(&mut state.ui.wi_stuff);
            } else {
                init_show_next_loc(state);
            }
        }
    } else if state.ui.wi_stuff.ng_state & 1 != 0 {
        state.ui.wi_stuff.cnt_pause -= 1;
        if state.ui.wi_stuff.cnt_pause == 0 {
            state.ui.wi_stuff.ng_state += 1;
            state.ui.wi_stuff.cnt_pause = TICRATE;
        }
    }
}
/// Draws a column heading (KILLS, ITEMS, SECRET, FRAGS) of the netgame
/// statistics, right-aligned on column `column`. Returns the heading's height.
fn draw_ng_heading(
    state: &mut GameState,
    lump: Option<LumpNum>,
    column: i32,
    star_width: i32,
) -> i32 {
    let patch =
        cache_loaded_patch(&*state.assets.fs, &mut state.assets.w_wad, lump);
    let x = 32
        + star_width / 2
        + 32 * i32::from(!state.ui.wi_stuff.dofrags)
        + column * NG_SPACINGX
        - patch.width();
    draw_patch(state, Screen::Video, x, NG_STATSY, &patch);
    patch.height()
}

pub fn draw_netgame_stats(state: &mut GameState) {
    let percent_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.percent,
    );
    let pwidth: i32 = percent_patch.width();
    slam_background(state);
    draw_animated_back(state);
    draw_lf(state);
    let star_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.star,
    );
    let star_width = star_patch.width();
    let kills_height =
        draw_ng_heading(state, state.ui.wi_stuff.kills, 1, star_width);
    draw_ng_heading(state, state.ui.wi_stuff.items, 2, star_width);
    draw_ng_heading(state, state.ui.wi_stuff.secret, 3, star_width);
    if state.ui.wi_stuff.dofrags {
        draw_ng_heading(state, state.ui.wi_stuff.frags, 4, star_width);
    }
    let mut y: i32 = NG_STATSY + kills_height;
    for i in 0..MAXPLAYERS {
        if state.game.g_game.playeringame[i] {
            let mut x: i32 = 32
                + star_width / 2
                + 32 * i32::from(!state.ui.wi_stuff.dofrags);
            let p_patch = cache_loaded_patch(
                &*state.assets.fs,
                &mut state.assets.w_wad,
                state.ui.wi_stuff.p[i],
            );
            let dest_screen = Screen::Video;
            draw_patch(state, dest_screen, x - p_patch.width(), y, &p_patch);
            if i == state.ui.wi_stuff.me {
                let dest_screen = Screen::Video;
                draw_patch(
                    state,
                    dest_screen,
                    x - p_patch.width(),
                    y,
                    &star_patch,
                );
            }
            x += NG_SPACINGX;
            let cnt_kills = state.ui.wi_stuff.cnt_kills[i];
            draw_percent(state, x - pwidth, y + 10, cnt_kills);
            x += NG_SPACINGX;
            let cnt_items = state.ui.wi_stuff.cnt_items[i];
            draw_percent(state, x - pwidth, y + 10, cnt_items);
            x += NG_SPACINGX;
            let cnt_secret = state.ui.wi_stuff.cnt_secret[i];
            draw_percent(state, x - pwidth, y + 10, cnt_secret);
            x += NG_SPACINGX;
            if state.ui.wi_stuff.dofrags {
                let cnt_frags = state.ui.wi_stuff.cnt_frags[i];
                draw_num(state, x, y + 10, cnt_frags, -1);
            }
            y += WI_SPACINGY;
        }
    }
}
pub fn init_stats(state: &mut GameState) {
    state.ui.wi_stuff.state = StateEnum::StatCount;
    state.ui.wi_stuff.accel_stage = false;
    state.ui.wi_stuff.sp_state = 1;
    state.ui.wi_stuff.cnt_secret[0] = -1;
    state.ui.wi_stuff.cnt_items[0] = state.ui.wi_stuff.cnt_secret[0];
    state.ui.wi_stuff.cnt_kills[0] = state.ui.wi_stuff.cnt_items[0];
    state.ui.wi_stuff.cnt_par = -1;
    state.ui.wi_stuff.cnt_time = state.ui.wi_stuff.cnt_par;
    state.ui.wi_stuff.cnt_pause = TICRATE;
    init_animated_back(state);
}
pub fn update_stats(state: &mut GameState) {
    update_animated_back(state);
    if state.ui.wi_stuff.accel_stage && state.ui.wi_stuff.sp_state != 10 {
        state.ui.wi_stuff.accel_stage = false;
        state.ui.wi_stuff.cnt_kills[0] =
            state.plyr_index(state.ui.wi_stuff.me).skills * 100
                / state.wbs().maxkills;
        state.ui.wi_stuff.cnt_items[0] =
            state.plyr_index(state.ui.wi_stuff.me).sitems * 100
                / state.wbs().maxitems;
        state.ui.wi_stuff.cnt_secret[0] =
            state.plyr_index(state.ui.wi_stuff.me).ssecret * 100
                / state.wbs().maxsecret;
        state.ui.wi_stuff.cnt_time =
            state.plyr_index(state.ui.wi_stuff.me).stime / TICRATE;
        state.ui.wi_stuff.cnt_par = state.wbs().partime / TICRATE;
        s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
        state.ui.wi_stuff.sp_state = 10;
    }
    if state.ui.wi_stuff.sp_state == 2 {
        state.ui.wi_stuff.cnt_kills[0] += 2;
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        if state.ui.wi_stuff.cnt_kills[0]
            >= state.plyr_index(state.ui.wi_stuff.me).skills * 100
                / state.wbs().maxkills
        {
            state.ui.wi_stuff.cnt_kills[0] =
                state.plyr_index(state.ui.wi_stuff.me).skills * 100
                    / state.wbs().maxkills;
            s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
            state.ui.wi_stuff.sp_state += 1;
        }
    } else if state.ui.wi_stuff.sp_state == 4 {
        state.ui.wi_stuff.cnt_items[0] += 2;
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        if state.ui.wi_stuff.cnt_items[0]
            >= state.plyr_index(state.ui.wi_stuff.me).sitems * 100
                / state.wbs().maxitems
        {
            state.ui.wi_stuff.cnt_items[0] =
                state.plyr_index(state.ui.wi_stuff.me).sitems * 100
                    / state.wbs().maxitems;
            s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
            state.ui.wi_stuff.sp_state += 1;
        }
    } else if state.ui.wi_stuff.sp_state == 6 {
        state.ui.wi_stuff.cnt_secret[0] += 2;
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        if state.ui.wi_stuff.cnt_secret[0]
            >= state.plyr_index(state.ui.wi_stuff.me).ssecret * 100
                / state.wbs().maxsecret
        {
            state.ui.wi_stuff.cnt_secret[0] =
                state.plyr_index(state.ui.wi_stuff.me).ssecret * 100
                    / state.wbs().maxsecret;
            s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
            state.ui.wi_stuff.sp_state += 1;
        }
    } else if state.ui.wi_stuff.sp_state == 8 {
        if state.ui.wi_stuff.bcnt & 3 == 0 {
            s_start_sound(state, SoundOrigin::None, SfxName::Pistol);
        }
        state.ui.wi_stuff.cnt_time += 3;
        if state.ui.wi_stuff.cnt_time
            >= state.plyr_index(state.ui.wi_stuff.me).stime / TICRATE
        {
            state.ui.wi_stuff.cnt_time =
                state.plyr_index(state.ui.wi_stuff.me).stime / TICRATE;
        }
        state.ui.wi_stuff.cnt_par += 3;
        if state.ui.wi_stuff.cnt_par >= state.wbs().partime / TICRATE {
            state.ui.wi_stuff.cnt_par = state.wbs().partime / TICRATE;
            if state.ui.wi_stuff.cnt_time
                >= state.plyr_index(state.ui.wi_stuff.me).stime / TICRATE
            {
                s_start_sound(state, SoundOrigin::None, SfxName::Barexp);
                state.ui.wi_stuff.sp_state += 1;
            }
        }
    } else if state.ui.wi_stuff.sp_state == 10 {
        if state.ui.wi_stuff.accel_stage {
            s_start_sound(state, SoundOrigin::None, SfxName::Sgcock);
            if state.game.doomstat.gamemode == GameMode::Commercial {
                init_no_state(&mut state.ui.wi_stuff);
            } else {
                init_show_next_loc(state);
            }
        }
    } else if state.ui.wi_stuff.sp_state & 1 != 0 {
        state.ui.wi_stuff.cnt_pause -= 1;
        if state.ui.wi_stuff.cnt_pause == 0 {
            state.ui.wi_stuff.sp_state += 1;
            state.ui.wi_stuff.cnt_pause = TICRATE;
        }
    }
}
pub fn draw_stats(state: &mut GameState) {
    let zero_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.num[0],
    );
    let lh: i32 = 3 * zero_patch.height() / 2;
    slam_background(state);
    draw_animated_back(state);
    draw_lf(state);
    let kills_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.kills,
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, SP_STATSX, SP_STATSY, &kills_patch);
    let cnt_kills = state.ui.wi_stuff.cnt_kills[0];
    draw_percent(state, SCREENWIDTH - SP_STATSX, SP_STATSY, cnt_kills);
    let items_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.items,
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, SP_STATSX, SP_STATSY + lh, &items_patch);
    let cnt_items = state.ui.wi_stuff.cnt_items[0];
    draw_percent(state, SCREENWIDTH - SP_STATSX, SP_STATSY + lh, cnt_items);
    let sp_secret_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.sp_secret,
    );
    let dest_screen = Screen::Video;
    draw_patch(
        state,
        dest_screen,
        SP_STATSX,
        SP_STATSY + 2 * lh,
        &sp_secret_patch,
    );
    let cnt_secret = state.ui.wi_stuff.cnt_secret[0];
    draw_percent(
        state,
        SCREENWIDTH - SP_STATSX,
        SP_STATSY + 2 * lh,
        cnt_secret,
    );
    let timepatch_patch = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        state.ui.wi_stuff.timepatch,
    );
    let dest_screen = Screen::Video;
    draw_patch(state, dest_screen, SP_TIMEX, SP_TIMEY, &timepatch_patch);
    let cnt_time = state.ui.wi_stuff.cnt_time;
    draw_time(state, SCREENWIDTH / 2 - SP_TIMEX, SP_TIMEY, cnt_time);
    if state.wbs().epsd < 3 {
        let par_patch = cache_loaded_patch(
            &*state.assets.fs,
            &mut state.assets.w_wad,
            state.ui.wi_stuff.par,
        );
        let dest_screen = Screen::Video;
        draw_patch(
            state,
            dest_screen,
            SCREENWIDTH / 2 + SP_TIMEX,
            SP_TIMEY,
            &par_patch,
        );
        let cnt_par = state.ui.wi_stuff.cnt_par;
        draw_time(state, SCREENWIDTH - SP_TIMEX, SP_TIMEY, cnt_par);
    }
}
pub fn check_for_accelerate(
    g_game: &mut GGameState,
    wi_stuff: &mut WiStuffState,
) {
    for i in 0..MAXPLAYERS {
        if g_game.playeringame[i] {
            let player = &g_game.players[i];
            if player.cmd.buttons & BT_ATTACK != 0 {
                if !player.attackdown {
                    wi_stuff.accel_stage = true;
                }
                g_game.players[i].attackdown = true;
            } else {
                g_game.players[i].attackdown = false;
            }
            let player = &g_game.players[i];
            if player.cmd.buttons & BT_USE != 0 {
                if !player.usedown {
                    wi_stuff.accel_stage = true;
                }
                g_game.players[i].usedown = true;
            } else {
                g_game.players[i].usedown = false;
            }
        }
    }
}
pub fn wi_ticker(state: &mut GameState) {
    state.ui.wi_stuff.bcnt += 1;
    if state.ui.wi_stuff.bcnt == 1 {
        if state.game.doomstat.gamemode == GameMode::Commercial {
            change_music(state, MusicName::Dm2int as i32, true);
        } else {
            change_music(state, MusicName::Inter as i32, true);
        }
    }
    check_for_accelerate(&mut state.game.g_game, &mut state.ui.wi_stuff);
    match state.ui.wi_stuff.state {
        StateEnum::StatCount => {
            if state.game.g_game.deathmatch != 0 {
                update_deathmatch_stats(state);
            } else if state.game.g_game.netgame {
                update_netgame_stats(state);
            } else {
                update_stats(state);
            }
        }
        StateEnum::ShowNextLoc => {
            update_show_next_loc(state);
        }
        StateEnum::NoState => {
            update_no_state(state);
        }
    }
}
fn load_unload_data(state: &mut GameState, callback: LoadCallback) {
    if state.game.doomstat.gamemode == GameMode::Commercial {
        for i in 0..state.ui.wi_stuff.numcmaps.idx() {
            state.ui.wi_stuff.lnames[i] =
                callback(state, &format!("CWILV{i:02}"));
        }
    } else {
        for i in 0..NUMMAPS {
            let name = format!("WILV{}{}", state.wbs().epsd, i);
            state.ui.wi_stuff.lnames[i] = callback(state, &name);
        }
        state.ui.wi_stuff.yah[0] = callback(state, "WIURH0");
        state.ui.wi_stuff.yah[1] = callback(state, "WIURH1");
        state.ui.wi_stuff.splat[0] = callback(state, "WISPLAT");
        if state.wbs().epsd < 3 {
            let epsd = state.wbs().epsd.idx();
            for j in 0..state.ui.wi_stuff.numanims[epsd].idx() {
                let nanims = state.ui.wi_stuff.anims()[epsd][j].nanims.idx();
                for i in 0..nanims {
                    let lump = if epsd != 1 || j != 8 {
                        let name = format!("WIA{epsd}{j:02}{i:02}");
                        callback(state, &name)
                    } else {
                        state.ui.wi_stuff.anims()[1][4].p[i]
                    };
                    state.ui.wi_stuff.anims()[epsd][j].p[i] = lump;
                }
            }
        }
    }
    state.ui.wi_stuff.wiminus = callback(state, "WIMINUS");
    for i in 0..10_usize {
        state.ui.wi_stuff.num[i] = callback(state, &format!("WINUM{i}"));
    }
    state.ui.wi_stuff.percent = callback(state, "WIPCNT");
    state.ui.wi_stuff.finished = callback(state, "WIF");
    state.ui.wi_stuff.entering = callback(state, "WIENTER");
    state.ui.wi_stuff.kills = callback(state, "WIOSTK");
    state.ui.wi_stuff.secret = callback(state, "WIOSTS");
    state.ui.wi_stuff.sp_secret = callback(state, "WISCRT2");
    let items_name = if check_num_for_name(&state.assets.w_wad, "WIOBJ")
        .is_some()
        && state.game.g_game.netgame
        && state.game.g_game.deathmatch == 0
    {
        "WIOBJ"
    } else {
        "WIOSTI"
    };
    state.ui.wi_stuff.items = callback(state, items_name);
    state.ui.wi_stuff.frags = callback(state, "WIFRGS");
    state.ui.wi_stuff.colon = callback(state, "WICOLON");
    state.ui.wi_stuff.timepatch = callback(state, "WITIME");
    state.ui.wi_stuff.sucks = callback(state, "WISUCKS");
    state.ui.wi_stuff.par = callback(state, "WIPAR");
    state.ui.wi_stuff.killers = callback(state, "WIKILRS");
    state.ui.wi_stuff.victims = callback(state, "WIVCTMS");
    state.ui.wi_stuff.total = callback(state, "WIMSTT");
    for i in 0..MAXPLAYERS {
        state.ui.wi_stuff.p[i] = callback(state, &format!("STPB{i}"));
        state.ui.wi_stuff.bp[i] = callback(state, &format!("WIBP{}", i + 1));
    }
    let name = if state.game.doomstat.gamemode == GameMode::Commercial
        || state.game.doomstat.gamemode == GameMode::Retail
            && state.wbs().epsd == 3
    {
        "INTERPIC".to_string()
    } else {
        format!("WIMAP{}", state.wbs().epsd)
    };
    state.ui.wi_stuff.background = callback(state, &name);
}
fn wi_load_callback(state: &mut GameState, name: &str) -> Option<LumpNum> {
    let lumpnum = get_num_for_name(&state.assets.w_wad, name);
    lump_bytes(&*state.assets.fs, &mut state.assets.w_wad, lumpnum);
    Some(lumpnum)
}
pub fn wi_load_data(state: &mut GameState) {
    if state.game.doomstat.gamemode == GameMode::Commercial {
        state.ui.wi_stuff.numcmaps = 32;
        state.ui.wi_stuff.lnames = vec![None; state.ui.wi_stuff.numcmaps.idx()];
    } else {
        state.ui.wi_stuff.lnames = vec![None; NUMMAPS];
    }
    load_unload_data(state, wi_load_callback);
    let star_lump = get_num_for_name(&state.assets.w_wad, "STFST01");
    lump_bytes(&*state.assets.fs, &mut state.assets.w_wad, star_lump);
    state.ui.wi_stuff.star = Some(star_lump);
    let bstar_lump = get_num_for_name(&state.assets.w_wad, "STFDEAD0");
    lump_bytes(&*state.assets.fs, &mut state.assets.w_wad, bstar_lump);
    state.ui.wi_stuff.bstar = Some(bstar_lump);
}
fn unload_callback(state: &mut GameState, name: &str) -> Option<LumpNum> {
    release_lump_name(&state.assets.w_wad, name);
    None
}
pub fn wi_drawer(state: &mut GameState) {
    match state.ui.wi_stuff.state {
        StateEnum::StatCount => {
            if state.game.g_game.deathmatch != 0 {
                draw_deathmatch_stats(state);
            } else if state.game.g_game.netgame {
                draw_netgame_stats(state);
            } else {
                draw_stats(state);
            }
        }
        StateEnum::ShowNextLoc => {
            draw_show_next_loc(state);
        }
        StateEnum::NoState => {
            draw_no_state(state);
        }
    }
}
pub fn wi_init_variables(state: &mut GameState) {
    state.ui.wi_stuff.accel_stage = false;
    state.ui.wi_stuff.bcnt = 0;
    state.ui.wi_stuff.cnt = state.ui.wi_stuff.bcnt;
    state.ui.wi_stuff.firstrefresh = true;
    state.ui.wi_stuff.me = state.wbs().pnum;
    if state.wbs().maxkills == 0 {
        state.wbs().maxkills = 1;
    }
    if state.wbs().maxitems == 0 {
        state.wbs().maxitems = 1;
    }
    if state.wbs().maxsecret == 0 {
        state.wbs().maxsecret = 1;
    }
    if state.game.doomstat.gamemode != GameMode::Retail && state.wbs().epsd > 2
    {
        state.wbs().epsd -= 3;
    }
}
pub fn wi_start(state: &mut GameState) {
    wi_init_variables(state);
    wi_load_data(state);
    if state.game.g_game.deathmatch != 0 {
        init_deathmatch_stats(state);
    } else if state.game.g_game.netgame {
        init_netgame_stats(state);
    } else {
        init_stats(state);
    }
}
pub fn fixup_numanims(wi_stuff: &mut WiStuffState) {
    wi_stuff.numanims = [
        ::core::mem::size_of::<[Anim; 10]>()
            .wrapping_div(::core::mem::size_of::<Anim>()) as i32,
        ::core::mem::size_of::<[Anim; 9]>()
            .wrapping_div(::core::mem::size_of::<Anim>()) as i32,
        ::core::mem::size_of::<[Anim; 6]>()
            .wrapping_div(::core::mem::size_of::<Anim>()) as i32,
        0,
    ];
}
