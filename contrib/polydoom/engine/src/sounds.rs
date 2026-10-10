use crate::consts::sounds::{MUSIC_NAMES, SFX_TABLE};
pub use crate::consts::sounds::{NUMMUSIC, NUMSFX};
use crate::fixed_cstr::FixedCStr;
use crate::w_wad::LumpNum;
#[derive(Copy, Clone, PartialEq, Eq)]
#[expect(
    dead_code,
    reason = "the enum mirrors a C index table, and every variant keeps its place in that order"
)]
pub enum MusicName {
    MusNone,
    E1m1,
    E1m2,
    E1m3,
    E1m4,
    E1m5,
    E1m6,
    E1m7,
    E1m8,
    E1m9,
    E2m1,
    E2m2,
    E2m3,
    E2m4,
    E2m5,
    E2m6,
    E2m7,
    E2m8,
    E2m9,
    E3m1,
    E3m2,
    E3m3,
    E3m4,
    E3m5,
    E3m6,
    E3m7,
    E3m8,
    E3m9,
    Inter,
    Intro,
    Bunny,
    Victor,
    Introa,
    Runnin,
    Stalks,
    Countd,
    Betwee,
    Doom,
    TheDa,
    Shawn,
    Ddtblu,
    InCit,
    Dead,
    Stlks2,
    Theda2,
    Doom2,
    Ddtbl2,
    Runni2,
    Dead2,
    Stlks3,
    Romero,
    Shawn2,
    Messag,
    Count2,
    Ddtbl3,
    Ampie,
    Theda3,
    Adrian,
    Messg2,
    Romer2,
    Tense,
    Shawn3,
    Openin,
    Evil,
    Ultima,
    ReadM,
    Dm2ttl,
    Dm2int,
}
#[derive(Copy, Clone)]
pub struct SfxInfo {
    pub tagname: Option<&'static str>,
    pub name: FixedCStr<9>,
    pub priority: i32,
    pub link: Option<SfxId>,
    pub pitch: i32,
    pub volume: i32,
    pub usefulness: i32,
    pub lumpnum: Option<LumpNum>,
    pub numchannels: i32,
}
#[derive(Copy, Clone)]
pub struct MusicInfo {
    pub name: FixedCStr<7>,
    pub lumpnum: Option<LumpNum>,
    pub handle: usize,
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SfxName {
    SfxNone,
    Pistol,
    Shotgn,
    Sgcock,
    Dshtgn,
    Dbopn,
    Dbcls,
    Dbload,
    Plasma,
    Bfg,
    Sawup,
    Sawidl,
    Sawful,
    Sawhit,
    Rlaunc,
    Rxplod,
    Firsht,
    Firxpl,
    Pstart,
    Pstop,
    Doropn,
    Dorcls,
    Stnmov,
    Swtchn,
    Swtchx,
    Plpain,
    Dmpain,
    Popain,
    Vipain,
    Mnpain,
    Pepain,
    Slop,
    Itemup,
    Wpnup,
    Oof,
    Telept,
    Posit1,
    Posit2,
    Posit3,
    Bgsit1,
    Bgsit2,
    Sgtsit,
    Cacsit,
    Brssit,
    Cybsit,
    Spisit,
    Bspsit,
    Kntsit,
    Vilsit,
    Mansit,
    Pesit,
    Sklatk,
    Sgtatk,
    Skepch,
    Vilatk,
    Claw,
    Skeswg,
    Pldeth,
    Pdiehi,
    Podth1,
    Podth2,
    Podth3,
    Bgdth1,
    Bgdth2,
    Sgtdth,
    Cacdth,
    Skldth,
    Brsdth,
    Cybdth,
    Spidth,
    Bspdth,
    Vildth,
    Kntdth,
    Pedth,
    Skedth,
    Posact,
    Bgact,
    Dmact,
    Bspact,
    Bspwlk,
    Vilact,
    Noway,
    Barexp,
    Punch,
    Hoof,
    Metal,
    Chgun,
    Tink,
    Bdopn,
    Bdcls,
    Itmbk,
    Flame,
    Flamst,
    Getpow,
    Bospit,
    Boscub,
    Bossit,
    Bospn,
    Bosdth,
    Manatk,
    Mandth,
    Sssit,
    Ssdth,
    Keenpn,
    Keendt,
    Skeact,
    Skesit,
    Skeatk,
    Radio,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SfxId(pub u32);

pub struct SoundsState {
    pub s_music: [MusicInfo; 68],
    pub s_sfx: [SfxInfo; 109],
}

impl Default for SoundsState {
    fn default() -> Self {
        let mut s_sfx: [SfxInfo; NUMSFX] = core::array::from_fn(|i| {
            let (name, priority) = SFX_TABLE[i];
            SfxInfo {
                tagname: None,
                name: FixedCStr::new(name),
                priority,
                link: None,
                pitch: -1,
                volume: -1,
                usefulness: 0,
                lumpnum: None,
                numchannels: -1,
            }
        });
        // The chaingun is the only sound with a fixed pitch and volume; it also
        // links to the pistol (see `fixup_self_links`).
        let chaingun = &mut s_sfx[SfxName::Chgun as usize];
        chaingun.pitch = 150;
        chaingun.volume = 0;
        Self {
            s_music: core::array::from_fn(|i| MusicInfo {
                name: FixedCStr::new(MUSIC_NAMES[i]),
                lumpnum: None,
                handle: 0,
            }),
            s_sfx,
        }
    }
}

impl SoundsState {
    pub fn sfx_mut(&mut self, id: SfxId) -> &mut SfxInfo {
        &mut self.s_sfx[id.0 as usize]
    }

    // Must run only after `self` is at its final, permanently-stable address
    // (i.e. once already moved into GameState's 'static storage via
    // `Box::leak`) -- link's target address is computed from `self`'s own
    // location, which any subsequent move makes stale. See
    // init_game_state().
    pub fn fixup_self_links(&mut self) {
        self.s_sfx[SfxName::Chgun as usize].link =
            Some(SfxId(SfxName::Pistol as u32));
    }
}
