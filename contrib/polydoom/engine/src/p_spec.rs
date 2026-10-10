use crate::console::doom_eprintln;
use crate::d_player::CheatFlags;
use crate::d_player::PowerType;
use crate::index::ToIndex;
use crate::p_mobj::LineFlags;
use crate::p_mobj::MobjType;
use crate::p_setup::PSetupState;
use crate::r_data::RDataState;
use crate::w_wad::WWadState;

use crate::fixed_cstr::FixedCStr;
use crate::g_game::exit_level;
use crate::i_system::error;
use crate::line_effects::walk_rule;
use crate::m_fixed::Fixed;
use crate::m_misc::str_to_int;
use crate::m_random::p_random;
use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::p_ceilng::CeilingE;
use crate::p_doors::VldoorE;
use crate::p_doors::do_door;
use crate::p_doors::spawn_door_close_in30;
use crate::p_doors::spawn_door_raise_in5_mins;
use crate::p_floor::FloorE;
use crate::p_floor::do_floor;
use crate::p_inter::damage_mobj;
use crate::p_lights::spawn_fire_flicker;
use crate::p_lights::spawn_glowing_light;
use crate::p_lights::spawn_light_flash;
use crate::p_lights::spawn_strobe_flash;

use crate::p_mobj::SectorSpecial;
use crate::p_mobj::Thinker;
use crate::p_mobj::ThinkerFn;
use crate::p_plats::PlatE;
use crate::p_plats::PlattypeE;
use crate::p_plats::do_plat;
use crate::p_setup::LineId;
use crate::p_setup::SectorId;
use crate::p_setup::SideId;
use crate::p_switch::BWhere;
use crate::p_switch::change_switch_texture;
use crate::p_tick::ThinkerKind;
use crate::p_tick::ThinkerPayload;
use crate::p_tick::add_thinker;
use crate::r_data::check_texture_num_for_name;
use crate::r_data::flat_num_for_name;
use crate::r_data::texture_num_for_name;

use crate::s_sound::SoundOrigin;
use crate::s_sound::s_start_sound;
use crate::sounds::SfxName;

use crate::w_wad::check_num_for_name;

pub use crate::consts::p_spec::{
    DONUT_FLOORHEIGHT_DEFAULT, DONUT_FLOORPIC_DEFAULT, FASTDARK,
    MAX_ADJOINING_SECTORS, MAXLINEANIMS,
};
use crate::d_player::PlayerId;
use crate::doomdef::TICRATE;
use crate::game_state::GameState;
use crate::m_fixed::FRACUNIT;
use crate::m_fixed::INT_MAX;
use crate::p_ceilng::MAXCEILINGS;
use crate::p_floor::FLOORSPEED;
use crate::p_floor::move_floor;
use crate::p_lights::SLOWDARK;
use crate::p_mobj::MobjId;
use crate::p_plats::MAXPLATS;
use crate::p_switch::EMPTY_BUTTON;
use crate::p_switch::MAXBUTTONS;

// Generation-checked handle into PSpecState's floor arena -- mirrors DoorId.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FloorId {
    index: u32,
    generation: u32,
}

struct FloorSlot {
    generation: u32,
    floor: Option<Box<FloorMove>>,
}

pub struct PSpecState {
    pub anims: [Anim; 32],
    pub lastanim: usize,
    pub level_timer: bool,
    pub level_time_count: i32,
    pub numlinespecials: i16,
    pub linespeciallist: [LineId; 64],
    pub donut_overrun_first: bool,
    pub donut_overrun_tmp_s3_floorheight: Fixed,
    pub donut_overrun_tmp_s3_floorpic: i32,
    floors: Vec<FloorSlot>,
    floor_free_list: Vec<u32>,
}

impl Default for PSpecState {
    fn default() -> Self {
        Self {
            anims: [Anim {
                istexture: false,
                picnum: 0,
                basepic: 0,
                numpics: 0,
                speed: 0,
            }; 32],
            lastanim: 0,
            level_timer: false,
            level_time_count: 0,
            numlinespecials: 0,
            linespeciallist: [LineId(0); 64],
            donut_overrun_first: true,
            donut_overrun_tmp_s3_floorheight: Fixed::ZERO,
            donut_overrun_tmp_s3_floorpic: 0,
            floors: Vec::new(),
            floor_free_list: Vec::new(),
        }
    }
}

impl PSpecState {
    // Moves a fully-defaulted (then caller-filled) FloorMove onto the
    // heap and hands back both a stable generation-checked handle (stored
    // in ThinkerNode's payload by p_tick.rs, replacing what used to be a
    // bare raw pointer there) and a raw pointer for the caller's immediate
    // post-spawn field writes -- mirrors PDoorsState::spawn exactly. Lives
    // on PSpecState (rather than a new PFloorState) because FloorMove
    // itself is defined here, and both p_floor.rs and this file's own
    // donut-overrun special case construct one.
    pub fn spawn_floor(&mut self, value: FloorMove) -> FloorId {
        let (index, generation) =
            if let Some(index) = self.floor_free_list.pop() {
                let slot = &mut self.floors[index as usize];
                slot.generation = slot.generation.wrapping_add(1);
                (index, slot.generation)
            } else {
                let index = self.floors.len() as u32;
                self.floors.push(FloorSlot {
                    generation: 0,
                    floor: None,
                });
                (index, 0)
            };
        let id = FloorId { index, generation };
        let boxed = Box::new(value);
        self.floors[index as usize].floor = Some(boxed);
        id
    }

    pub fn get_floor_ref(&self, id: FloorId) -> Option<&FloorMove> {
        self.floors
            .get(id.index as usize)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.floor.as_deref())
    }

    pub fn get_floor_mut(&mut self, id: FloorId) -> Option<&mut FloorMove> {
        self.floors
            .get_mut(id.index as usize)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.floor.as_deref_mut())
    }

    // Called once, from run_thinkers' reaper, when a Floor-kind thinker is
    // reaped.
    pub fn dealloc_floor(&mut self, id: FloorId) {
        if let Some(slot) = self.floors.get_mut(id.index as usize)
            && slot.generation == id.generation
        {
            slot.floor = None;
            self.floor_free_list.push(id.index);
        }
    }
}

#[derive(Copy, Clone)]
pub struct Anim {
    pub istexture: bool,
    pub picnum: i32,
    pub basepic: i32,
    pub numpics: i32,
    pub speed: i32,
}
#[derive(Copy, Clone)]
pub struct AnimDef {
    pub istexture: bool,
    pub endname: FixedCStr<9>,
    pub startname: FixedCStr<9>,
    pub speed: i32,
}
#[derive(Copy, Clone)]
pub struct Button {
    pub line: LineId,
    pub position: BWhere,
    pub btexture: i32,
    pub btimer: i32,
    pub soundorg: SectorId,
}
#[derive(Copy, Clone)]
pub struct Plat {
    pub thinker: Thinker,
    pub sector: SectorId,
    pub speed: Fixed,
    pub low: Fixed,
    pub high: Fixed,
    pub wait: i32,
    pub count: i32,
    pub status: PlatE,
    pub oldstatus: PlatE,
    pub crush: bool,
    pub tag: i32,
    pub kind: PlattypeE,
}
// Placeholder passed to PPlatsState::spawn() -- every real field is set by
// the caller within a few lines of spawn() returning (do_plat, and
// p_saveg.rs's restore branch), so the caller overwrites these values first.
impl Default for Plat {
    fn default() -> Self {
        Self {
            thinker: Thinker {
                function: ThinkerFn::Unresolved,
            },
            sector: SectorId(0),
            speed: Fixed::ZERO,
            low: Fixed::ZERO,
            high: Fixed::ZERO,
            wait: 0,
            count: 0,
            status: PlatE::Up,
            oldstatus: PlatE::Up,
            crush: false,
            tag: 0,
            kind: PlattypeE::PerpetualRaise,
        }
    }
}
/// Which way a moving sector plane (door, ceiling, floor) is heading:
/// `direction` in the C source.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum Direction {
    /// Lowering / closing.
    Down = -1,
    /// Still: a ceiling in stasis, or a door waiting at the top for its
    /// countdown.
    #[default]
    Still,
    /// Raising / opening.
    Up,
    /// A door before its countdown starts
    /// (`P_SpawnDoorRaiseIn5Mins`).
    InitialWait,
}

impl Direction {
    /// The value the savegame stores.
    pub const fn to_save(self) -> i32 {
        self as i32
    }

    /// The direction a savegame value stands for. A value outside the ones
    /// this engine writes is read as [`Direction::Still`] (vanilla kept the
    /// garbage, which no thinker `match` handled).
    pub const fn from_save(value: i32) -> Self {
        match value {
            -1 => Self::Down,
            1 => Self::Up,
            2 => Self::InitialWait,
            _ => Self::Still,
        }
    }
}

/// Which surface `move_plane` moves: `floorOrCeiling` in the C source.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Plane {
    Floor,
    Ceiling,
}

#[derive(Copy, Clone)]
pub struct Ceiling {
    pub thinker: Thinker,
    pub kind: CeilingE,
    pub sector: SectorId,
    pub bottomheight: Fixed,
    pub topheight: Fixed,
    pub speed: Fixed,
    pub crush: bool,
    pub direction: Direction,
    pub tag: i32,
    pub olddirection: Direction,
}
// Placeholder passed to PCeilngState::spawn() -- every real field is set by
// the caller within a few lines of spawn() returning (do_ceiling, and
// p_saveg.rs's restore branch), so the caller overwrites these values first.
impl Default for Ceiling {
    fn default() -> Self {
        Self {
            thinker: Thinker {
                function: ThinkerFn::Unresolved,
            },
            kind: CeilingE::LowerToFloor,
            sector: SectorId(0),
            bottomheight: Fixed::ZERO,
            topheight: Fixed::ZERO,
            speed: Fixed::ZERO,
            crush: false,
            direction: Direction::Still,
            tag: 0,
            olddirection: Direction::Still,
        }
    }
}
#[derive(Copy, Clone)]
pub struct FloorMove {
    pub thinker: Thinker,
    pub kind: FloorE,
    pub crush: bool,
    pub sector: SectorId,
    pub direction: Direction,
    pub newspecial: i32,
    pub texture: i16,
    pub floordestheight: Fixed,
    pub speed: Fixed,
}
// Placeholder passed to PSpecState::spawn_floor() -- every real field is set
// by the caller within a few lines of spawn() returning (do_floor,
// build_stairs x2, the donut-overrun sites below, and p_saveg.rs's
// restore branch), so the caller overwrites these values first.
impl Default for FloorMove {
    fn default() -> Self {
        Self {
            thinker: Thinker {
                function: ThinkerFn::Unresolved,
            },
            kind: FloorE::LowerFloor,
            crush: false,
            sector: SectorId(0),
            direction: Direction::Still,
            newspecial: 0,
            texture: 0,
            floordestheight: Fixed::ZERO,
            speed: Fixed::ZERO,
        }
    }
}
pub static ANIMDEFS: [AnimDef; 22] = [
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"NUKAGE3\0\0"),
        startname: FixedCStr(*b"NUKAGE1\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"FWATER4\0\0"),
        startname: FixedCStr(*b"FWATER1\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"SWATER4\0\0"),
        startname: FixedCStr(*b"SWATER1\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"LAVA4\0\0\0\0"),
        startname: FixedCStr(*b"LAVA1\0\0\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"BLOOD3\0\0\0"),
        startname: FixedCStr(*b"BLOOD1\0\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"RROCK08\0\0"),
        startname: FixedCStr(*b"RROCK05\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"SLIME04\0\0"),
        startname: FixedCStr(*b"SLIME01\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"SLIME08\0\0"),
        startname: FixedCStr(*b"SLIME05\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: false,
        endname: FixedCStr(*b"SLIME12\0\0"),
        startname: FixedCStr(*b"SLIME09\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"BLODGR4\0\0"),
        startname: FixedCStr(*b"BLODGR1\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"SLADRIP3\0"),
        startname: FixedCStr(*b"SLADRIP1\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"BLODRIP4\0"),
        startname: FixedCStr(*b"BLODRIP1\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"FIREWALL\0"),
        startname: FixedCStr(*b"FIREWALA\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"GSTFONT3\0"),
        startname: FixedCStr(*b"GSTFONT1\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"FIRELAVA\0"),
        startname: FixedCStr(*b"FIRELAV3\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"FIREMAG3\0"),
        startname: FixedCStr(*b"FIREMAG1\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"FIREBLU2\0"),
        startname: FixedCStr(*b"FIREBLU1\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"ROCKRED3\0"),
        startname: FixedCStr(*b"ROCKRED1\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"BFALL4\0\0\0"),
        startname: FixedCStr(*b"BFALL1\0\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"SFALL4\0\0\0"),
        startname: FixedCStr(*b"SFALL1\0\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"WFALL4\0\0\0"),
        startname: FixedCStr(*b"WFALL1\0\0\0"),
        speed: 8,
    },
    AnimDef {
        istexture: true,
        endname: FixedCStr(*b"DBRAIN4\0\0"),
        startname: FixedCStr(*b"DBRAIN1\0\0"),
        speed: 8,
    },
];
pub fn init_pic_anims(
    p_spec: &mut PSpecState,
    r_data: &RDataState,
    w_wad: &WWadState,
) {
    p_spec.lastanim = 0;
    for def in &ANIMDEFS {
        let startname = def.startname.as_str();
        let endname = def.endname.as_str();
        let (picnum, basepic) = if def.istexture {
            if check_texture_num_for_name(r_data, &startname).is_none() {
                continue;
            }
            (
                texture_num_for_name(r_data, &endname),
                texture_num_for_name(r_data, &startname),
            )
        } else {
            if check_num_for_name(w_wad, &startname).is_none() {
                continue;
            }
            (
                flat_num_for_name(r_data, w_wad, &endname),
                flat_num_for_name(r_data, w_wad, &startname),
            )
        };
        let anim = &mut p_spec.anims[p_spec.lastanim];
        anim.picnum = picnum;
        anim.basepic = basepic;
        anim.istexture = def.istexture;
        anim.numpics = picnum - basepic + 1;
        if anim.numpics < 2 {
            error(&format!(
                "P_InitPicAnims: bad cycle from {startname} to {endname}",
            ));
        }
        anim.speed = def.speed;
        p_spec.lastanim += 1;
    }
}
pub fn get_side(
    p_setup: &mut PSetupState,
    current_sector: SectorId,
    line: i32,
    side: i32,
) -> SideId {
    let line_id = p_setup.sector_mut(current_sector).lines[line.idx()];
    let sidenum = p_setup.line(line_id).sidenum[side.idx()];
    sidenum.expect("line without that side")
}
pub fn get_sector(
    p_setup: &mut PSetupState,
    current_sector: SectorId,
    line: i32,
    side: i32,
) -> SectorId {
    let line_id = p_setup.sector_mut(current_sector).lines[line.idx()];
    let sidenum = p_setup.line(line_id).sidenum[side.idx()];
    p_setup.sides[sidenum.expect("line without that side").0 as usize].sector
}
pub fn two_sided(
    p_setup: &mut PSetupState,
    sector: SectorId,
    line: i32,
) -> bool {
    let sec = p_setup.sector_mut(sector);
    let line_id = sec.lines[line.idx()];
    p_setup.line(line_id).flags.contains(LineFlags::TWOSIDED)
}
pub fn get_next_sector(
    p_setup: &PSetupState,
    line: LineId,
    sec: SectorId,
) -> Option<SectorId> {
    let linev = p_setup.line(line);
    if !linev.flags.contains(LineFlags::TWOSIDED) {
        return None;
    }
    let front = linev.front_sector();
    if front == sec {
        return linev.backsector;
    }
    Some(front)
}
pub fn find_lowest_floor_surrounding(
    p_setup: &mut PSetupState,
    sec: SectorId,
) -> Fixed {
    let mut floor: Fixed = p_setup.sector_mut(sec).floorheight;
    let linecount = p_setup.sector_mut(sec).linecount;
    for i in 0..linecount.idx() {
        let check = p_setup.sector_mut(sec).lines[i];
        if let Some(other) = get_next_sector(p_setup, check, sec) {
            let other_floor = p_setup.sector_mut(other).floorheight;
            if other_floor < floor {
                floor = other_floor;
            }
        }
    }
    floor
}
pub fn find_highest_floor_surrounding(
    p_setup: &mut PSetupState,
    sec: SectorId,
) -> Fixed {
    let mut floor: Fixed = -(500) * FRACUNIT;
    let linecount = p_setup.sector_mut(sec).linecount;
    for i in 0..linecount.idx() {
        let check = p_setup.sector_mut(sec).lines[i];
        if let Some(other) = get_next_sector(p_setup, check, sec) {
            let other_floor = p_setup.sector_mut(other).floorheight;
            if other_floor > floor {
                floor = other_floor;
            }
        }
    }
    floor
}
pub fn find_next_highest_floor(
    p_setup: &mut PSetupState,
    sec: SectorId,
    currentheight: Fixed,
) -> Fixed {
    let mut height: Fixed = currentheight;
    let mut heightlist: [Fixed; 22] = [Fixed::ZERO; 22];
    let mut h: i32 = 0;
    let linecount = p_setup.sector_mut(sec).linecount;
    for i in 0..linecount.idx() {
        let check = p_setup.sector_mut(sec).lines[i];
        if let Some(other) = get_next_sector(p_setup, check, sec) {
            let other_floor = p_setup.sector_mut(other).floorheight;
            if other_floor > height {
                if h == MAX_ADJOINING_SECTORS + 1 {
                    height = other_floor;
                } else if h == MAX_ADJOINING_SECTORS + 2 {
                    error(
                        "Sector with more than 22 adjoining sectors. Vanilla will crash here",
                    );
                }
                heightlist[h.idx()] = other_floor;
                h += 1;
            }
        }
    }
    if h == 0 {
        return currentheight;
    }
    let mut min = heightlist[0];
    for i in 1..h {
        if heightlist[i.idx()] < min {
            min = heightlist[i.idx()];
        }
    }
    min
}
pub fn find_lowest_ceiling_surrounding(
    p_setup: &mut PSetupState,
    sec: SectorId,
) -> Fixed {
    let mut height: Fixed = Fixed(INT_MAX);
    let linecount = p_setup.sector_mut(sec).linecount;
    for i in 0..linecount.idx() {
        let check = p_setup.sector_mut(sec).lines[i];
        if let Some(other) = get_next_sector(p_setup, check, sec) {
            let other_ceiling = p_setup.sector_mut(other).ceilingheight;
            if other_ceiling < height {
                height = other_ceiling;
            }
        }
    }
    height
}
pub fn find_highest_ceiling_surrounding(
    p_setup: &mut PSetupState,
    sec: SectorId,
) -> Fixed {
    let mut height: Fixed = Fixed::ZERO;
    let linecount = p_setup.sector_mut(sec).linecount;
    for i in 0..linecount.idx() {
        let check = p_setup.sector_mut(sec).lines[i];
        if let Some(other) = get_next_sector(p_setup, check, sec) {
            let other_ceiling = p_setup.sector_mut(other).ceilingheight;
            if other_ceiling > height {
                height = other_ceiling;
            }
        }
    }
    height
}
/// The next sector after `start` (`-1` to begin) that carries the same tag as
/// `line`.
pub fn find_sector_from_line_tag(
    p_setup: &PSetupState,
    line: LineId,
    start: i32,
) -> Option<i32> {
    let line_tag = p_setup.line(line).tag;
    (start + 1..p_setup.numsectors)
        .find(|&i| p_setup.sectors[i.idx()].tag == line_tag)
}
/// The sectors that carry the same tag as `line`, in map order.
pub fn sectors_with_line_tag(
    p_setup: &PSetupState,
    line: LineId,
) -> Vec<SectorId> {
    let mut found = Vec::new();
    let mut next = -1;
    while let Some(i) = find_sector_from_line_tag(p_setup, line, next) {
        found.push(SectorId(i.cast_unsigned()));
        next = i;
    }
    found
}
pub fn find_min_surrounding_light(
    p_setup: &mut PSetupState,
    sector: SectorId,
    max: i32,
) -> i32 {
    let mut min = max;
    let linecount = p_setup.sector_mut(sector).linecount;
    for i in 0..linecount.idx() {
        let line = p_setup.sector_mut(sector).lines[i];
        if let Some(check) = get_next_sector(p_setup, line, sector) {
            let light = i32::from(p_setup.sector_mut(check).lightlevel);
            if light < min {
                min = light;
            }
        }
    }
    min
}
pub fn cross_special_line(
    state: &mut GameState,
    linenum: i32,
    side: i32,
    thing: MobjId,
) {
    let line = LineId(linenum.cast_unsigned());
    let special = state.world.p_setup.line(line).special;
    let by_player = state.world.p_mobj.mo(thing).player.is_some();
    if !by_player {
        // Missiles set off zero lines, and monsters only a few kinds.
        if matches!(
            state.world.p_mobj.mo(thing).kind,
            MobjType::Rocket
                | MobjType::Plasma
                | MobjType::Bfg
                | MobjType::Troopshot
                | MobjType::Headshot
                | MobjType::Bruisershot
        ) {
            return;
        }
        if !matches!(special, 39 | 97 | 125 | 126 | 4 | 10 | 88) {
            return;
        }
    }
    let Some(rule) = walk_rule(special) else {
        return;
    };
    if rule.monsters_only && by_player {
        return;
    }
    for effect in rule.effects {
        effect.run(state, line, side, thing);
    }
    if rule.clears {
        state.world.p_setup.line_mut(line).special = 0;
    }
}
pub fn shoot_special_line(state: &mut GameState, thing: MobjId, line: LineId) {
    let special = state.world.p_setup.line(line).special;
    if state.world.p_mobj.mo(thing).player.is_none() && i32::from(special) != 46
    {
        return;
    }
    match i32::from(special) {
        24 => {
            do_floor(state, line, FloorE::RaiseFloor);
            change_switch_texture(state, line, false);
        }
        46 => {
            do_door(state, line, VldoorE::Open);
            change_switch_texture(state, line, true);
        }
        47 => {
            do_plat(state, line, PlattypeE::RaiseToNearestAndChange, 0);
            change_switch_texture(state, line, false);
        }
        _ => {}
    }
}
pub fn player_in_special_sector(state: &mut GameState, player: PlayerId) {
    let player_mo = state.game.g_game.player_mut(player).mobj();
    let (subsector, mo_z) = {
        let m = state.world.p_mobj.mo(player_mo);
        (m.subsector, m.z)
    };
    let sector_id = state.world.p_setup.subsectors[subsector.0 as usize].sector;
    let (floorheight, special) = {
        let s = state.world.p_setup.sector_mut(sector_id);
        (s.floorheight, s.special)
    };
    if mo_z != floorheight {
        return;
    }
    match i32::from(special) {
        5 => {
            if state.game.g_game.player_mut(player).powers[PowerType::Ironfeet]
                == 0
                && state.world.p_tick.leveltime & 0x1f == 0
            {
                damage_mobj(state, player_mo, None, None, 10);
            }
        }
        7 => {
            if state.game.g_game.player_mut(player).powers[PowerType::Ironfeet]
                == 0
                && state.world.p_tick.leveltime & 0x1f == 0
            {
                damage_mobj(state, player_mo, None, None, 5);
            }
        }
        16 | 4 => {
            if (state.game.g_game.player_mut(player).powers
                [PowerType::Ironfeet]
                == 0
                || p_random(&mut state.world.m_random) < 5)
                && state.world.p_tick.leveltime & 0x1f == 0
            {
                damage_mobj(state, player_mo, None, None, 20);
            }
        }
        9 => {
            state.game.g_game.player_mut(player).secretcount += 1;
            state.world.p_setup.sector_mut(sector_id).special = 0;
        }
        11 => {
            state.game.g_game.player_mut(player).cheats &= !CheatFlags::GODMODE;
            if state.world.p_tick.leveltime & 0x1f == 0 {
                damage_mobj(state, player_mo, None, None, 20);
            }
            if state.game.g_game.player_mut(player).health <= 10 {
                exit_level(&mut state.game.g_game);
            }
        }
        _ => {
            error(&format!(
                "P_PlayerInSpecialSector: unknown special {}",
                i32::from(special),
            ));
        }
    }
}
pub fn update_specials(state: &mut GameState) {
    if state.world.p_spec.level_timer {
        state.world.p_spec.level_time_count -= 1;
        if state.world.p_spec.level_time_count == 0 {
            exit_level(&mut state.game.g_game);
        }
    }
    for anim_idx in 0..state.world.p_spec.lastanim {
        let anim = &state.world.p_spec.anims[anim_idx];
        for i in anim.basepic..anim.basepic + anim.numpics {
            let pic: i32 = anim.basepic
                + (state.world.p_tick.leveltime / anim.speed + i)
                    % anim.numpics;
            if anim.istexture {
                state.render.r_data.texturetranslation[i.idx()] = pic;
            } else {
                state.render.r_data.flattranslation[i.idx()] = pic;
            }
        }
    }
    for i in 0..state.world.p_spec.numlinespecials.idx() {
        let line: LineId = state.world.p_spec.linespeciallist[i];
        let linev = state.world.p_setup.line(line);
        if i32::from(linev.special) == 48 {
            state.world.p_setup.sides[linev.front_side().0 as usize]
                .textureoffset += FRACUNIT;
        }
    }
    for i in 0..MAXBUTTONS {
        if state.world.p_switch.buttonlist[i].btimer != 0 {
            state.world.p_switch.buttonlist[i].btimer -= 1;
            if state.world.p_switch.buttonlist[i].btimer == 0 {
                let button_line_id = state.world.p_switch.buttonlist[i].line;
                match state.world.p_switch.buttonlist[i].position {
                    BWhere::Top => {
                        state.world.p_setup.sides[state.world.p_setup.lines
                            [button_line_id.0 as usize]
                            .front_side()
                            .0
                            as usize]
                            .toptexture =
                            state.world.p_switch.buttonlist[i].btexture as i16;
                    }
                    BWhere::Middle => {
                        state.world.p_setup.sides[state.world.p_setup.lines
                            [button_line_id.0 as usize]
                            .front_side()
                            .0
                            as usize]
                            .midtexture =
                            state.world.p_switch.buttonlist[i].btexture as i16;
                    }
                    BWhere::Bottom => {
                        state.world.p_setup.sides[state.world.p_setup.lines
                            [button_line_id.0 as usize]
                            .front_side()
                            .0
                            as usize]
                            .bottomtexture =
                            state.world.p_switch.buttonlist[i].btexture as i16;
                    }
                }
                s_start_sound(
                    state,
                    SoundOrigin::Sector(
                        state.world.p_switch.buttonlist[i].soundorg,
                    ),
                    SfxName::Swtchn,
                );
                state.world.p_switch.buttonlist[i] = EMPTY_BUTTON;
            }
        }
    }
}
fn donut_overrun(state: &mut GameState) -> (Fixed, i16) {
    if state.world.p_spec.donut_overrun_first {
        state.world.p_spec.donut_overrun_first = false;
        state.world.p_spec.donut_overrun_tmp_s3_floorheight =
            Fixed(DONUT_FLOORHEIGHT_DEFAULT);
        state.world.p_spec.donut_overrun_tmp_s3_floorpic =
            DONUT_FLOORPIC_DEFAULT;
        if let Some((floorheight, floorpic)) = &state.game.options.donut {
            let mut height = state
                .world
                .p_spec
                .donut_overrun_tmp_s3_floorheight
                .to_bits();
            str_to_int(floorheight, &mut height);
            state.world.p_spec.donut_overrun_tmp_s3_floorheight = Fixed(height);
            str_to_int(
                floorpic,
                &mut state.world.p_spec.donut_overrun_tmp_s3_floorpic,
            );
            if state.world.p_spec.donut_overrun_tmp_s3_floorpic
                >= state.render.r_data.numflats
            {
                doom_eprintln!(
                    state.io.platform,
                    "DonutOverrun: The second parameter for \"-donut\" switch should be greater than 0 and less than number of flats ({}). Using default value ({}) instead. ",
                    state.render.r_data.numflats,
                    DONUT_FLOORPIC_DEFAULT,
                );
                state.world.p_spec.donut_overrun_tmp_s3_floorpic =
                    DONUT_FLOORPIC_DEFAULT;
            }
        }
    }
    (
        state.world.p_spec.donut_overrun_tmp_s3_floorheight,
        state.world.p_spec.donut_overrun_tmp_s3_floorpic as i16,
    )
}
pub fn do_donut(state: &mut GameState, line: LineId) -> bool {
    let mut rtn = false;
    for sector in sectors_with_line_tag(&state.world.p_setup, line) {
        let s1 = sector;
        if state.world.p_setup.sector_mut(s1).specialdata.is_some() {
            continue;
        }
        rtn = true;
        let first_line = state.world.p_setup.sector_mut(s1).lines[0];
        let Some(s2) = get_next_sector(&state.world.p_setup, first_line, s1)
        else {
            doom_eprintln!(
                state.io.platform,
                "EV_DoDonut: linedef had no second sidedef! Unexpected behavior may occur in Vanilla Doom. "
            );
            break;
        };
        let linecount = state.world.p_setup.sector_mut(s2).linecount;
        for i in 0..linecount.idx() {
            let s2_line_id = state.world.p_setup.sector_mut(s2).lines[i];
            let s3 = state.world.p_setup.line(s2_line_id).backsector;
            if s3 == Some(s1) {
                continue;
            }
            let (s3_floorheight, s3_floorpic) = if let Some(id) = s3 {
                let s3 = state.world.p_setup.sector_mut(id);
                (s3.floorheight, s3.floorpic)
            } else {
                doom_eprintln!(
                    state.io.platform,
                    "EV_DoDonut: WARNING: emulating buffer overrun due to NULL back sector. Unexpected behavior may occur in Vanilla Doom."
                );
                donut_overrun(state)
            };
            let mut floor = FloorMove::default();
            floor.thinker.function = ThinkerFn::Floor(move_floor);
            floor.kind = FloorE::DonutRaise;
            floor.crush = false;
            floor.direction = Direction::Up;
            floor.sector = s2;
            floor.speed = FLOORSPEED / 2;
            floor.texture = s3_floorpic;
            floor.newspecial = 0;
            floor.floordestheight = s3_floorheight;
            let floor_arena_id = state.world.p_spec.spawn_floor(floor);
            let floor_id = add_thinker(
                &mut state.world.p_tick,
                ThinkerPayload::Floor(floor_arena_id),
                ThinkerKind::Floor,
            );
            state.world.p_setup.sector_mut(s2).specialdata =
                Some(SectorSpecial::Floor(floor_id));
            let mut floor = FloorMove::default();
            floor.thinker.function = ThinkerFn::Floor(move_floor);
            floor.kind = FloorE::LowerFloor;
            floor.crush = false;
            floor.direction = Direction::Down;
            floor.sector = s1;
            floor.speed = FLOORSPEED / 2;
            floor.floordestheight = s3_floorheight;
            let floor_arena_id = state.world.p_spec.spawn_floor(floor);
            let floor_id = add_thinker(
                &mut state.world.p_tick,
                ThinkerPayload::Floor(floor_arena_id),
                ThinkerKind::Floor,
            );
            state.world.p_setup.sector_mut(s1).specialdata =
                Some(SectorSpecial::Floor(floor_id));
            break;
        }
    }
    rtn
}
pub fn spawn_specials(state: &mut GameState) {
    if state.game.g_game.timelimit > 0 && state.game.g_game.deathmatch != 0 {
        state.world.p_spec.level_timer = true;
        state.world.p_spec.level_time_count =
            state.game.g_game.timelimit * 60 * TICRATE;
    } else {
        state.world.p_spec.level_timer = false;
    }
    for i in 0..state.world.p_setup.numsectors {
        let secid = SectorId(i.cast_unsigned());
        let special = state.world.p_setup.sector_mut(secid).special;
        if special != 0 {
            match i32::from(special) {
                1 => {
                    spawn_light_flash(&mut state.world, secid);
                }
                2 => {
                    spawn_strobe_flash(&mut state.world, secid, FASTDARK, 0);
                }
                3 => {
                    spawn_strobe_flash(&mut state.world, secid, SLOWDARK, 0);
                }
                4 => {
                    spawn_strobe_flash(&mut state.world, secid, FASTDARK, 0);
                    state.world.p_setup.sector_mut(secid).special = 4;
                }
                8 => {
                    spawn_glowing_light(
                        &mut state.world.p_lights,
                        &mut state.world.p_setup,
                        &mut state.world.p_tick,
                        secid,
                    );
                }
                9 => {
                    state.game.g_game.totalsecret += 1;
                }
                10 => {
                    spawn_door_close_in30(
                        &mut state.world.p_doors,
                        &mut state.world.p_setup,
                        &mut state.world.p_tick,
                        secid,
                    );
                }
                12 => {
                    spawn_strobe_flash(&mut state.world, secid, SLOWDARK, 1);
                }
                13 => {
                    spawn_strobe_flash(&mut state.world, secid, FASTDARK, 1);
                }
                14 => {
                    spawn_door_raise_in5_mins(
                        &mut state.world.p_doors,
                        &mut state.world.p_setup,
                        &mut state.world.p_tick,
                        secid,
                    );
                }
                17 => {
                    spawn_fire_flicker(
                        &mut state.world.p_lights,
                        &mut state.world.p_setup,
                        &mut state.world.p_tick,
                        secid,
                    );
                }
                _ => {}
            }
        }
    }
    state.world.p_spec.numlinespecials = 0;
    for i in 0..state.world.p_setup.numlines {
        if i32::from(state.world.p_setup.lines[i.idx()].special) == 48 {
            if i32::from(state.world.p_spec.numlinespecials) >= MAXLINEANIMS {
                error(
                    "Too many scrolling wall linedefs! (Vanilla limit is 64)",
                );
            }
            state.world.p_spec.linespeciallist
                [state.world.p_spec.numlinespecials.idx()] =
                LineId(i.cast_unsigned());
            state.world.p_spec.numlinespecials += 1;
        }
    }
    for ceiling in state
        .world
        .p_ceilng
        .activeceilings
        .iter_mut()
        .take(MAXCEILINGS)
    {
        *ceiling = None;
    }
    for plat in state.world.p_plats.activeplats.iter_mut().take(MAXPLATS) {
        *plat = None;
    }
    for button in state.world.p_switch.buttonlist.iter_mut().take(MAXBUTTONS) {
        *button = EMPTY_BUTTON;
    }
}
