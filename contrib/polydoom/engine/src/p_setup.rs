use crate::d_mode::GameMode;
use crate::d_player::PlayerId;
use crate::doomdef::MAXPLAYERS;
use crate::enum_array::EnumArray;
use crate::filesystem::DoomFileSystem;
use crate::fixed_cstr::FixedCStr;
use crate::g_game::death_match_spawn_player;
use crate::game_state::GameState;
use crate::i_system::get_memory_value;
use crate::i_system::ISystemState;
use crate::index::ToIndex;
use crate::le::le_i16;
use crate::m_bbox::add_to_box;
use crate::m_bbox::clear_box;
use crate::m_bbox::BBox;
use crate::m_bbox::BoxIndex;
use crate::m_fixed::fixed_div;
use crate::m_fixed::Fixed;
use crate::m_fixed::FRACUNIT;
use crate::options::Options;
use crate::p_mobj::spawn_map_thing;
use crate::p_mobj::LineFlags;
use crate::p_mobj::{
    DegenMobj, Line, MapThing, MobjId, Sector, SlopeType, Subsector, Thinker, ThinkerFn, Vertex,
};
use crate::p_spec::init_pic_anims;
use crate::p_spec::spawn_specials;
use crate::platform::DoomPlatform;
use crate::w_wad::LumpNum;
use crate::w_wad::WWadState;

use crate::p_switch::init_switch_list;
use crate::p_tick::init_thinkers;
use crate::r_data::flat_num_for_name;
use crate::r_data::precache_level;
use crate::r_data::texture_num_for_name;
use crate::r_defs::{Node, Seg, Side};
use crate::r_things::init_sprites;
use crate::s_sound::s_start;
use crate::tables::Angle;
use crate::w_wad::get_num_for_name;
use crate::w_wad::lump_bytes;
use crate::w_wad::lump_length;
use crate::w_wad::read_lump;
use crate::w_wad::release_lump_num;
use alloc::vec::Vec;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct SectorId(pub u32);
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct SideId(pub u32);
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct SubsectorId(pub u32);
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct VertexId(pub u32);
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct LineId(pub u32);
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct SegId(pub u32);

pub const ZERO_LINE: Line = Line {
    v1: VertexId(0),
    v2: VertexId(0),
    dx: Fixed::ZERO,
    dy: Fixed::ZERO,
    flags: LineFlags::empty(),
    special: 0,
    tag: 0,
    sidenum: [None; 2],
    bbox: BBox::new([Fixed::ZERO; 4]),
    slopetype: SlopeType::Horizontal,
    frontsector: None,
    backsector: None,
    validcount: 0,
};

pub const ZERO_SECTOR: Sector = Sector {
    floorheight: Fixed::ZERO,
    ceilingheight: Fixed::ZERO,
    floorpic: 0,
    ceilingpic: 0,
    lightlevel: 0,
    special: 0,
    tag: 0,
    soundtraversed: 0,
    soundtarget: None,
    blockbox: EnumArray::new([0; 4]),
    soundorg: DegenMobj {
        thinker: Thinker {
            function: ThinkerFn::Paused,
        },
        x: Fixed::ZERO,
        y: Fixed::ZERO,
        z: Fixed::ZERO,
    },
    validcount: 0,
    thinglist: None,
    specialdata: None,
    linecount: 0,
    lines: Vec::new(),
};

pub struct PSetupState {
    /// The counter that marks a line or sector as already visited during one traversal (the C
    /// `validcount`); shared by the map code and the renderer.
    pub validcount: i32,
    pub numvertexes: i32,
    pub vertexes: Vec<Vertex>,
    pub numsegs: i32,
    pub segs: Vec<Seg>,
    pub numsectors: i32,
    pub sectors: Vec<Sector>,
    pub numsubsectors: i32,
    pub subsectors: Vec<Subsector>,
    pub numnodes: i32,
    pub nodes: Vec<Node>,
    pub numlines: i32,
    pub lines: Vec<Line>,
    pub numsides: i32,
    pub sides: Vec<Side>,
    pub totallines: i32,
    pub bmapwidth: i32,
    pub bmapheight: i32,
    pub blockmaplump: Vec<i16>,
    pub bmaporgx: Fixed,
    pub bmaporgy: Fixed,
    pub blocklinks: Vec<Option<MobjId>>,
    pub rejectmatrix: Vec<u8>,
    pub deathmatchstarts: [MapThing; 10],
    pub deathmatch_p: usize,
    pub playerstarts: [MapThing; MAXPLAYERS],
    pub null_sector_id: Option<SectorId>,
    pub junk_line_id: Option<LineId>,
}

impl Default for PSetupState {
    fn default() -> Self {
        Self {
            validcount: 1,
            numvertexes: 0,
            vertexes: Vec::new(),
            numsegs: 0,
            segs: Vec::new(),
            numsectors: 0,
            sectors: Vec::new(),
            numsubsectors: 0,
            subsectors: Vec::new(),
            numnodes: 0,
            nodes: Vec::new(),
            numlines: 0,
            lines: Vec::new(),
            numsides: 0,
            sides: Vec::new(),
            totallines: 0,
            bmapwidth: 0,
            bmapheight: 0,
            blockmaplump: Vec::new(),
            bmaporgx: Fixed::ZERO,
            bmaporgy: Fixed::ZERO,
            blocklinks: Vec::new(),
            rejectmatrix: Vec::new(),
            deathmatchstarts: [MapThing {
                x: 0,
                y: 0,
                angle: 0,
                kind: 0,
                options: 0,
            }; 10],
            deathmatch_p: 0,
            playerstarts: [MapThing {
                x: 0,
                y: 0,
                angle: 0,
                kind: 0,
                options: 0,
            }; MAXPLAYERS],
            null_sector_id: None,
            junk_line_id: None,
        }
    }
}

impl PSetupState {
    pub fn sector(&self, id: SectorId) -> &Sector {
        &self.sectors[id.0 as usize]
    }
    pub fn sector_mut(&mut self, id: SectorId) -> &mut Sector {
        &mut self.sectors[id.0 as usize]
    }
    pub fn side(&self, id: SideId) -> &Side {
        &self.sides[id.0 as usize]
    }
    pub fn side_mut(&mut self, id: SideId) -> &mut Side {
        &mut self.sides[id.0 as usize]
    }
    pub fn subsector(&self, id: SubsectorId) -> Subsector {
        self.subsectors[id.0 as usize]
    }
    pub fn vertex(&self, id: VertexId) -> Vertex {
        self.vertexes[id.0 as usize]
    }
    pub fn line_mut(&mut self, id: LineId) -> &mut Line {
        &mut self.lines[id.0 as usize]
    }
    pub fn line(&self, id: LineId) -> Line {
        self.lines[id.0 as usize]
    }
    /// Returns a `LineId` for a scratch line that isn't part of the map,
    /// with only `.tag` set -- for vanilla Doom's "tag 666/667 boss death
    /// trigger" idiom, which calls `do_door/do_floor` with a fabricated
    /// line that exists only to carry a tag for `find_sector_from_line_tag` to
    /// match against. One slot is reused across all such calls; they never
    /// overlap (each EV_* call fully finishes before the next one reuses it).
    pub fn junk_line(&mut self, tag: i16) -> LineId {
        let id = if let Some(id) = self.junk_line_id {
            id
        } else {
            let id = LineId(self.lines.len() as u32);
            self.lines.push(ZERO_LINE);
            self.junk_line_id = Some(id);
            id
        };
        self.lines[id.0 as usize].tag = tag;
        id
    }
    pub fn seg_mut(&mut self, id: SegId) -> &mut Seg {
        &mut self.segs[id.0 as usize]
    }
    pub fn seg(&self, id: SegId) -> Seg {
        self.segs[id.0 as usize]
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
#[expect(
    dead_code,
    reason = "the enum mirrors a C index table, and every variant keeps its place in that order"
)]
pub enum MapLump {
    Label,
    Things,
    Linedefs,
    Sidedefs,
    Vertexes,
    Segs,
    Ssectors,
    Nodes,
    Sectors,
    Reject,
    Blockmap,
}
/// Bounds-checked little-endian reader over a map lump's raw bytes.
struct LumpReader {
    data: alloc::rc::Rc<[u8]>,
    pos: usize,
}
impl LumpReader {
    fn new(state: &mut GameState, lump: LumpNum) -> Self {
        Self {
            data: lump_bytes(&*state.assets.fs, &mut state.assets.w_wad, lump),
            pos: 0,
        }
    }

    fn i16(&mut self) -> i16 {
        let value = i16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        value
    }

    fn u16(&mut self) -> u16 {
        self.i16().cast_unsigned()
    }

    fn name8(&mut self) -> FixedCStr<8> {
        let name = FixedCStr::<8>::from_bytes(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        name
    }
}
const MAPVERTEX_SIZE: usize = 4;
const MAPSIDEDEF_SIZE: usize = 30;
const MAPLINEDEF_SIZE: usize = 14;
const MAPSECTOR_SIZE: usize = 26;
const MAPSUBSECTOR_SIZE: usize = 4;
const MAPSEG_SIZE: usize = 12;
const MAPNODE_SIZE: usize = 28;
const MAPTHING_SIZE: usize = 10;
pub fn load_vertexes(state: &mut GameState, lump: LumpNum) {
    let numvertexes = (lump_length(&state.assets.w_wad, lump).idx() / MAPVERTEX_SIZE) as i32;
    state.world.p_setup.numvertexes = numvertexes;
    state.world.p_setup.vertexes = Vec::with_capacity(numvertexes.idx());
    let mut reader = LumpReader::new(state, lump);
    for _ in 0..numvertexes {
        let x = i32::from(reader.i16());
        let y = i32::from(reader.i16());
        state.world.p_setup.vertexes.push(Vertex {
            x: Fixed::from_int(x),
            y: Fixed::from_int(y),
        });
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn get_sector_at_null_address(
    i_system: &mut ISystemState,
    options: &Options,
    p_setup: &mut PSetupState,
) -> SectorId {
    if let Some(id) = p_setup.null_sector_id {
        return id;
    }
    let mut sentinel = ZERO_SECTOR;
    if let Some(value) = get_memory_value(i_system, options, 0, 4) {
        sentinel.floorheight = Fixed(value as i32);
    }
    if let Some(value) = get_memory_value(i_system, options, 4, 4) {
        sentinel.ceilingheight = Fixed(value as i32);
    }
    let id = SectorId(p_setup.sectors.len() as u32);
    p_setup.sectors.push(sentinel);
    p_setup.null_sector_id = Some(id);
    id
}
pub fn load_segs(state: &mut GameState, lump: LumpNum) {
    let numsegs = (lump_length(&state.assets.w_wad, lump).idx() / MAPSEG_SIZE) as i32;
    state.world.p_setup.numsegs = numsegs;
    state.world.p_setup.segs = Vec::with_capacity(numsegs.idx());
    let mut reader = LumpReader::new(state, lump);
    for _ in 0..numsegs {
        let v1 = VertexId(i32::from(reader.i16()).cast_unsigned());
        let v2 = VertexId(i32::from(reader.i16()).cast_unsigned());
        let seg_angle = Angle((i32::from(reader.i16()) << 16).cast_unsigned());
        let linedef = i32::from(reader.i16());
        let side = i32::from(reader.i16());
        let seg_offset = i32::from(reader.i16()) << 16;
        let seg_linedef = LineId(linedef.cast_unsigned());
        let ldef = state.world.p_setup.line(seg_linedef);
        let seg_sidenum = ldef.sidenum[side.idx()]
            .expect("seg on a line without that side")
            .0;
        let frontsector = Some(state.world.p_setup.sides[seg_sidenum as usize].sector);
        let backsector = if ldef.flags.contains(LineFlags::TWOSIDED) {
            let other = ldef.sidenum[(side ^ 1).idx()]
                .filter(|other| other.0 < state.world.p_setup.numsides.cast_unsigned());
            Some(match other {
                Some(other) => state.world.p_setup.sides[other.0 as usize].sector,
                None => get_sector_at_null_address(
                    &mut state.io.i_system,
                    &state.game.options,
                    &mut state.world.p_setup,
                ),
            })
        } else {
            None
        };
        state.world.p_setup.segs.push(Seg {
            v1,
            v2,
            offset: Fixed(seg_offset),
            angle: seg_angle,
            sidedef: SideId(seg_sidenum),
            linedef: seg_linedef,
            frontsector,
            backsector,
        });
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn load_subsectors(state: &mut GameState, lump: LumpNum) {
    let numsubsectors = (lump_length(&state.assets.w_wad, lump).idx() / MAPSUBSECTOR_SIZE) as i32;
    state.world.p_setup.numsubsectors = numsubsectors;
    state.world.p_setup.subsectors = Vec::with_capacity(numsubsectors.idx());
    let mut reader = LumpReader::new(state, lump);
    for _ in 0..numsubsectors {
        let numsegs = reader.i16();
        let firstseg = reader.i16();
        state.world.p_setup.subsectors.push(Subsector {
            sector: SectorId(0),
            numlines: numsegs,
            firstline: firstseg,
        });
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn load_sectors(state: &mut GameState, lump: LumpNum) {
    let numsectors = (lump_length(&state.assets.w_wad, lump).idx() / MAPSECTOR_SIZE) as i32;
    state.world.p_setup.numsectors = numsectors;
    state.world.p_setup.sectors = vec![ZERO_SECTOR; numsectors.idx()];
    let mut reader = LumpReader::new(state, lump);
    for i in 0..numsectors.idx() {
        let floorheight = reader.i16();
        let ceilingheight = reader.i16();
        let floorpic_name = reader.name8();
        let ceilingpic_name = reader.name8();
        let lightlevel = reader.i16();
        let special = reader.i16();
        let tag = reader.i16();
        let floorpic = flat_num_for_name(
            &state.render.r_data,
            &state.assets.w_wad,
            &floorpic_name.as_str(),
        ) as i16;
        let ceilingpic = flat_num_for_name(
            &state.render.r_data,
            &state.assets.w_wad,
            &ceilingpic_name.as_str(),
        ) as i16;
        let ss = &mut state.world.p_setup.sectors[i];
        ss.floorheight = Fixed::from_int(i32::from(floorheight));
        ss.ceilingheight = Fixed::from_int(i32::from(ceilingheight));
        ss.floorpic = floorpic;
        ss.ceilingpic = ceilingpic;
        ss.lightlevel = lightlevel;
        ss.special = special;
        ss.tag = tag;
        ss.thinglist = None;
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn load_nodes(state: &mut GameState, lump: LumpNum) {
    state.world.p_setup.numnodes =
        (lump_length(&state.assets.w_wad, lump).idx() / MAPNODE_SIZE) as i32;
    state.world.p_setup.nodes = Vec::with_capacity(state.world.p_setup.numnodes.idx());
    let mut reader = LumpReader::new(state, lump);
    for _ in 0..state.world.p_setup.numnodes {
        let mut no = Node {
            x: Fixed::from_int(i32::from(reader.i16())),
            y: Fixed::from_int(i32::from(reader.i16())),
            dx: Fixed::from_int(i32::from(reader.i16())),
            dy: Fixed::from_int(i32::from(reader.i16())),
            bbox: [BBox::new([Fixed::ZERO; 4]); 2],
            children: [0; 2],
        };
        for j in 0..2 {
            for k in 0..4 {
                no.bbox[j][k] = Fixed::from_int(i32::from(reader.i16()));
            }
        }
        for j in 0..2 {
            no.children[j] = reader.u16();
        }
        state.world.p_setup.nodes.push(no);
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn load_things(state: &mut GameState, lump: LumpNum) {
    let numthings = (lump_length(&state.assets.w_wad, lump).idx() / MAPTHING_SIZE) as i32;
    let mut reader = LumpReader::new(state, lump);
    for _ in 0..numthings {
        let spawnthing = MapThing {
            x: reader.i16(),
            y: reader.i16(),
            angle: reader.i16(),
            kind: reader.i16(),
            options: reader.i16(),
        };
        let spawn = !(state.game.doomstat.gamemode != GameMode::Commercial
            && matches!(
                spawnthing.kind,
                64 | 88 | 89 | 69 | 67 | 71 | 65 | 66 | 68 | 84
            ));
        if !spawn {
            break;
        }
        spawn_map_thing(state, spawnthing);
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn load_line_defs(state: &mut GameState, lump: LumpNum) {
    state.world.p_setup.numlines =
        (lump_length(&state.assets.w_wad, lump).idx() / MAPLINEDEF_SIZE) as i32;
    state.world.p_setup.lines = vec![ZERO_LINE; state.world.p_setup.numlines.idx()];
    let mut reader = LumpReader::new(state, lump);
    for i in 0..state.world.p_setup.numlines.idx() {
        let mut ld = state.world.p_setup.lines[i];
        ld.v1 = VertexId(i32::from(reader.i16()).cast_unsigned());
        ld.v2 = VertexId(i32::from(reader.i16()).cast_unsigned());
        ld.flags = LineFlags::from_bits_retain(reader.i16());
        ld.special = reader.i16();
        ld.tag = reader.i16();
        let v1 = state.world.p_setup.vertex(ld.v1);
        let v2 = state.world.p_setup.vertex(ld.v2);
        ld.dx = v2.x - v1.x;
        ld.dy = v2.y - v1.y;
        if ld.dx == Fixed::ZERO {
            ld.slopetype = SlopeType::Vertical;
        } else if ld.dy == Fixed::ZERO {
            ld.slopetype = SlopeType::Horizontal;
        } else if fixed_div(ld.dy, ld.dx) > Fixed::ZERO {
            ld.slopetype = SlopeType::Positive;
        } else {
            ld.slopetype = SlopeType::Negative;
        }
        if v1.x < v2.x {
            ld.bbox[BoxIndex::Left] = v1.x;
            ld.bbox[BoxIndex::Right] = v2.x;
        } else {
            ld.bbox[BoxIndex::Left] = v2.x;
            ld.bbox[BoxIndex::Right] = v1.x;
        }
        if v1.y < v2.y {
            ld.bbox[BoxIndex::Bottom] = v1.y;
            ld.bbox[BoxIndex::Top] = v2.y;
        } else {
            ld.bbox[BoxIndex::Bottom] = v2.y;
            ld.bbox[BoxIndex::Top] = v1.y;
        }
        for n in 0..2 {
            let raw = reader.i16();
            ld.sidenum[n] = (raw != -1).then_some(SideId(i32::from(raw).cast_unsigned()));
        }
        ld.frontsector =
            ld.sidenum[0].map(|side| state.world.p_setup.sides[side.0 as usize].sector);
        ld.backsector = ld.sidenum[1].map(|side| state.world.p_setup.sides[side.0 as usize].sector);
        state.world.p_setup.lines[i] = ld;
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn load_side_defs(state: &mut GameState, lump: LumpNum) {
    let numsides = (lump_length(&state.assets.w_wad, lump).idx() / MAPSIDEDEF_SIZE) as i32;
    state.world.p_setup.numsides = numsides;
    state.world.p_setup.sides = Vec::with_capacity(numsides.idx());
    let mut reader = LumpReader::new(state, lump);
    for _ in 0..numsides {
        let textureoffset = reader.i16();
        let rowoffset = reader.i16();
        let toptexture = reader.name8();
        let bottomtexture = reader.name8();
        let midtexture = reader.name8();
        let sector = reader.i16();
        let sd = Side {
            textureoffset: Fixed::from_int(i32::from(textureoffset)),
            rowoffset: Fixed::from_int(i32::from(rowoffset)),
            toptexture: texture_num_for_name(&state.render.r_data, &toptexture.as_str()) as i16,
            bottomtexture: texture_num_for_name(&state.render.r_data, &bottomtexture.as_str())
                as i16,
            midtexture: texture_num_for_name(&state.render.r_data, &midtexture.as_str()) as i16,
            sector: SectorId(i32::from(sector).cast_unsigned()),
        };
        state.world.p_setup.sides.push(sd);
    }
    release_lump_num(&state.assets.w_wad, lump);
}
pub fn load_block_map(
    fs: &dyn DoomFileSystem,
    p_setup: &mut PSetupState,
    w_wad: &WWadState,
    lump: LumpNum,
) {
    let lumplen: i32 = lump_length(w_wad, lump);
    let mut raw = vec![0u8; lumplen.idx()];
    read_lump(w_wad, fs, lump, &mut raw);
    p_setup.blockmaplump = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| le_i16(c, 0))
        .collect();
    p_setup.bmaporgx = Fixed::from_int(i32::from(p_setup.blockmaplump[0]));
    p_setup.bmaporgy = Fixed::from_int(i32::from(p_setup.blockmaplump[1]));
    p_setup.bmapwidth = i32::from(p_setup.blockmaplump[2]);
    p_setup.bmapheight = i32::from(p_setup.blockmaplump[3]);
    p_setup.blocklinks = vec![None; p_setup.bmapwidth.idx() * p_setup.bmapheight.idx()];
}
pub fn group_lines(p_setup: &mut PSetupState) {
    let mut bbox = BBox::new([Fixed::ZERO; 4]);
    for i in 0..p_setup.numsubsectors.idx() {
        let firstline = p_setup.subsectors[i].firstline;
        let seg_sidedef = p_setup.segs[firstline.idx()].sidedef;
        p_setup.subsectors[i].sector = p_setup.sides[seg_sidedef.0 as usize].sector;
    }
    p_setup.totallines = 0;
    for i in 0..p_setup.numlines.idx() {
        p_setup.totallines += 1;
        let li = p_setup.lines[i];
        let front_id = li.front_sector();
        p_setup.sector_mut(front_id).linecount += 1;
        if let Some(back_id) = li.backsector.filter(|&b| Some(b) != li.frontsector) {
            p_setup.sector_mut(back_id).linecount += 1;
            p_setup.totallines += 1;
        }
    }
    for i in 0..p_setup.numsectors.idx() {
        let sec = &mut p_setup.sectors[i];
        sec.lines = Vec::with_capacity(sec.linecount.idx());
        sec.linecount = 0;
    }
    for i in 0..p_setup.numlines {
        let li_id = LineId(i.cast_unsigned());
        let li = p_setup.lines[i.idx()];
        if let Some(front_id) = li.frontsector {
            let sector = p_setup.sector_mut(front_id);
            sector.lines.push(li_id);
            sector.linecount += 1;
        }
        if let Some(back_id) = li.backsector {
            if li.frontsector != li.backsector {
                let sector = p_setup.sector_mut(back_id);
                sector.lines.push(li_id);
                sector.linecount += 1;
            }
        }
    }
    for i in 0..p_setup.numsectors.idx() {
        clear_box(&mut bbox);
        for j in 0..p_setup.sectors[i].linecount.idx() {
            let li_id = p_setup.sectors[i].lines[j];
            let li = p_setup.line(li_id);
            let li_v1 = p_setup.vertexes[li.v1.0 as usize];
            let li_v2 = p_setup.vertexes[li.v2.0 as usize];
            add_to_box(&mut bbox, li_v1.x, li_v1.y);
            add_to_box(&mut bbox, li_v2.x, li_v2.y);
        }
        let sector = &mut p_setup.sectors[i];
        sector.soundorg.x = bbox[BoxIndex::Right].midpoint(bbox[BoxIndex::Left]);
        sector.soundorg.y = bbox[BoxIndex::Top].midpoint(bbox[BoxIndex::Bottom]);
        let mut block: i32 = (bbox[BoxIndex::Top] - p_setup.bmaporgy + 32 * FRACUNIT).to_block();
        block = if block >= p_setup.bmapheight {
            p_setup.bmapheight - 1
        } else {
            block
        };
        sector.blockbox[BoxIndex::Top] = block;
        block = (bbox[BoxIndex::Bottom] - p_setup.bmaporgy - 32 * FRACUNIT).to_block();
        block = if block < 0 { 0 } else { block };
        sector.blockbox[BoxIndex::Bottom] = block;
        block = (bbox[BoxIndex::Right] - p_setup.bmaporgx + 32 * FRACUNIT).to_block();
        block = if block >= p_setup.bmapwidth {
            p_setup.bmapwidth - 1
        } else {
            block
        };
        sector.blockbox[BoxIndex::Right] = block;
        block = (bbox[BoxIndex::Left] - p_setup.bmaporgx - 32 * FRACUNIT).to_block();
        block = if block < 0 { 0 } else { block };
        sector.blockbox[BoxIndex::Left] = block;
    }
}
fn pad_reject_array(
    options: &Options,
    p_setup: &mut PSetupState,
    platform: &mut dyn DoomPlatform,
    offset: usize,
    len: u32,
) {
    let rejectpad: [u32; 4] = [
        (((p_setup.totallines * 4 + 3) & !3) + 24).cast_unsigned(),
        0,
        50,
        0x1d4a11,
    ];
    let pad_bytes = ::core::mem::size_of::<[u32; 4]>();
    let padvalue: u8 = if len as usize > pad_bytes {
        doom_eprintln!(
            platform,
            "PadRejectArray: REJECT lump too short to pad! ({} > {})",
            len,
            pad_bytes as i32,
        );
        if options.reject_pad_with_ff {
            0xff
        } else {
            // Upstream writes 0xf00 into a byte, which truncates to zero.
            0
        }
    } else {
        0
    };
    let array = &mut p_setup.rejectmatrix[offset..offset + len as usize];
    for (i, dest) in array.iter_mut().enumerate().take(pad_bytes) {
        *dest = (rejectpad[i / 4] >> ((i % 4) as u32 * 8) & 0xff) as u8;
    }
    if len as usize > pad_bytes {
        array[pad_bytes..].fill(padvalue);
    }
}
fn load_reject(state: &mut GameState, lumpnum: LumpNum) {
    let minlength = (state.world.p_setup.numsectors * state.world.p_setup.numsectors + 7) / 8;
    let lumplen = lump_length(&state.assets.w_wad, lumpnum);
    if lumplen >= minlength {
        state.world.p_setup.rejectmatrix =
            lump_bytes(&*state.assets.fs, &mut state.assets.w_wad, lumpnum)[..minlength.idx()]
                .to_vec();
    } else {
        state.world.p_setup.rejectmatrix = vec![0u8; minlength.idx()];
        read_lump(
            &state.assets.w_wad,
            &*state.assets.fs,
            lumpnum,
            &mut state.world.p_setup.rejectmatrix,
        );
        pad_reject_array(
            &state.game.options,
            &mut state.world.p_setup,
            &mut *state.io.platform,
            lumplen.idx(),
            (minlength - lumplen).cast_unsigned(),
        );
    }
}
pub fn setup_level(state: &mut GameState, episode: i32, map: i32) {
    state.game.g_game.wminfo.maxfrags = 0;
    state.game.g_game.totalsecret = state.game.g_game.wminfo.maxfrags;
    state.game.g_game.totalitems = state.game.g_game.totalsecret;
    state.game.g_game.totalkills = state.game.g_game.totalitems;
    state.game.g_game.wminfo.partime = 180;
    for i in 0..MAXPLAYERS {
        state.game.g_game.players[i].itemcount = 0;
        state.game.g_game.players[i].secretcount = state.game.g_game.players[i].itemcount;
        state.game.g_game.players[i].killcount = state.game.g_game.players[i].secretcount;
    }
    state.game.g_game.players[state.game.g_game.consoleplayer].viewz = Fixed(1);
    s_start(state);
    init_thinkers(&mut state.world.p_tick);
    let lumpname = if state.game.doomstat.gamemode == GameMode::Commercial {
        if map < 10 {
            format!("map0{map}")
        } else {
            format!("map{map}")
        }
    } else {
        format!(
            "E{}M{}",
            char::from((('0' as i32) + episode).cast_unsigned() as u8),
            char::from((('0' as i32) + map).cast_unsigned() as u8)
        )
    };
    let lumpnum = get_num_for_name(&state.assets.w_wad, &lumpname);
    state.world.p_tick.leveltime = 0;
    load_block_map(
        &*state.assets.fs,
        &mut state.world.p_setup,
        &state.assets.w_wad,
        lumpnum + MapLump::Blockmap as i32,
    );
    load_vertexes(state, lumpnum + MapLump::Vertexes as i32);
    load_sectors(state, lumpnum + MapLump::Sectors as i32);
    load_side_defs(state, lumpnum + MapLump::Sidedefs as i32);
    load_line_defs(state, lumpnum + MapLump::Linedefs as i32);
    load_subsectors(state, lumpnum + MapLump::Ssectors as i32);
    load_nodes(state, lumpnum + MapLump::Nodes as i32);
    load_segs(state, lumpnum + MapLump::Segs as i32);
    group_lines(&mut state.world.p_setup);
    load_reject(state, lumpnum + MapLump::Reject as i32);
    state.game.g_game.bodyqueslot = 0;
    state.world.p_setup.deathmatch_p = 0;
    load_things(state, lumpnum + MapLump::Things as i32);
    if state.game.g_game.deathmatch != 0 {
        for player in PlayerId::all() {
            if state.game.g_game.playeringame[player] {
                state.game.g_game.players[player].mo = None;
                death_match_spawn_player(state, player);
            }
        }
    }
    let gs = state;
    gs.world.p_mobj.iquetail = 0;
    gs.world.p_mobj.iquehead = gs.world.p_mobj.iquetail;
    spawn_specials(gs);
    if gs.game.g_game.precache {
        precache_level(gs);
    }
}
pub fn p_init(state: &mut GameState) {
    init_switch_list(
        &state.game.doomstat,
        &mut state.world.p_switch,
        &state.render.r_data,
    );
    init_pic_anims(
        &mut state.world.p_spec,
        &state.render.r_data,
        &state.assets.w_wad,
    );
    let sprnames = state.assets.info.sprnames;
    init_sprites(state, &sprnames);
}
