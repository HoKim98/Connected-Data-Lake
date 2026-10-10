use crate::console::doom_print;
pub use crate::consts::r_main::{
    DBITS, DISTMAP, FIELDOFVIEW, LIGHTLEVELS, LIGHTSCALESHIFT, LIGHTSEGSHIFT,
    LIGHTZSHIFT, MAXLIGHTSCALE, MAXLIGHTZ, NUMCOLORMAPS,
};
use crate::d_player::PlayerId;
use crate::doomdef::SCREENHEIGHT;
use crate::doomdef::SCREENWIDTH;
use crate::game_state::GameState;
use crate::game_state::Render;
use crate::index::ToIndex;
use crate::m_fixed::FRACBITS;
use crate::m_fixed::FRACUNIT;
use crate::m_fixed::Fixed;
use crate::m_fixed::fixed_div;
use crate::m_fixed::fixed_mul;
use crate::p_setup::PSetupState;
use crate::p_setup::SegId;
use crate::p_setup::SubsectorId;
use crate::r_bsp::NF_SUBSECTOR;
use crate::r_bsp::clear_clip_segs;
use crate::r_bsp::clear_draw_segs;
use crate::r_bsp::render_bspnode;
use crate::r_data::r_init_data;
use crate::r_defs::Node;
use crate::r_draw::RDrawState;
use crate::r_draw::init_buffer;
use crate::r_draw::init_translation_tables;
use crate::r_draw::{
    draw_column, draw_column_low, draw_fuzz_column, draw_fuzz_column_low,
    draw_span, draw_span_low, draw_translated_column,
    draw_translated_column_low,
};
use crate::r_plane::clear_planes;
use crate::r_plane::draw_planes;
use crate::r_segs::RSegsState;
use crate::r_sky::init_sky_map;
use crate::r_things::clear_sprites;
use crate::r_things::draw_masked;
use crate::tables::ANG90;
use crate::tables::ANG180;
use crate::tables::ANG270;
use crate::tables::ANGLETOFINESHIFT;
use crate::tables::Angle;
use crate::tables::FINEANGLES;
use crate::tables::fine_cosine;
use crate::tables::fine_sine;
use crate::tables::fine_tangent;
use crate::tables::slope_div;
use crate::tables::tan_to_angle;

// A colormap is identified by its row index into r_data.colormaps (each row
// is 256 bytes) rather than a raw pointer into that Vec.
pub type ColormapId = i32;

// scalelight/zlight rows are picked by light level (see execute_set_view_size/
// init_light_tables); walllights/spritelights instead reference *which* row
// to use, since setup_frame redirects them at scalelightfixed when the
// player has a fixed colormap active (invulnerability/light-amp goggles).
#[derive(Copy, Clone)]
pub enum LightRow48 {
    Normal(usize),
    Fixed,
}

/// The column drawer the renderer picks per detail level and sprite kind.
/// A `match` dispatches it, so every drawer stays a direct call.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ColumnDrawer {
    Column,
    ColumnLow,
    Fuzz,
    FuzzLow,
    Translated,
    TranslatedLow,
}

impl ColumnDrawer {
    /// Draws the column `state.render.r_draw` describes.
    #[inline]
    pub fn draw(self, state: &mut GameState) {
        match self {
            Self::Column => draw_column(state),
            Self::ColumnLow => draw_column_low(state),
            Self::Fuzz => draw_fuzz_column(state),
            Self::FuzzLow => draw_fuzz_column_low(state),
            Self::Translated => draw_translated_column(state),
            Self::TranslatedLow => draw_translated_column_low(state),
        }
    }
}

/// The span drawer the renderer picks per detail level.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SpanDrawer {
    Span,
    SpanLow,
}

impl SpanDrawer {
    /// Draws the span `state.render.r_draw` describes.
    #[inline]
    pub fn draw(self, state: &mut GameState) {
        match self {
            Self::Span => draw_span(state),
            Self::SpanLow => draw_span_low(state),
        }
    }
}

pub struct RMainState {
    pub viewangleoffset: Angle,
    pub fixedcolormap: Option<ColormapId>,
    pub centerx: i32,
    pub centery: i32,
    pub centerxfrac: Fixed,
    pub centeryfrac: Fixed,
    pub projection: Fixed,
    pub framecount: i32,
    pub sscount: i32,
    pub linecount: i32,
    pub loopcount: i32,
    pub viewx: Fixed,
    pub viewy: Fixed,
    pub viewz: Fixed,
    pub viewangle: Angle,
    pub viewcos: Fixed,
    pub viewsin: Fixed,
    pub viewplayer: PlayerId,
    pub detailshift: u32,
    pub clipangle: Angle,
    pub viewangletox: [i32; 4096],
    pub xtoviewangle: [Angle; 321],
    pub scalelight: [[ColormapId; 48]; 16],
    pub scalelightfixed: [ColormapId; 48],
    pub zlight: [[ColormapId; 128]; 16],
    pub extralight: i32,
    pub colfunc: ColumnDrawer,
    pub basecolfunc: ColumnDrawer,
    pub fuzzcolfunc: ColumnDrawer,
    pub transcolfunc: ColumnDrawer,
    pub spanfunc: SpanDrawer,
    pub setsizeneeded: bool,
    pub setblocks: i32,
    pub setdetail: i32,
}

impl Default for RMainState {
    fn default() -> Self {
        Self {
            viewangleoffset: Angle::ZERO,
            fixedcolormap: None,
            centerx: 0,
            centery: 0,
            centerxfrac: Fixed::ZERO,
            centeryfrac: Fixed::ZERO,
            projection: Fixed::ZERO,
            framecount: 0,
            sscount: 0,
            linecount: 0,
            loopcount: 0,
            viewx: Fixed::ZERO,
            viewy: Fixed::ZERO,
            viewz: Fixed::ZERO,
            viewangle: Angle::ZERO,
            viewcos: Fixed::ZERO,
            viewsin: Fixed::ZERO,
            viewplayer: PlayerId(0),
            detailshift: 0,
            clipangle: Angle::ZERO,
            viewangletox: [0; 4096],
            xtoviewangle: [Angle::ZERO; 321],
            scalelight: [[0; 48]; 16],
            scalelightfixed: [0; 48],
            zlight: [[0; 128]; 16],
            extralight: 0,
            colfunc: ColumnDrawer::Column,
            basecolfunc: ColumnDrawer::Column,
            fuzzcolfunc: ColumnDrawer::Fuzz,
            transcolfunc: ColumnDrawer::Translated,
            spanfunc: SpanDrawer::Span,
            setsizeneeded: false,
            setblocks: 0,
            setdetail: 0,
        }
    }
}

impl RMainState {
    pub fn light_row48(&self, row: LightRow48) -> &[ColormapId; 48] {
        match row {
            LightRow48::Normal(i) => &self.scalelight[i],
            LightRow48::Fixed => &self.scalelightfixed,
        }
    }
}
pub fn point_on_side(x: Fixed, y: Fixed, node: &Node) -> i32 {
    if node.dx == Fixed::ZERO {
        if x <= node.x {
            return i32::from(node.dy > Fixed::ZERO);
        }
        return i32::from(node.dy < Fixed::ZERO);
    }
    if node.dy == Fixed::ZERO {
        if y <= node.y {
            return i32::from(node.dx < Fixed::ZERO);
        }
        return i32::from(node.dx > Fixed::ZERO);
    }
    let dx = x - node.x;
    let dy = y - node.y;
    if (node.dy ^ node.dx ^ dx ^ dy).to_bits().cast_unsigned() & 0x80000000 != 0
    {
        if (node.dy ^ dx).to_bits().cast_unsigned() & 0x80000000 != 0 {
            return 1;
        }
        return 0;
    }
    let left = fixed_mul(node.dy >> FRACBITS, dx);
    let right = fixed_mul(dy, node.dx >> FRACBITS);
    if right < left {
        return 0;
    }
    1
}
pub fn point_on_seg_side(
    p_setup: &PSetupState,
    x: Fixed,
    y: Fixed,
    line: SegId,
) -> i32 {
    let line_v1 = p_setup.vertexes[p_setup.seg(line).v1.0 as usize];
    let line_v2 = p_setup.vertexes[p_setup.seg(line).v2.0 as usize];
    let lx: Fixed = line_v1.x;
    let ly: Fixed = line_v1.y;
    let ldx: Fixed = line_v2.x - lx;
    let ldy: Fixed = line_v2.y - ly;
    if ldx == Fixed::ZERO {
        if x <= lx {
            return i32::from(ldy > Fixed::ZERO);
        }
        return i32::from(ldy < Fixed::ZERO);
    }
    if ldy == Fixed::ZERO {
        if y <= ly {
            return i32::from(ldx < Fixed::ZERO);
        }
        return i32::from(ldx > Fixed::ZERO);
    }
    let dx: Fixed = x - lx;
    let dy: Fixed = y - ly;
    if (ldy ^ ldx ^ dx ^ dy).to_bits().cast_unsigned() & 0x80000000 != 0 {
        if (ldy ^ dx).to_bits().cast_unsigned() & 0x80000000 != 0 {
            return 1;
        }
        return 0;
    }
    let left: Fixed = fixed_mul(ldy >> FRACBITS, dx);
    let right: Fixed = fixed_mul(dy, ldx >> FRACBITS);
    if right < left {
        return 0;
    }
    1
}
/// The angle of the vector `(x, y)`; 0 for the zero vector.
fn vector_to_angle(mut x: Fixed, mut y: Fixed) -> Angle {
    if x == Fixed::ZERO && y == Fixed::ZERO {
        return Angle(0);
    }
    if x >= Fixed::ZERO {
        if y >= Fixed::ZERO {
            if x > y {
                tan_to_angle(
                    slope_div(
                        y.to_bits().cast_unsigned(),
                        x.to_bits().cast_unsigned(),
                    )
                    .idx(),
                )
            } else {
                (ANG90 - Angle(1))
                    - tan_to_angle(
                        slope_div(
                            x.to_bits().cast_unsigned(),
                            y.to_bits().cast_unsigned(),
                        )
                        .idx(),
                    )
            }
        } else {
            y = -y;
            if x > y {
                -tan_to_angle(
                    slope_div(
                        y.to_bits().cast_unsigned(),
                        x.to_bits().cast_unsigned(),
                    )
                    .idx(),
                )
            } else {
                ANG270
                    + tan_to_angle(
                        slope_div(
                            x.to_bits().cast_unsigned(),
                            y.to_bits().cast_unsigned(),
                        )
                        .idx(),
                    )
            }
        }
    } else {
        x = -x;
        if y >= Fixed::ZERO {
            if x > y {
                (ANG180 - Angle(1))
                    - tan_to_angle(
                        slope_div(
                            y.to_bits().cast_unsigned(),
                            x.to_bits().cast_unsigned(),
                        )
                        .idx(),
                    )
            } else {
                ANG90
                    + tan_to_angle(
                        slope_div(
                            x.to_bits().cast_unsigned(),
                            y.to_bits().cast_unsigned(),
                        )
                        .idx(),
                    )
            }
        } else {
            y = -y;
            if x > y {
                ANG180
                    + tan_to_angle(
                        slope_div(
                            y.to_bits().cast_unsigned(),
                            x.to_bits().cast_unsigned(),
                        )
                        .idx(),
                    )
            } else {
                (ANG270 - Angle(1))
                    - tan_to_angle(
                        slope_div(
                            x.to_bits().cast_unsigned(),
                            y.to_bits().cast_unsigned(),
                        )
                        .idx(),
                    )
            }
        }
    }
}

/// The angle from the view point to `(x, y)`.
pub fn point_to_angle(r_main: &RMainState, x: Fixed, y: Fixed) -> Angle {
    vector_to_angle(x - r_main.viewx, y - r_main.viewy)
}
/// The angle of the line from `(x1, y1)` to `(x2, y2)`.
///
/// Vanilla's `R_PointToAngle2` does this by moving the view point to `(x1,
/// y1)`, clobbering `viewx`/`viewy`; nothing reads them before `R_SetupFrame`
/// sets them again, so this leaves them.
pub fn point_to_angle2(x1: Fixed, y1: Fixed, x2: Fixed, y2: Fixed) -> Angle {
    vector_to_angle(x2 - x1, y2 - y1)
}
pub fn point_to_dist(r_main: &RMainState, x: Fixed, y: Fixed) -> Fixed {
    let mut dx: Fixed = (x - r_main.viewx).abs();
    let mut dy: Fixed = (y - r_main.viewy).abs();
    if dy > dx {
        core::mem::swap(&mut dx, &mut dy);
    }
    let frac: Fixed = if dx == Fixed::ZERO {
        Fixed::ZERO
    } else {
        fixed_div(dy, dx)
    };
    let angle: i32 =
        (tan_to_angle((frac >> DBITS).to_bits().idx()) + ANG90).fine() as i32;
    let dist: Fixed = fixed_div(dx, fine_sine(angle.idx()));
    dist
}
pub fn scale_from_global_angle(
    r_main: &RMainState,
    r_segs: &RSegsState,
    visangle: Angle,
) -> Fixed {
    let anglea: Angle = ANG90 + (visangle - r_main.viewangle);
    let angleb: Angle = ANG90 + (visangle - r_segs.rw_normalangle);
    let sinea: Fixed = fine_sine(anglea.fine());
    let sineb: Fixed = fine_sine(angleb.fine());
    let num: Fixed = fixed_mul(r_main.projection, sineb) << r_main.detailshift;
    let den: Fixed = fixed_mul(r_segs.rw_distance, sinea);
    if den.to_bits() > num.to_int() {
        fixed_div(num, den).clamp(Fixed(256), 64 * FRACUNIT)
    } else {
        64 * FRACUNIT
    }
}
pub fn init_texture_mapping(r_draw: &RDrawState, r_main: &mut RMainState) {
    let focallength: Fixed = fixed_div(
        r_main.centerxfrac,
        fine_tangent((FINEANGLES / 4 + FIELDOFVIEW / 2) as usize),
    );
    for i in 0..(FINEANGLES / 2) as usize {
        let tangent = fine_tangent(i);
        let t: i32 = if tangent > FRACUNIT * 2 {
            -1
        } else if tangent < -FRACUNIT * 2 {
            r_draw.viewwidth + 1
        } else {
            let t = fixed_mul(tangent, focallength);
            (r_main.centerxfrac - t + FRACUNIT - Fixed(1))
                .to_int()
                .clamp(-1, r_draw.viewwidth + 1)
        };
        r_main.viewangletox[i] = t;
    }
    for x in 0..=r_draw.viewwidth {
        let mut i: i32 = 0;
        while r_main.viewangletox[i.idx()] > x {
            i += 1;
        }
        r_main.xtoviewangle[x.idx()] =
            Angle((i << ANGLETOFINESHIFT).cast_unsigned()) - ANG90;
    }
    for angletox in r_main
        .viewangletox
        .iter_mut()
        .take((FINEANGLES / 2) as usize)
    {
        if *angletox == -1 {
            *angletox = 0;
        } else if *angletox == r_draw.viewwidth + 1 {
            *angletox = r_draw.viewwidth;
        }
    }
    r_main.clipangle = r_main.xtoviewangle[0];
}
pub fn init_light_tables(r_main: &mut RMainState) {
    for i in 0..LIGHTLEVELS {
        let startmap: i32 =
            (LIGHTLEVELS - 1 - i) * 2 * NUMCOLORMAPS / LIGHTLEVELS;
        for (j, zlight) in r_main.zlight[i.idx()]
            .iter_mut()
            .enumerate()
            .take(MAXLIGHTZ)
        {
            let mut scale: Fixed = fixed_div(
                SCREENWIDTH / 2 * FRACUNIT,
                Fixed((j as i32 + 1) << LIGHTZSHIFT),
            );
            scale >>= LIGHTSCALESHIFT;
            let mut level: i32 = startmap - scale.to_bits() / DISTMAP;
            if level < 0 {
                level = 0;
            }
            if level >= NUMCOLORMAPS {
                level = NUMCOLORMAPS - 1;
            }
            *zlight = level;
        }
    }
}
pub fn set_view_size(r_main: &mut RMainState, blocks: i32, detail: i32) {
    r_main.setsizeneeded = true;
    r_main.setblocks = blocks;
    r_main.setdetail = detail;
}
pub fn execute_set_view_size(render: &mut Render) {
    render.r_main.setsizeneeded = false;
    if render.r_main.setblocks == 11 {
        render.r_draw.scaledviewwidth = SCREENWIDTH;
        render.r_draw.viewheight = SCREENHEIGHT;
    } else {
        render.r_draw.scaledviewwidth = render.r_main.setblocks * 32;
        render.r_draw.viewheight = (render.r_main.setblocks * 168 / 10) & !7;
    }
    render.r_main.detailshift = render.r_main.setdetail.cast_unsigned();
    render.r_draw.viewwidth =
        render.r_draw.scaledviewwidth >> render.r_main.detailshift;
    render.r_main.centery = render.r_draw.viewheight / 2;
    render.r_main.centerx = render.r_draw.viewwidth / 2;
    render.r_main.centerxfrac = Fixed::from_int(render.r_main.centerx);
    render.r_main.centeryfrac = Fixed::from_int(render.r_main.centery);
    render.r_main.projection = render.r_main.centerxfrac;
    if render.r_main.detailshift == 0 {
        render.r_main.basecolfunc = ColumnDrawer::Column;
        render.r_main.colfunc = render.r_main.basecolfunc;
        render.r_main.fuzzcolfunc = ColumnDrawer::Fuzz;
        render.r_main.transcolfunc = ColumnDrawer::Translated;
        render.r_main.spanfunc = SpanDrawer::Span;
    } else {
        render.r_main.basecolfunc = ColumnDrawer::ColumnLow;
        render.r_main.colfunc = render.r_main.basecolfunc;
        render.r_main.fuzzcolfunc = ColumnDrawer::FuzzLow;
        render.r_main.transcolfunc = ColumnDrawer::TranslatedLow;
        render.r_main.spanfunc = SpanDrawer::SpanLow;
    }
    let scaledviewwidth = render.r_draw.scaledviewwidth;
    let viewheight = render.r_draw.viewheight;
    init_buffer(&mut render.r_draw, scaledviewwidth, viewheight);
    init_texture_mapping(&render.r_draw, &mut render.r_main);
    render.r_things.pspritescale =
        FRACUNIT * render.r_draw.viewwidth / SCREENWIDTH;
    render.r_things.pspriteiscale =
        FRACUNIT * SCREENWIDTH / render.r_draw.viewwidth;
    for i in 0..render.r_draw.viewwidth.idx() {
        render.r_things.screenheightarray[i] = render.r_draw.viewheight as i16;
    }
    for i in 0..render.r_draw.viewheight {
        let mut dy: Fixed =
            Fixed::from_int(i - render.r_draw.viewheight / 2) + FRACUNIT / 2;
        dy = dy.abs();
        render.r_plane.yslope[i.idx()] = fixed_div(
            (render.r_draw.viewwidth << render.r_main.detailshift) / 2
                * FRACUNIT,
            dy,
        );
    }
    for i in 0..render.r_draw.viewwidth.idx() {
        let cosadj: Fixed =
            fine_cosine(render.r_main.xtoviewangle[i].fine()).abs();
        render.r_plane.distscale[i] = fixed_div(FRACUNIT, cosadj);
    }
    for i in 0..LIGHTLEVELS {
        let startmap: i32 =
            (LIGHTLEVELS - 1 - i) * 2 * NUMCOLORMAPS / LIGHTLEVELS;
        for j in 0..MAXLIGHTSCALE as i32 {
            let mut level: i32 = startmap
                - j * SCREENWIDTH
                    / (render.r_draw.viewwidth << render.r_main.detailshift)
                    / DISTMAP;
            if level < 0 {
                level = 0;
            }
            if level >= NUMCOLORMAPS {
                level = NUMCOLORMAPS - 1;
            }
            render.r_main.scalelight[i.idx()][j.idx()] = level;
        }
    }
}
pub fn r_init(state: &mut GameState) {
    r_init_data(state);
    doom_print!(state.io.platform, ".");
    doom_print!(state.io.platform, ".");
    let (screenblocks, detail_level) =
        (state.ui.m_menu.screenblocks, state.ui.m_menu.detail_level);
    set_view_size(&mut state.render.r_main, screenblocks, detail_level);
    doom_print!(state.io.platform, ".");
    init_light_tables(&mut state.render.r_main);
    doom_print!(state.io.platform, ".");
    init_sky_map(&mut state.render.r_sky);
    init_translation_tables(&mut state.render.r_draw);
    doom_print!(state.io.platform, ".");
    state.render.r_main.framecount = 0;
}
pub fn point_in_subsector(
    p_setup: &PSetupState,
    x: Fixed,
    y: Fixed,
) -> SubsectorId {
    if p_setup.numnodes == 0 {
        return SubsectorId(0);
    }
    let mut nodenum = p_setup.numnodes - 1;
    while nodenum & NF_SUBSECTOR == 0 {
        let node = &p_setup.nodes[nodenum.idx()];
        let side = point_on_side(x, y, node);
        nodenum = i32::from(node.children[side.idx()]);
    }
    SubsectorId((nodenum & !NF_SUBSECTOR).cast_unsigned())
}
pub fn setup_frame(state: &mut GameState, player_id: PlayerId) {
    let player = state.game.g_game.player_mut(player_id);
    state.render.r_main.viewplayer = player_id;
    let (player_mo_id, extralight, viewz, fixedcolormap) = (
        player.mobj(),
        player.extralight,
        player.viewz,
        player.fixedcolormap,
    );
    let player_mo = state.world.p_mobj.mo(player_mo_id);
    state.render.r_main.viewx = player_mo.x;
    state.render.r_main.viewy = player_mo.y;
    state.render.r_main.viewangle =
        player_mo.angle + state.render.r_main.viewangleoffset;
    state.render.r_main.extralight = extralight;
    state.render.r_main.viewz = viewz;
    state.render.r_main.viewsin =
        fine_sine(state.render.r_main.viewangle.fine());
    state.render.r_main.viewcos =
        fine_cosine(state.render.r_main.viewangle.fine());
    state.render.r_main.sscount = 0;
    if fixedcolormap != 0 {
        let colormap = fixedcolormap;
        state.render.r_main.fixedcolormap = Some(colormap);
        state.render.r_segs.walllights = LightRow48::Fixed;
        for scalelight in state
            .render
            .r_main
            .scalelightfixed
            .iter_mut()
            .take(MAXLIGHTSCALE)
        {
            *scalelight = colormap;
        }
    } else {
        state.render.r_main.fixedcolormap = None;
    }
    state.render.r_main.framecount += 1;
    state.world.p_setup.validcount += 1;
}
pub fn render_player_view(state: &mut GameState, player_id: PlayerId) {
    setup_frame(state, player_id);
    clear_clip_segs(&mut state.render.r_bsp, &state.render.r_draw);
    clear_draw_segs(&mut state.render.r_bsp);
    clear_planes(
        &state.render.r_draw,
        &state.render.r_main,
        &mut state.render.r_plane,
    );
    clear_sprites(&mut state.render.r_things);
    // The platform clock holds still while a frame draws (it moves between
    // frames and on `sleep_ms`), so vanilla's `NetUpdate` polls between the
    // render passes find zero new tics; the frame loop builds tics in
    // `try_run_tics` alone.
    let root_bspnum = state.world.p_setup.numnodes - 1;
    render_bspnode(state, root_bspnum);
    draw_planes(state);
    draw_masked(state);
}
