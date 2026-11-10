use alloc::vec::Vec;

pub use crate::consts::v_video::{
    MOUSE_SPEED_BOX_HEIGHT, MOUSE_SPEED_BOX_WIDTH,
};
use crate::doomdef::SCREENHEIGHT;
use crate::doomdef::SCREENWIDTH;
use crate::filesystem::DoomFileSystem;
use crate::game_state::GameState;
use crate::i_system::error;
use crate::i_video::IVideoState;
use crate::i_video::get_palette_index;
use crate::index::ToIndex;
use crate::m_bbox::BBox;
use crate::m_bbox::add_to_box;
use crate::m_fixed::Fixed;
use crate::patch::Patch;
use crate::platform::DoomPlatform;
use crate::w_wad::LumpNum;
use crate::w_wad::WWadState;
use crate::w_wad::lump_bytes;
use crate::w_wad::lump_bytes_name;

/// Which framebuffer a drawing call targets.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Screen {
    /// The main video buffer (what gets blitted to the window).
    Video,
    /// The status bar's pre-rendered backdrop.
    StatusBar,
    /// The pre-rendered border/background behind a reduced view window.
    Background,
}

impl GameState {
    pub fn screen(&self, screen: Screen) -> &[u8] {
        match screen {
            Screen::Video => &self.io.i_video.i_video_buffer,
            Screen::StatusBar => &self.ui.st_stuff.st_backing_screen,
            Screen::Background => self
                .render
                .r_draw
                .background_buffer
                .as_deref()
                .expect("the background screen is allocated"),
        }
    }

    pub fn screen_mut(&mut self, screen: Screen) -> &mut [u8] {
        match screen {
            Screen::Video => &mut self.io.i_video.i_video_buffer,
            Screen::StatusBar => &mut self.ui.st_stuff.st_backing_screen,
            Screen::Background => self
                .render
                .r_draw
                .background_buffer
                .as_deref_mut()
                .expect("the background screen is allocated"),
        }
    }
}

pub struct VVideoState {
    pub dirtybox: BBox,
}
impl Default for VVideoState {
    fn default() -> Self {
        Self {
            dirtybox: BBox::new([Fixed::ZERO; 4]),
        }
    }
}

pub fn mark_rect(
    v_video: &mut VVideoState,
    dest: Screen,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) {
    if dest == Screen::Video {
        add_to_box(&mut v_video.dirtybox, Fixed(x), Fixed(y));
        add_to_box(
            &mut v_video.dirtybox,
            Fixed(x + width - 1),
            Fixed(y + height - 1),
        );
    }
}
#[expect(
    clippy::too_many_arguments,
    reason = "`copy_rect` keeps the argument list of `V_CopyRect` from the DOOM source"
)]
pub fn copy_rect(
    state: &mut GameState,
    dest: Screen,
    srcx: i32,
    srcy: i32,
    source: Screen,
    width: i32,
    height: i32,
    destx: i32,
    desty: i32,
) {
    if srcx < 0
        || srcx + width > SCREENWIDTH
        || srcy < 0
        || srcy + height > SCREENHEIGHT
        || destx < 0
        || destx + width > SCREENWIDTH
        || desty < 0
        || desty + height > SCREENHEIGHT
    {
        error("Bad V_CopyRect");
    }
    mark_rect(&mut state.io.v_video, dest, destx, desty, width, height);
    let width = width.idx();
    let mut rows: Vec<u8> = Vec::with_capacity(width * height.idx());
    {
        let src = state.screen(source);
        for row in 0..height {
            let start = ((srcy + row) * SCREENWIDTH + srcx).idx();
            rows.extend_from_slice(&src[start..start + width]);
        }
    }
    let dst = state.screen_mut(dest);
    for row in 0..height {
        let start = ((desty + row) * SCREENWIDTH + destx).idx();
        dst[start..start + width]
            .copy_from_slice(&rows[row.idx() * width..][..width]);
    }
}
/// Resolves a WAD lump number to its cached patch data. Cheap and
/// idempotent: the lump cache keeps every lump.
pub fn cache_patch_num(
    fs: &dyn DoomFileSystem,
    w_wad: &mut WWadState,
    lumpnum: LumpNum,
) -> Patch {
    Patch::new(lump_bytes(fs, w_wad, lumpnum))
}
/// [`cache_patch_num`] for a graphic whose lump number is looked up when its
/// screen is set up (the status bar, intermission, ...); drawing one before
/// its load is a bug.
pub fn cache_loaded_patch(
    fs: &dyn DoomFileSystem,
    w_wad: &mut WWadState,
    lumpnum: Option<LumpNum>,
) -> Patch {
    cache_patch_num(
        fs,
        w_wad,
        lumpnum.expect("patch drawn before its lump was loaded"),
    )
}
pub fn cache_patch_name(
    fs: &dyn DoomFileSystem,
    w_wad: &mut WWadState,
    name: &str,
) -> Patch {
    Patch::new(lump_bytes_name(fs, w_wad, name))
}
fn blit_patch(screen: &mut [u8], patch: &Patch, x: i32, y: i32, flipped: bool) {
    let w = patch.width();
    for col in 0..w {
        let source_column = if flipped { w - 1 - col } else { col };
        for post in patch.posts(source_column) {
            let mut index =
                ((y + post.topdelta as i32) * SCREENWIDTH + x + col).idx();
            for &pixel in post.pixels {
                screen[index] = pixel;
                index += SCREENWIDTH as usize;
            }
        }
    }
}
pub fn draw_patch(
    state: &mut GameState,
    dest: Screen,
    x: i32,
    y: i32,
    patch: &Patch,
) {
    let y = y - patch.topoffset();
    let x = x - patch.leftoffset();
    if x < 0
        || x + patch.width() > SCREENWIDTH
        || y < 0
        || y + patch.height() > SCREENHEIGHT
    {
        error(&format!(
            "Bad V_DrawPatch x={} y={} patch.width={} patch.height={} topoffset={} leftoffset={}",
            x,
            y,
            patch.width(),
            patch.height(),
            patch.topoffset(),
            patch.leftoffset(),
        ));
    }
    mark_rect(
        &mut state.io.v_video,
        dest,
        x,
        y,
        patch.width(),
        patch.height(),
    );
    blit_patch(state.screen_mut(dest), patch, x, y, false);
}
pub fn draw_patch_flipped(
    state: &mut GameState,
    dest: Screen,
    x: i32,
    y: i32,
    patch: &Patch,
) {
    let y = y - patch.topoffset();
    let x = x - patch.leftoffset();
    if x < 0
        || x + patch.width() > SCREENWIDTH
        || y < 0
        || y + patch.height() > SCREENHEIGHT
    {
        error("Bad V_DrawPatchFlipped");
    }
    mark_rect(
        &mut state.io.v_video,
        dest,
        x,
        y,
        patch.width(),
        patch.height(),
    );
    blit_patch(state.screen_mut(dest), patch, x, y, true);
}
pub fn draw_patch_direct(
    state: &mut GameState,
    dest: Screen,
    x: i32,
    y: i32,
    patch: &Patch,
) {
    draw_patch(state, dest, x, y, patch);
}
pub fn draw_block(
    state: &mut GameState,
    dest: Screen,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    src: &[u8],
) {
    if x < 0 || x + width > SCREENWIDTH || y < 0 || y + height > SCREENHEIGHT {
        error("Bad V_DrawBlock");
    }
    mark_rect(&mut state.io.v_video, dest, x, y, width, height);
    let width = width.idx();
    let dst = state.screen_mut(dest);
    for row in 0..height.idx() {
        let start = (y.idx() + row) * SCREENWIDTH as usize + x.idx();
        dst[start..start + width].copy_from_slice(&src[row * width..][..width]);
    }
}
pub fn draw_filled_box(
    state: &mut IVideoState,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    c: i32,
) {
    for row in 0..h {
        let start = (SCREENWIDTH * (y + row) + x).idx();
        state.i_video_buffer[start..start + w.idx()]
            .fill(c.cast_unsigned() as u8);
    }
}
pub fn draw_horiz_line(
    state: &mut IVideoState,
    x: i32,
    y: i32,
    w: i32,
    c: i32,
) {
    let start = (SCREENWIDTH * y + x).idx();
    state.i_video_buffer[start..start + w.idx()].fill(c.cast_unsigned() as u8);
}
pub fn draw_vert_line(state: &mut IVideoState, x: i32, y: i32, h: i32, c: i32) {
    for row in 0..h {
        state.i_video_buffer[(SCREENWIDTH * (y + row) + x).idx()] =
            c.cast_unsigned() as u8;
    }
}
pub fn draw_box(
    state: &mut IVideoState,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    c: i32,
) {
    draw_horiz_line(state, x, y, w, c);
    draw_horiz_line(state, x, y + h - 1, w, c);
    draw_vert_line(state, x, y, h, c);
    draw_vert_line(state, x + w - 1, y, h, c);
}
pub fn write_pcxfile(
    fs: &mut dyn DoomFileSystem,
    filename: &str,
    data: &[u8],
    width: i32,
    height: i32,
    palette: &[u8],
) {
    // 128-byte on-disk PCX header.
    let mut pack: Vec<u8> =
        Vec::with_capacity((128 + width * height * 2 + 768 + 1).idx());
    pack.extend_from_slice(&[0xa, 5, 1, 8]);
    pack.extend_from_slice(&0_u16.to_le_bytes());
    pack.extend_from_slice(&0_u16.to_le_bytes());
    pack.extend_from_slice(&((width - 1) as i16).cast_unsigned().to_le_bytes());
    pack.extend_from_slice(
        &((height - 1) as i16).cast_unsigned().to_le_bytes(),
    );
    pack.extend_from_slice(&(width as i16).cast_unsigned().to_le_bytes());
    pack.extend_from_slice(&(height as i16).cast_unsigned().to_le_bytes());
    pack.extend_from_slice(&[0u8; 48]);
    pack.push(0);
    pack.push(1);
    pack.extend_from_slice(&(width as i16).cast_unsigned().to_le_bytes());
    pack.extend_from_slice(&(2_i16 as u16).to_le_bytes());
    pack.extend_from_slice(&[0u8; 58]);
    debug_assert_eq!(pack.len(), 128);
    for &pixel in &data[..(width * height).idx()] {
        if i32::from(pixel) & 0xc0 == 0xc0 {
            pack.push(0xc1_u8);
        }
        pack.push(pixel);
    }
    pack.push(0xc_u8);
    pack.extend_from_slice(&palette[..768]);
    fs.write_file(filename, &pack);
}
pub fn v_screen_shot(
    fs: &mut dyn DoomFileSystem,
    i_video: &IVideoState,
    w_wad: &mut WWadState,
) {
    let Some(i) = (0..100).find(|i| !fs.exists(&format!("DOOM{i:02}.pcx")))
    else {
        error("V_ScreenShot: Couldn't create a PCX");
    };
    let lbmname = format!("DOOM{i:02}.pcx");
    let palette = lump_bytes_name(&*fs, w_wad, "PLAYPAL");
    write_pcxfile(
        &mut *fs,
        &lbmname,
        &i_video.i_video_buffer,
        SCREENWIDTH,
        SCREENHEIGHT,
        &palette,
    );
}
pub fn draw_mouse_speed_box(
    state: &mut IVideoState,
    platform: &mut dyn DoomPlatform,
    speed: i32,
) {
    let bgcolor: i32 = get_palette_index(platform, 0x77, 0x77, 0x77);
    let bordercolor: i32 = get_palette_index(platform, 0x55, 0x55, 0x55);
    let red: i32 = get_palette_index(platform, 0xff, 0, 0);
    let black: i32 = get_palette_index(platform, 0, 0, 0);
    let yellow: i32 = get_palette_index(platform, 0xff, 0xff, 0);
    let white: i32 = get_palette_index(platform, 0xff, 0xff, 0xff);
    if state.usemouse == 0
        || f64::from(state.mouse_acceleration - 1_f32).abs() < 0.01f64
    {
        return;
    }
    let box_x: i32 = SCREENWIDTH - MOUSE_SPEED_BOX_WIDTH - 10;
    let box_y: i32 = 15;
    draw_filled_box(
        state,
        box_x,
        box_y,
        MOUSE_SPEED_BOX_WIDTH,
        MOUSE_SPEED_BOX_HEIGHT,
        bgcolor,
    );
    draw_box(
        state,
        box_x,
        box_y,
        MOUSE_SPEED_BOX_WIDTH,
        MOUSE_SPEED_BOX_HEIGHT,
        bordercolor,
    );
    let redline_x: i32 = MOUSE_SPEED_BOX_WIDTH / 3;
    let original_speed: i32 = if speed < state.mouse_threshold {
        speed
    } else {
        let above_threshold = speed - state.mouse_threshold;
        (above_threshold as f32 / state.mouse_acceleration) as i32
            + state.mouse_threshold
    };
    let mut linelen: i32 = original_speed * redline_x / state.mouse_threshold;
    if linelen > MOUSE_SPEED_BOX_WIDTH - 1 {
        linelen = MOUSE_SPEED_BOX_WIDTH - 1;
    }
    draw_horiz_line(
        state,
        box_x + 1,
        box_y + 4,
        MOUSE_SPEED_BOX_WIDTH - 2,
        black,
    );
    if linelen < redline_x {
        draw_horiz_line(
            state,
            box_x + 1,
            box_y + MOUSE_SPEED_BOX_HEIGHT / 2,
            linelen,
            white,
        );
    } else {
        draw_horiz_line(
            state,
            box_x + 1,
            box_y + MOUSE_SPEED_BOX_HEIGHT / 2,
            redline_x,
            white,
        );
        draw_horiz_line(
            state,
            box_x + redline_x,
            box_y + MOUSE_SPEED_BOX_HEIGHT / 2,
            linelen - redline_x,
            yellow,
        );
    }
    draw_vert_line(
        state,
        box_x + redline_x,
        box_y + 1,
        MOUSE_SPEED_BOX_HEIGHT - 2,
        red,
    );
}
