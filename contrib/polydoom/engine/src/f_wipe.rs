use alloc::vec::Vec;

use crate::game_state::GameState;
use crate::i_video::IVideoState;
use crate::i_video::read_screen;
use crate::index::ToIndex;
use crate::m_random::MRandomState;
use crate::m_random::m_random;
use crate::v_video::Screen;
use crate::v_video::draw_block;
use crate::v_video::mark_rect;

#[derive(Default)]
pub struct FWipeState {
    pub go: bool,
    pub wipe_scr_start: Vec<u8>,
    pub wipe_scr_end: Vec<u8>,
    pub y: Vec<i32>,
}

fn wipe_shitty_col_major_xform(array: &mut [u8], width: i32, height: i32) {
    let (width, height) = (width.idx(), height.idx());
    let mut dest = vec![0u8; width * height * 2];
    for y in 0..height {
        for x in 0..width {
            let src = 2 * (y * width + x);
            let dst = 2 * (x * height + y);
            dest[dst..dst + 2].copy_from_slice(&array[src..src + 2]);
        }
    }
    array[..width * height * 2].copy_from_slice(&dest);
}
fn wipe_init_melt(
    f_wipe: &mut FWipeState,
    i_video: &mut IVideoState,
    rng: &mut MRandomState,
    width: i32,
    height: i32,
) {
    let n = (width * height).idx();
    i_video.i_video_buffer[..n].copy_from_slice(&f_wipe.wipe_scr_start[..n]);
    wipe_shitty_col_major_xform(&mut f_wipe.wipe_scr_start, width / 2, height);
    wipe_shitty_col_major_xform(&mut f_wipe.wipe_scr_end, width / 2, height);
    f_wipe.y = vec![0i32; width.idx()];
    f_wipe.y[0] = -(m_random(rng) % 16);
    for i in 1..width.idx() {
        let r = m_random(rng) % 3 - 1;
        f_wipe.y[i] = f_wipe.y[i - 1] + r;
        if f_wipe.y[i] > 0 {
            f_wipe.y[i] = 0;
        } else if f_wipe.y[i] == -16 {
            f_wipe.y[i] = -15;
        }
    }
}
/// Advances the melt by `ticks`; returns whether every column has finished.
fn wipe_do_melt(
    f_wipe: &mut FWipeState,
    i_video: &mut IVideoState,
    width: i32,
    height: i32,
    ticks: i32,
) -> bool {
    let mut done = true;
    let width = (width / 2).idx();
    let height_words = height.idx();
    let video = &mut i_video.i_video_buffer;
    let scr_start = &f_wipe.wipe_scr_start;
    let scr_end = &f_wipe.wipe_scr_end;
    let ys = &mut f_wipe.y;
    for _ in 0..ticks {
        for (i, y) in ys.iter_mut().enumerate().take(width) {
            if *y < 0 {
                *y += 1;
                done = false;
            } else if *y < height {
                let mut dy = if *y < 16 { *y + 1 } else { 8 };
                if *y + dy >= height {
                    dy = height - *y;
                }
                let src = i * height_words + (*y).idx();
                let mut dst = (*y).idx() * width + i;
                for k in 0..dy.idx() {
                    let so = 2 * (src + k);
                    let d = 2 * dst;
                    video[d..d + 2].copy_from_slice(&scr_end[so..so + 2]);
                    dst += width;
                }
                *y += dy;
                let src = i * height_words;
                let mut dst = (*y).idx() * width + i;
                for k in 0..(height - *y).idx() {
                    let so = 2 * (src + k);
                    let d = 2 * dst;
                    video[d..d + 2].copy_from_slice(&scr_start[so..so + 2]);
                    dst += width;
                }
                done = false;
            }
        }
    }
    done
}
fn wipe_exit_melt(f_wipe: &mut FWipeState) {
    f_wipe.y = Vec::new();
    f_wipe.wipe_scr_start = Vec::new();
    f_wipe.wipe_scr_end = Vec::new();
}
pub fn wipe_start_screen(f_wipe: &mut FWipeState, i_video: &IVideoState) {
    f_wipe.wipe_scr_start = read_screen(i_video);
}
pub fn wipe_end_screen(
    state: &mut GameState,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
) {
    state.ui.f_wipe.wipe_scr_end = read_screen(&state.io.i_video);
    let wipe_scr_start = core::mem::take(&mut state.ui.f_wipe.wipe_scr_start);
    draw_block(state, Screen::Video, x, y, width, height, &wipe_scr_start);
    state.ui.f_wipe.wipe_scr_start = wipe_scr_start;
}
/// Runs one step of the screen melt; returns `true` once it has finished.
pub fn wipe_screen_wipe(
    state: &mut GameState,
    width: i32,
    height: i32,
    ticks: i32,
) -> bool {
    if !state.ui.f_wipe.go {
        state.ui.f_wipe.go = true;
        wipe_init_melt(
            &mut state.ui.f_wipe,
            &mut state.io.i_video,
            &mut state.world.m_random,
            width,
            height,
        );
    }
    mark_rect(&mut state.io.v_video, Screen::Video, 0, 0, width, height);
    if wipe_do_melt(
        &mut state.ui.f_wipe,
        &mut state.io.i_video,
        width,
        height,
        ticks,
    ) {
        state.ui.f_wipe.go = false;
        wipe_exit_melt(&mut state.ui.f_wipe);
    }
    !state.ui.f_wipe.go
}
