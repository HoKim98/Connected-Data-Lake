//! The DOOM engine that polydoom runs on `polyasm32-unknown-unknown` and on
//! the host: a `no_std` port of the `rust_doomgeneric` engine from Doom2Rust,
//! which ports doomgeneric, linuxdoom 1.10 and Chocolate Doom. The engine
//! carries their GPL-2.0-only license (`LICENSE`, `README.md`).
//!
//! One [`GameState`] holds every piece of game state, and two traits the
//! frontend implements carry every exchange with the outside world.
//!
//! - [`DoomPlatform`]: frames, sound, music, the clock, keys, the mouse, the
//!   window title and the console.
//! - [`DoomFileSystem`]: WAD, configuration and savegame files, each open file
//!   named by a [`FileId`].
//!
//! A frontend drives the engine through these entries.
//!
//! - [`init_game_state`]: builds the [`GameState`] around both backends and
//!   leaks it into a `&'static mut` for the rest of the process.
//! - [`doomgeneric_create`]: starts the game with the [`Options`] (and its
//!   [`Warp`]) the frontend fills in.
//! - [`doomgeneric_tick`]: one frame, the tic half [`doomgeneric_tic`] (the due
//!   game tics and the sound update) and then the render half
//!   [`doomgeneric_render`] (one melt step or the screen). A backend calls each
//!   half on its own to place the two apart.
//! - [`i_quit`]: runs the exit handlers once and raises the quit flag the
//!   frontend ends the run on.
//!
//! A platform that plays the music itself receives the `GENMIDI` lump through
//! [`DoomPlatform::music_open`], parses it with [`GenMidi`], plays it with
//! [`MusicPlayer`] and takes each request as a [`MusicCommand`].

#![allow(
    clippy::as_conversions,
    reason = "the engine keeps the integer arithmetic of the C source: each \
cast is the C conversion (truncation, wrap or sign reinterpretation) that demo \
playback, savegames and the fixed-point renderer reproduce bit for bit"
)]
#![deny(unsafe_code)]
#![no_std]

#[macro_use]
extern crate alloc;

// Macros
#[macro_use]
mod console;
#[macro_use]
mod raw_enum;

// Primitives
mod enum_array;
mod fixed_cstr;
mod index;
mod le;
mod m_bbox;
mod m_fixed;
mod m_random;
mod tables;

// Definitions & Game state
mod consts;
mod d_items;
mod d_mode;
mod d_player;
mod d_ticcmd;
mod doomdef;
mod doomstat;
mod dstrings;
mod dummy;
mod game_state;
mod info;

// Configuration
mod m_config;
mod m_controls;
mod m_misc;
mod options;

// Main loop & Game flow
mod d_event;
mod d_iwad;
mod d_loop;
mod d_main;
mod d_net;
mod doomgeneric;
mod g_game;

// Platform interface
mod filesystem;
mod i_input;
mod i_joystick;
mod i_sound;
mod i_system;
mod i_timer;
mod i_video;
mod platform;

// Play simulation
mod line_effects;
mod p_ceilng;
mod p_doors;
mod p_enemy;
mod p_floor;
mod p_inter;
mod p_lights;
mod p_map;
mod p_maputl;
mod p_mobj;
mod p_plats;
mod p_pspr;
mod p_saveg;
mod p_setup;
mod p_sight;
mod p_spec;
mod p_switch;
mod p_telept;
mod p_tick;
mod p_user;

// Rendering
mod f_wipe;
mod patch;
mod r_bsp;
mod r_data;
mod r_defs;
mod r_draw;
mod r_main;
mod r_plane;
mod r_segs;
mod r_sky;
mod r_things;
mod v_video;

// Screens & Menus
mod am_map;
mod f_finale;
mod hu_lib;
mod hu_stuff;
mod m_cheat;
mod m_menu;
mod st_lib;
mod st_stuff;
mod wi_stuff;

// Sound & Music
mod genmidi;
mod mus;
mod opl_music;
mod s_sound;
mod sfx_mixer;
mod sounds;

// WAD
mod w_main;
mod w_wad;

// Re-exports
pub use self::{
    d_main::{doomgeneric_render, doomgeneric_tic, doomgeneric_tick},
    doomgeneric::doomgeneric_create,
    filesystem::{DoomFileSystem, FileId},
    game_state::{GameState, init_game_state},
    genmidi::GenMidi,
    i_system::i_quit,
    opl_music::MusicPlayer,
    options::{Options, Warp},
    platform::{DoomPlatform, MusicCommand},
};
