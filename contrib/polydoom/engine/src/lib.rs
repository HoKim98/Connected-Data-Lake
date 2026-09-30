#![no_std]
#![deny(unsafe_code)]

#[macro_use]
extern crate alloc;

#[macro_use]
mod console;
#[macro_use]
mod raw_enum;

pub(crate) mod am_map;
pub(crate) mod d_event;
pub(crate) mod d_items;
pub(crate) mod d_iwad;
pub(crate) mod d_loop;
pub(crate) mod d_main;
pub(crate) mod d_mode;
pub(crate) mod d_net;
pub(crate) mod d_player;
pub(crate) mod d_ticcmd;
pub(crate) mod doomdef;
pub(crate) mod doomgeneric;
pub(crate) mod doomstat;
pub(crate) mod dstrings;
pub(crate) mod dummy;
pub(crate) mod enum_array;
pub(crate) mod f_finale;
pub(crate) mod f_wipe;
pub(crate) mod filesystem;
pub(crate) mod fixed_cstr;
pub(crate) mod g_game;
pub(crate) mod game_state;
pub(crate) mod genmidi;
pub(crate) mod hu_lib;
pub(crate) mod hu_stuff;
pub(crate) mod i_input;
pub(crate) mod i_joystick;
pub(crate) mod i_sound;
pub(crate) mod i_system;
pub(crate) mod i_timer;
pub(crate) mod i_video;
pub(crate) mod index;
pub(crate) mod info;
pub(crate) mod le;
pub(crate) mod line_effects;
pub(crate) mod m_bbox;
pub(crate) mod m_cheat;
pub(crate) mod m_config;
pub(crate) mod m_controls;
pub(crate) mod m_fixed;
pub(crate) mod m_menu;
pub(crate) mod m_misc;
pub(crate) mod m_random;
pub(crate) mod mus;
pub(crate) mod opl_music;
pub(crate) mod options;
pub(crate) mod p_ceilng;
pub(crate) mod p_doors;
pub(crate) mod p_enemy;
pub(crate) mod p_floor;
pub(crate) mod p_inter;
pub(crate) mod p_lights;
pub(crate) mod p_map;
pub(crate) mod p_maputl;
pub(crate) mod p_mobj;
pub(crate) mod p_plats;
pub(crate) mod p_pspr;
pub(crate) mod p_saveg;
pub(crate) mod p_setup;
pub(crate) mod p_sight;
pub(crate) mod p_spec;
pub(crate) mod p_switch;
pub(crate) mod p_telept;
pub(crate) mod p_tick;
pub(crate) mod p_user;
pub(crate) mod patch;
pub(crate) mod platform;
pub(crate) mod r_bsp;
pub(crate) mod r_data;
pub(crate) mod r_defs;
pub(crate) mod r_draw;
pub(crate) mod r_main;
pub(crate) mod r_plane;
pub(crate) mod r_segs;
pub(crate) mod r_sky;
pub(crate) mod r_things;
pub(crate) mod s_sound;
pub(crate) mod sfx_mixer;
pub(crate) mod sounds;
pub(crate) mod st_lib;
pub(crate) mod st_stuff;
pub(crate) mod statdump;
pub(crate) mod tables;
pub(crate) mod v_video;
pub(crate) mod w_main;
pub(crate) mod w_wad;
pub(crate) mod wi_stuff;


pub use d_main::{doomgeneric_render, doomgeneric_tic, doomgeneric_tick};
pub use doomgeneric::doomgeneric_create;
pub use filesystem::{DoomFileSystem, FileId};
pub use game_state::{init_game_state, GameState};
pub use genmidi::GenMidi;
pub use opl_music::MusicPlayer;
pub use options::{Options, Warp};
pub use platform::{DoomPlatform, MusicCommand};
