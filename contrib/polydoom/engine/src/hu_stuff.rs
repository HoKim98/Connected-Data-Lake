use alloc::string::String;
use alloc::string::ToString;

pub use crate::consts::hu_stuff::{
    HU_BROADCAST, HU_FONTSIZE, HU_FONTSTART, HU_INPUTX, HU_MSGHEIGHT,
    HU_MSGTIMEOUT, HU_MSGX, HU_MSGY, HU_TITLEX, HUSTR_1, HUSTR_2, HUSTR_3,
    HUSTR_4, HUSTR_5, HUSTR_6, HUSTR_7, HUSTR_8, HUSTR_9, HUSTR_10, HUSTR_11,
    HUSTR_12, HUSTR_13, HUSTR_14, HUSTR_15, HUSTR_16, HUSTR_17, HUSTR_18,
    HUSTR_19, HUSTR_20, HUSTR_21, HUSTR_22, HUSTR_23, HUSTR_24, HUSTR_25,
    HUSTR_26, HUSTR_27, HUSTR_28, HUSTR_29, HUSTR_30, HUSTR_31, HUSTR_32,
    HUSTR_E1M1, HUSTR_E1M2, HUSTR_E1M3, HUSTR_E1M4, HUSTR_E1M5, HUSTR_E1M6,
    HUSTR_E1M7, HUSTR_E1M8, HUSTR_E1M9, HUSTR_E2M1, HUSTR_E2M2, HUSTR_E2M3,
    HUSTR_E2M4, HUSTR_E2M5, HUSTR_E2M6, HUSTR_E2M7, HUSTR_E2M8, HUSTR_E2M9,
    HUSTR_E3M1, HUSTR_E3M2, HUSTR_E3M3, HUSTR_E3M4, HUSTR_E3M5, HUSTR_E3M6,
    HUSTR_E3M7, HUSTR_E3M8, HUSTR_E3M9, HUSTR_E4M1, HUSTR_E4M2, HUSTR_E4M3,
    HUSTR_E4M4, HUSTR_E4M5, HUSTR_E4M6, HUSTR_E4M7, HUSTR_E4M8, HUSTR_E4M9,
    KEY_LALT, PHUSTR_1, PHUSTR_2, PHUSTR_3, PHUSTR_4, PHUSTR_5, PHUSTR_6,
    PHUSTR_7, PHUSTR_8, PHUSTR_9, PHUSTR_10, PHUSTR_11, PHUSTR_12, PHUSTR_13,
    PHUSTR_14, PHUSTR_15, PHUSTR_16, PHUSTR_17, PHUSTR_18, PHUSTR_19,
    PHUSTR_20, PHUSTR_21, PHUSTR_22, PHUSTR_23, PHUSTR_24, PHUSTR_25,
    PHUSTR_26, PHUSTR_27, PHUSTR_28, PHUSTR_29, PHUSTR_30, PHUSTR_31,
    PHUSTR_32, PLAYER_NAMES, QUEUESIZE, THUSTR_1, THUSTR_2, THUSTR_3, THUSTR_4,
    THUSTR_5, THUSTR_6, THUSTR_7, THUSTR_8, THUSTR_9, THUSTR_10, THUSTR_11,
    THUSTR_12, THUSTR_13, THUSTR_14, THUSTR_15, THUSTR_16, THUSTR_17,
    THUSTR_18, THUSTR_19, THUSTR_20, THUSTR_21, THUSTR_22, THUSTR_23,
    THUSTR_24, THUSTR_25, THUSTR_26, THUSTR_27, THUSTR_28, THUSTR_29,
    THUSTR_30, THUSTR_31, THUSTR_32,
};
use crate::d_event::EvType;
use crate::d_event::Event;
use crate::d_mode::GameMission;
use crate::d_mode::GameMode;
use crate::d_mode::GameVersion;
use crate::d_player::PlayerId;
use crate::doomdef::MAXPLAYERS;
use crate::filesystem::DoomFileSystem;
use crate::g_game::GGameState;
use crate::game_state::GameState;
use crate::hu_lib::{
    HuIText, HuSText, HuTextLine, hulib_add_char_to_text_line,
    hulib_add_message_to_stext, hulib_draw_itext, hulib_draw_stext,
    hulib_draw_text_line, hulib_erase_itext, hulib_erase_stext,
    hulib_erase_text_line, hulib_init_itext, hulib_init_stext,
    hulib_init_text_line, hulib_key_in_itext, hulib_reset_itext,
};
use crate::index::ToIndex;
use crate::m_controls::KEY_ENTER;
use crate::m_controls::KEY_ESCAPE;
use crate::m_controls::KEY_RALT;
use crate::m_controls::KEY_RSHIFT;
use crate::m_controls::MControlsState;
use crate::s_sound::SoundOrigin;
use crate::s_sound::s_start_sound;
use crate::sounds::SfxName;
use crate::v_video::cache_loaded_patch;
use crate::w_wad::LumpNum;
use crate::w_wad::WWadState;
use crate::w_wad::{get_num_for_name, lump_bytes};

pub struct HuStuffState {
    pub plr: PlayerId,
    pub hu_font: [Option<LumpNum>; 63],
    pub w_title: HuTextLine,
    pub chat_on: bool,
    pub w_chat: HuIText,
    pub chat_dest: [u8; MAXPLAYERS],
    pub w_inputbuffer: [HuIText; MAXPLAYERS],
    pub message_on: bool,
    pub message_dontfuckwithme: bool,
    pub message_nottobefuckedwith: bool,
    pub w_message: HuSText,
    pub message_counter: i32,
    pub headsupactive: bool,
    pub chatchars: [u8; 128],
    pub head: i32,
    pub tail: i32,
    pub chat_macros: [Option<&'static str>; 10],
    pub hu_responder_altdown: bool,
    pub hu_responder_num_nobrainers: i32,
}

impl Default for HuStuffState {
    fn default() -> Self {
        Self {
            plr: PlayerId(0),
            hu_font: [None; 63],
            w_title: HuTextLine {
                x: 0,
                y: 0,
                sc: 0,
                l: String::new(),
                needsupdate: 0,
            },
            chat_on: false,
            w_chat: HuIText {
                l: HuTextLine {
                    x: 0,
                    y: 0,
                    sc: 0,
                    l: String::new(),
                    needsupdate: 0,
                },
                lm: 0,
                laston: false,
            },
            chat_dest: [0; MAXPLAYERS],
            w_inputbuffer: [
                new_hu_itext_t(),
                new_hu_itext_t(),
                new_hu_itext_t(),
                new_hu_itext_t(),
            ],
            message_on: false,
            message_dontfuckwithme: false,
            message_nottobefuckedwith: false,
            w_message: HuSText {
                l: [
                    new_hu_textline_t(),
                    new_hu_textline_t(),
                    new_hu_textline_t(),
                    new_hu_textline_t(),
                ],
                h: 0,
                cl: 0,
                laston: false,
            },
            message_counter: 0,
            headsupactive: false,
            chatchars: [0; 128],
            head: 0,
            tail: 0,
            chat_macros: [
                Some("No"),
                Some("I'm ready to kick butt!"),
                Some("I'm OK."),
                Some("I'm not looking too good!"),
                Some("Help!"),
                Some("You suck!"),
                Some("Next time, scumbag..."),
                Some("Come here!"),
                Some("I'll take care of it."),
                Some("Yes"),
            ],
            hu_responder_altdown: false,
            hu_responder_num_nobrainers: 0,
        }
    }
}
const fn new_hu_itext_t() -> HuIText {
    HuIText {
        l: HuTextLine {
            x: 0,
            y: 0,
            sc: 0,
            l: String::new(),
            needsupdate: 0,
        },
        lm: 0,
        laston: false,
    }
}
const fn new_hu_textline_t() -> HuTextLine {
    HuTextLine {
        x: 0,
        y: 0,
        sc: 0,
        l: String::new(),
        needsupdate: 0,
    }
}
pub static MAPNAMES: [&str; 45] = [
    HUSTR_E1M1, HUSTR_E1M2, HUSTR_E1M3, HUSTR_E1M4, HUSTR_E1M5, HUSTR_E1M6,
    HUSTR_E1M7, HUSTR_E1M8, HUSTR_E1M9, HUSTR_E2M1, HUSTR_E2M2, HUSTR_E2M3,
    HUSTR_E2M4, HUSTR_E2M5, HUSTR_E2M6, HUSTR_E2M7, HUSTR_E2M8, HUSTR_E2M9,
    HUSTR_E3M1, HUSTR_E3M2, HUSTR_E3M3, HUSTR_E3M4, HUSTR_E3M5, HUSTR_E3M6,
    HUSTR_E3M7, HUSTR_E3M8, HUSTR_E3M9, HUSTR_E4M1, HUSTR_E4M2, HUSTR_E4M3,
    HUSTR_E4M4, HUSTR_E4M5, HUSTR_E4M6, HUSTR_E4M7, HUSTR_E4M8, HUSTR_E4M9,
    "NEWLEVEL", "NEWLEVEL", "NEWLEVEL", "NEWLEVEL", "NEWLEVEL", "NEWLEVEL",
    "NEWLEVEL", "NEWLEVEL", "NEWLEVEL",
];
pub static MAPNAMES_COMMERCIAL: [&str; 96] = [
    HUSTR_1, HUSTR_2, HUSTR_3, HUSTR_4, HUSTR_5, HUSTR_6, HUSTR_7, HUSTR_8,
    HUSTR_9, HUSTR_10, HUSTR_11, HUSTR_12, HUSTR_13, HUSTR_14, HUSTR_15,
    HUSTR_16, HUSTR_17, HUSTR_18, HUSTR_19, HUSTR_20, HUSTR_21, HUSTR_22,
    HUSTR_23, HUSTR_24, HUSTR_25, HUSTR_26, HUSTR_27, HUSTR_28, HUSTR_29,
    HUSTR_30, HUSTR_31, HUSTR_32, PHUSTR_1, PHUSTR_2, PHUSTR_3, PHUSTR_4,
    PHUSTR_5, PHUSTR_6, PHUSTR_7, PHUSTR_8, PHUSTR_9, PHUSTR_10, PHUSTR_11,
    PHUSTR_12, PHUSTR_13, PHUSTR_14, PHUSTR_15, PHUSTR_16, PHUSTR_17,
    PHUSTR_18, PHUSTR_19, PHUSTR_20, PHUSTR_21, PHUSTR_22, PHUSTR_23,
    PHUSTR_24, PHUSTR_25, PHUSTR_26, PHUSTR_27, PHUSTR_28, PHUSTR_29,
    PHUSTR_30, PHUSTR_31, PHUSTR_32, THUSTR_1, THUSTR_2, THUSTR_3, THUSTR_4,
    THUSTR_5, THUSTR_6, THUSTR_7, THUSTR_8, THUSTR_9, THUSTR_10, THUSTR_11,
    THUSTR_12, THUSTR_13, THUSTR_14, THUSTR_15, THUSTR_16, THUSTR_17,
    THUSTR_18, THUSTR_19, THUSTR_20, THUSTR_21, THUSTR_22, THUSTR_23,
    THUSTR_24, THUSTR_25, THUSTR_26, THUSTR_27, THUSTR_28, THUSTR_29,
    THUSTR_30, THUSTR_31, THUSTR_32,
];
pub fn hu_init(
    fs: &dyn DoomFileSystem,
    hu_stuff: &mut HuStuffState,
    w_wad: &mut WWadState,
) {
    for (i, code) in (HU_FONTSTART..HU_FONTSTART + HU_FONTSIZE).enumerate() {
        let buffer = format!("STCFN{code:03}");
        let lumpnum = get_num_for_name(w_wad, &buffer);
        lump_bytes(fs, w_wad, lumpnum);
        hu_stuff.hu_font[i] = Some(lumpnum);
    }
}
pub fn hu_stop(hu_stuff: &mut HuStuffState) {
    hu_stuff.headsupactive = false;
}
pub fn hu_start(state: &mut GameState) {
    if state.ui.hu_stuff.headsupactive {
        hu_stop(&mut state.ui.hu_stuff);
    }
    state.ui.hu_stuff.plr = state.game.g_game.consoleplayer;
    state.ui.hu_stuff.message_on = false;
    state.ui.hu_stuff.message_dontfuckwithme = false;
    state.ui.hu_stuff.message_nottobefuckedwith = false;
    state.ui.hu_stuff.chat_on = false;
    let hu_font0 = state.ui.hu_stuff.hu_font[0];
    let hu_font0_height = cache_loaded_patch(
        &*state.assets.fs,
        &mut state.assets.w_wad,
        hu_font0,
    )
    .height();
    hulib_init_stext(
        &mut state.ui.hu_stuff.w_message,
        HU_MSGX,
        HU_MSGY,
        HU_MSGHEIGHT,
        HU_FONTSTART,
        hu_font0_height,
    );
    hulib_init_text_line(
        &mut state.ui.hu_stuff.w_title,
        HU_TITLEX,
        167 - hu_font0_height,
        HU_FONTSTART,
    );
    let s: &str = if state.game.doomstat.gameversion == GameVersion::Chex {
        MAPNAMES[(state.game.g_game.gamemap - 1).idx()]
    } else {
        match state.game.doomstat.gamemission.base() {
            GameMission::Doom => {
                MAPNAMES[((state.game.g_game.gameepisode - 1) * 9
                    + state.game.g_game.gamemap
                    - 1)
                .idx()]
            }
            GameMission::Doom2 => {
                MAPNAMES_COMMERCIAL[(state.game.g_game.gamemap - 1).idx()]
            }
            GameMission::PackPlut => {
                MAPNAMES_COMMERCIAL[(state.game.g_game.gamemap - 1 + 32).idx()]
            }
            GameMission::PackTnt => {
                MAPNAMES_COMMERCIAL[(state.game.g_game.gamemap - 1 + 64).idx()]
            }
            _ => "Unknown level",
        }
    };
    for b in s.bytes() {
        hulib_add_char_to_text_line(&mut state.ui.hu_stuff.w_title, b);
    }
    hulib_init_itext(
        &mut state.ui.hu_stuff.w_chat,
        HU_INPUTX,
        HU_MSGY + HU_MSGHEIGHT * (hu_font0_height + 1),
        HU_FONTSTART,
    );
    for inputbuffer in
        state.ui.hu_stuff.w_inputbuffer.iter_mut().take(MAXPLAYERS)
    {
        hulib_init_itext(inputbuffer, 0, 0, 0);
    }
    state.ui.hu_stuff.headsupactive = true;
}
pub fn hu_drawer(state: &mut GameState) {
    let message_on = state.ui.hu_stuff.message_on;
    let w_message = state.ui.hu_stuff.w_message.clone();
    hulib_draw_stext(state, &w_message, message_on);
    let chat_on = state.ui.hu_stuff.chat_on;
    let w_chat = state.ui.hu_stuff.w_chat.clone();
    hulib_draw_itext(state, &w_chat, chat_on);
    if state.ui.am_map.automapactive {
        let w_title = state.ui.hu_stuff.w_title.clone();
        hulib_draw_text_line(state, &w_title, false);
    }
}
pub fn erase(state: &mut GameState) {
    let message_on = state.ui.hu_stuff.message_on;
    let mut w_message = state.ui.hu_stuff.w_message.clone();
    hulib_erase_stext(state, &mut w_message, message_on);
    state.ui.hu_stuff.w_message = w_message;
    let chat_on = state.ui.hu_stuff.chat_on;
    let mut w_chat = state.ui.hu_stuff.w_chat.clone();
    hulib_erase_itext(state, &mut w_chat, chat_on);
    state.ui.hu_stuff.w_chat = w_chat;
    let mut w_title = state.ui.hu_stuff.w_title.clone();
    hulib_erase_text_line(state, &mut w_title);
    state.ui.hu_stuff.w_title = w_title;
}
pub fn hu_ticker(state: &mut GameState) {
    if state.ui.hu_stuff.message_counter != 0 && {
        state.ui.hu_stuff.message_counter -= 1;
        state.ui.hu_stuff.message_counter == 0
    } {
        state.ui.hu_stuff.message_on = false;
        state.ui.hu_stuff.message_nottobefuckedwith = false;
    }
    if (state.ui.m_menu.show_messages != 0
        || state.ui.hu_stuff.message_dontfuckwithme)
        && (state
            .game
            .g_game
            .player_mut(state.ui.hu_stuff.plr)
            .message
            .is_some()
            && !state.ui.hu_stuff.message_nottobefuckedwith
            || state
                .game
                .g_game
                .player_mut(state.ui.hu_stuff.plr)
                .message
                .is_some()
                && state.ui.hu_stuff.message_dontfuckwithme)
    {
        hulib_add_message_to_stext(
            &mut state.ui.hu_stuff.w_message,
            None,
            state
                .game
                .g_game
                .player_mut(state.ui.hu_stuff.plr)
                .message
                .as_deref()
                .expect(
                    "the condition above checked that a message is pending",
                ),
        );
        state.game.g_game.player_mut(state.ui.hu_stuff.plr).message = None;
        state.ui.hu_stuff.message_on = true;
        state.ui.hu_stuff.message_counter = HU_MSGTIMEOUT;
        state.ui.hu_stuff.message_nottobefuckedwith =
            state.ui.hu_stuff.message_dontfuckwithme;
        state.ui.hu_stuff.message_dontfuckwithme = false;
    }
    if state.game.g_game.netgame {
        for (i, player_name) in PLAYER_NAMES.iter().enumerate() {
            let c: u8 = state.game.g_game.players[i].cmd.chatchar;
            if state.game.g_game.playeringame[i]
                && i != state.game.g_game.consoleplayer.slot()
                && c != 0
            {
                if c <= HU_BROADCAST {
                    state.ui.hu_stuff.chat_dest[i] = c;
                } else {
                    let rc = i32::from(hulib_key_in_itext(
                        &mut state.ui.hu_stuff.w_inputbuffer[i],
                        c,
                    ));
                    if rc != 0 && i32::from(c) == KEY_ENTER {
                        if !state.ui.hu_stuff.w_inputbuffer[i].l.l.is_empty()
                            && (i32::from(state.ui.hu_stuff.chat_dest[i])
                                == state.game.g_game.consoleplayer.as_i32() + 1
                                || state.ui.hu_stuff.chat_dest[i]
                                    == HU_BROADCAST)
                        {
                            hulib_add_message_to_stext(
                                &mut state.ui.hu_stuff.w_message,
                                Some(player_name),
                                &state.ui.hu_stuff.w_inputbuffer[i].l.l,
                            );
                            state.ui.hu_stuff.message_nottobefuckedwith = true;
                            state.ui.hu_stuff.message_on = true;
                            state.ui.hu_stuff.message_counter = HU_MSGTIMEOUT;
                            if state.game.doomstat.gamemode
                                == GameMode::Commercial
                            {
                                s_start_sound(
                                    state,
                                    SoundOrigin::None,
                                    SfxName::Radio,
                                );
                            } else {
                                s_start_sound(
                                    state,
                                    SoundOrigin::None,
                                    SfxName::Tink,
                                );
                            }
                        }
                        hulib_reset_itext(
                            &mut state.ui.hu_stuff.w_inputbuffer[i],
                        );
                    }
                }
                state.game.g_game.players[i].cmd.chatchar = 0_u8;
            }
        }
    }
}
pub fn queue_chat_char(
    g_game: &mut GGameState,
    hu_stuff: &mut HuStuffState,
    c: u8,
) {
    if (hu_stuff.head + 1) & (QUEUESIZE - 1) == hu_stuff.tail {
        g_game.player_mut(hu_stuff.plr).message =
            Some("[Message unsent]".to_string());
    } else {
        hu_stuff.chatchars[hu_stuff.head.idx()] = c;
        hu_stuff.head = (hu_stuff.head + 1) & (QUEUESIZE - 1);
    }
}
pub fn dequeue_chat_char(state: &mut HuStuffState) -> u8 {
    if state.head == state.tail {
        0
    } else {
        let c = state.chatchars[state.tail.idx()];
        state.tail = (state.tail + 1) & (QUEUESIZE - 1);
        c
    }
}
pub fn hu_responder(
    g_game: &mut GGameState,
    hu_stuff: &mut HuStuffState,
    m_controls: &MControlsState,
    ev: &Event,
) -> bool {
    let mut eatkey: bool = false;
    let mut numplayers: i32 = 0;
    for i in 0..MAXPLAYERS {
        numplayers += i32::from(g_game.playeringame[i]);
    }
    if ev.data1 == KEY_RSHIFT {
        return false;
    } else if ev.data1 == KEY_RALT || ev.data1 == KEY_LALT {
        hu_stuff.hu_responder_altdown = ev.kind == EvType::Keydown;
        return false;
    }
    if ev.kind != EvType::Keydown {
        return false;
    }
    if !hu_stuff.chat_on {
        if ev.data1 == m_controls.key_message_refresh {
            hu_stuff.message_on = true;
            hu_stuff.message_counter = HU_MSGTIMEOUT;
            eatkey = true;
        } else if g_game.netgame && ev.data2 == m_controls.key_multi_msg {
            hu_stuff.chat_on = true;
            eatkey = hu_stuff.chat_on;
            hulib_reset_itext(&mut hu_stuff.w_chat);
            queue_chat_char(g_game, hu_stuff, HU_BROADCAST);
        } else if g_game.netgame && numplayers > 2 {
            for i in 0..MAXPLAYERS {
                if ev.data2 == m_controls.key_multi_msgplayer[i] {
                    if g_game.playeringame[i]
                        && i != g_game.consoleplayer.slot()
                    {
                        hu_stuff.chat_on = true;
                        eatkey = hu_stuff.chat_on;
                        hulib_reset_itext(&mut hu_stuff.w_chat);
                        queue_chat_char(g_game, hu_stuff, (i + 1) as u8);
                        break;
                    } else if i == g_game.consoleplayer.slot() {
                        hu_stuff.hu_responder_num_nobrainers += 1;
                        if hu_stuff.hu_responder_num_nobrainers < 3 {
                            g_game.player_mut(hu_stuff.plr).message =
                                Some("You mumble to yourself".to_string());
                        } else if hu_stuff.hu_responder_num_nobrainers < 6 {
                            g_game.player_mut(hu_stuff.plr).message =
                                Some("Who's there?".to_string());
                        } else if hu_stuff.hu_responder_num_nobrainers < 9 {
                            g_game.player_mut(hu_stuff.plr).message =
                                Some("You scare yourself".to_string());
                        } else if hu_stuff.hu_responder_num_nobrainers < 32 {
                            g_game.player_mut(hu_stuff.plr).message =
                                Some("You start to rave".to_string());
                        } else {
                            g_game.player_mut(hu_stuff.plr).message =
                                Some("You've lost it...".to_string());
                        }
                    }
                }
            }
        }
    } else if hu_stuff.hu_responder_altdown {
        let c: u8 = (ev.data1 - '0' as i32).cast_unsigned() as u8;
        if i32::from(c) > 9 {
            return false;
        }
        let macromessage = hu_stuff.chat_macros[c as usize].unwrap_or("");
        queue_chat_char(g_game, hu_stuff, KEY_ENTER as u8);
        for b in macromessage.bytes() {
            queue_chat_char(g_game, hu_stuff, b);
        }
        queue_chat_char(g_game, hu_stuff, KEY_ENTER as u8);
        hu_stuff.chat_on = false;
        g_game.player_mut(hu_stuff.plr).message =
            Some(macromessage.to_string());
        eatkey = true;
    } else {
        let c: u8 = ev.data2.cast_unsigned() as u8;
        eatkey = hulib_key_in_itext(&mut hu_stuff.w_chat, c);
        if eatkey {
            queue_chat_char(g_game, hu_stuff, c);
        }
        if i32::from(c) == KEY_ENTER {
            hu_stuff.chat_on = false;
            if !hu_stuff.w_chat.l.l.is_empty() {
                g_game.player_mut(hu_stuff.plr).message =
                    Some(hu_stuff.w_chat.l.l.clone());
            }
        } else if i32::from(c) == KEY_ESCAPE {
            hu_stuff.chat_on = false;
        }
    }
    eatkey
}
