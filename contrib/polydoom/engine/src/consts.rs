//! Every constant this crate defines.

pub(crate) mod am_map {
    use crate::d_event::EvType;
    use crate::d_event::Event;
    use crate::m_fixed::FRACBITS;
    use crate::m_fixed::FRACUNIT;

    pub const AM_MSGHEADER: i32 = (('a' as i32) << 24) + (('m' as i32) << 16);

    pub const AM_MSGENTERED: i32 = AM_MSGHEADER | ('e' as i32) << 8;

    pub const AM_MSGEXITED: i32 = AM_MSGHEADER | ('x' as i32) << 8;

    pub const REDS: i32 = 256 - 5 * 16;

    pub const REDRANGE: i32 = 16;

    pub const GREENS: i32 = 7 * 16;

    pub const GRAYS: i32 = 6 * 16;

    pub const GRAYSRANGE: i32 = 16;

    pub const BROWNS: i32 = 4 * 16;

    pub const YELLOWS: i32 = 256 - 32 + 7;

    pub const BLACK: i32 = 0;

    pub const WHITE: i32 = 256 - 47;

    pub const BACKGROUND: i32 = BLACK;

    pub const WALLCOLORS: i32 = REDS;

    pub const WALLRANGE: i32 = REDRANGE;

    pub const TSWALLCOLORS: i32 = GRAYS;

    pub const FDWALLCOLORS: i32 = BROWNS;

    pub const CDWALLCOLORS: i32 = YELLOWS;

    pub const THINGCOLORS: i32 = GREENS;

    pub const SECRETWALLCOLORS: i32 = WALLCOLORS;

    pub const GRIDCOLORS: i32 = GRAYS + GRAYSRANGE / 2;

    pub const XHAIRCOLORS: i32 = GRAYS;

    pub const AM_NUMMARKPOINTS: usize = 10;

    pub const INITSCALEMTOF: f64 = 0.2f64 * (FRACUNIT).to_bits() as f64;

    pub const M_ZOOMIN: i32 = (1.02f64 * (FRACUNIT).to_bits() as f64) as i32;

    pub const M_ZOOMOUT: i32 = ((FRACUNIT).to_bits() as f64 / 1.02f64) as i32;

    pub const R_0: i32 = 8 * 16 * FRACUNIT.to_bits() / 7;

    pub const R_1: i32 = 8 * 16 * FRACUNIT.to_bits() / 7;

    pub const R: i32 = 1 << FRACBITS;

    pub(crate) const ST_NOTIFY_ENTERED: Event = Event {
        kind: EvType::Keyup,
        data1: AM_MSGENTERED,
        data2: 0,
        data3: 0,
        data4: 0,
    };

    pub(crate) const ST_NOTIFY_EXITED: Event = Event {
        kind: EvType::Keydown,
        data1: EvType::Keyup as i32,
        data2: AM_MSGEXITED,
        data3: 0,
        data4: 0,
    };

    pub(crate) const THEIR_COLORS: [i32; 4] = [GREENS, GRAYS, BROWNS, REDS];
}

pub(crate) mod d_event {
    pub(crate) const MAXEVENTS: usize = 64;
}

pub(crate) mod d_iwad {
    pub const FILES_DIR: &str = ".";

    pub const DIR_SEPARATOR: char = '/';

    pub const DIR_SEPARATOR_S: &str = "/";
}

pub(crate) mod d_loop {
    pub const NET_MAXPLAYERS: u32 = 8;

    pub const BACKUPTICS: i32 = 128;
}

pub(crate) mod d_main {
    use crate::d_main::MissionPack;
    use crate::d_mode::GameMission;
    use crate::fixed_cstr::FixedCStr;

    pub const PACKAGE_STRING: FixedCStr<17> = FixedCStr(*b"Doom Generic 0.1\0");

    pub const D_DEVSTR: FixedCStr<22> = FixedCStr(*b"Development mode ON.\n\0");

    pub const HUSTR_KEYGREEN: i32 = 'g' as i32;

    pub const HUSTR_KEYINDIGO: i32 = 'i' as i32;

    pub const HUSTR_KEYBROWN: i32 = 'b' as i32;

    pub const HUSTR_KEYRED: i32 = 'r' as i32;

    pub(crate) const PACKS: [MissionPack; 3] = [
        MissionPack {
            name: "doom2",
            mission: GameMission::Doom2,
        },
        MissionPack {
            name: "tnt",
            mission: GameMission::PackTnt,
        },
        MissionPack {
            name: "plutonia",
            mission: GameMission::PackPlut,
        },
    ];
}

pub(crate) mod d_net {
    use crate::d_loop::LoopInterface;
    use crate::d_main::d_process_events;
    use crate::d_net::run_tic;
    use crate::g_game::g_build_ticcmd;
    use crate::m_menu::m_ticker;

    pub(crate) const DOOM_LOOP_INTERFACE: LoopInterface = LoopInterface {
        process_events: Some(d_process_events),
        build_ticcmd: Some(g_build_ticcmd),
        run_tic: Some(run_tic),
        run_menu: Some(m_ticker),
    };
}

pub(crate) mod d_player {
    pub const NUMAMMO: usize = 4;

    pub const NUMPSPRITES: usize = 2;

    // CheatFlags::NOCLIP/CheatFlags::GODMODE/CheatFlags::NOMOMENTUM are bit
    // flags (1/2/4) combined with bitwise OR/AND/XOR into a single `cheats`
    // field, not mutually-exclusive enum variants - not a candidate for
    // enum conversion.
    pub const NUMPOWERS: usize = 6;

    pub const NUMWEAPONS: usize = 9;
}

pub(crate) mod d_ticcmd {
    pub const BTS_SAVESHIFT: u32 = 2;

    pub const BTS_SAVEMASK: u8 = 28;

    pub const BTS_SAVEGAME: u8 = 2;

    pub const BTS_PAUSE: u8 = 1;

    pub const BT_WEAPONSHIFT: u32 = 3;

    pub const BT_WEAPONMASK: u8 = 56;

    pub const BT_CHANGE: u8 = 4;

    pub const BT_SPECIALMASK: u8 = 3;

    pub const BT_SPECIAL: u8 = 128;

    pub const BT_USE: u8 = 2;

    pub const BT_ATTACK: u8 = 1;
}

pub(crate) mod doomdef {
    pub const MAXPLAYERS: usize = 4;

    pub const TICRATE: i32 = 35;

    pub const SCREENWIDTH: i32 = 320;

    pub const SCREENHEIGHT: i32 = 200;
}

pub(crate) mod doomgeneric {
    pub const DOOMGENERIC_RESX: i32 = 640;

    pub const DOOMGENERIC_RESY: i32 = 400;
}

pub(crate) mod f_finale {
    use crate::d_mode::GameMission;
    use crate::f_finale::{CastInfo, TextScreen};
    use crate::p_mobj::MobjType;

    pub const E1TEXT: &str = "Once you beat the big badasses and\nclean out the moon base you're supposed\nto win, aren't you? Aren't you? Where's\nyour fat reward and ticket home? What\nthe hell is this? It's not supposed to\nend this way!\n\nIt stinks like rotten meat, but looks\nlike the lost Deimos base.  Looks like\nyou're stuck on The Shores of Hell.\nThe only way out is through.\n\nTo continue the DOOM experience, play\nThe Shores of Hell and its amazing\nsequel, Inferno!\n";

    pub const E2TEXT: &str = "You've done it! The hideous cyber-\ndemon lord that ruled the lost Deimos\nmoon base has been slain and you\nare triumphant! But ... where are\nyou? You clamber to the edge of the\nmoon and look down to see the awful\ntruth.\n\nDeimos floats above Hell itself!\nYou've never heard of anyone escaping\nfrom Hell, but you'll make the bastards\nsorry they ever heard of you! Quickly,\nyou rappel down to  the surface of\nHell.\n\nNow, it's on to the final chapter of\nDOOM! -- Inferno.";

    pub const E3TEXT: &str = "The loathsome spiderdemon that\nmasterminded the invasion of the moon\nbases and caused so much death has had\nits ass kicked for all time.\n\nA hidden doorway opens and you enter.\nYou've proven too tough for Hell to\ncontain, and now Hell at last plays\nfair -- for you emerge from the door\nto see the green fields of Earth!\nHome at last.\n\nYou wonder what's been happening on\nEarth while you were battling evil\nunleashed. It's good that no Hell-\nspawn could have come through that\ndoor with you ...";

    pub const E4TEXT: &str = "the spider mastermind must have sent forth\nits legions of hellspawn before your\nfinal confrontation with that terrible\nbeast from hell.  but you stepped forward\nand brought forth eternal damnation and\nsuffering upon the horde as a true hero\nwould in the face of something so evil.\n\nbesides, someone was gonna pay for what\nhappened to daisy, your pet rabbit.\n\nbut now, you see spread before you more\npotential pain and gibbitude as a nation\nof demons run amok among our cities.\n\nnext stop, hell on earth!";

    pub const C1TEXT: &str = "YOU HAVE ENTERED DEEPLY INTO THE INFESTED\nSTARPORT. BUT SOMETHING IS WRONG. THE\nMONSTERS HAVE BROUGHT THEIR OWN REALITY\nWITH THEM, AND THE STARPORT'S TECHNOLOGY\nIS BEING SUBVERTED BY THEIR PRESENCE.\n\nAHEAD, YOU SEE AN OUTPOST OF HELL, A\nFORTIFIED ZONE. IF YOU CAN GET PAST IT,\nYOU CAN PENETRATE INTO THE HAUNTED HEART\nOF THE STARBASE AND FIND THE CONTROLLING\nSWITCH WHICH HOLDS EARTH'S POPULATION\nHOSTAGE.";

    pub const C2TEXT: &str = "YOU HAVE WON! YOUR VICTORY HAS ENABLED\nHUMANKIND TO EVACUATE EARTH AND ESCAPE\nTHE NIGHTMARE.  NOW YOU ARE THE ONLY\nHUMAN LEFT ON THE FACE OF THE PLANET.\nCANNIBAL MUTATIONS, CARNIVOROUS ALIENS,\nAND EVIL SPIRITS ARE YOUR ONLY NEIGHBORS.\nYOU SIT BACK AND WAIT FOR DEATH, CONTENT\nTHAT YOU HAVE SAVED YOUR SPECIES.\n\nBUT THEN, EARTH CONTROL BEAMS DOWN A\nMESSAGE FROM SPACE: \"SENSORS HAVE LOCATED\nTHE SOURCE OF THE ALIEN INVASION. IF YOU\nGO THERE, YOU MAY BE ABLE TO BLOCK THEIR\nENTRY.  THE ALIEN BASE IS IN THE HEART OF\nYOUR OWN HOME CITY, NOT FAR FROM THE\nSTARPORT.\" SLOWLY AND PAINFULLY YOU GET\nUP AND RETURN TO THE FRAY.";

    pub const C3TEXT: &str = "YOU ARE AT THE CORRUPT HEART OF THE CITY,\nSURROUNDED BY THE CORPSES OF YOUR ENEMIES.\nYOU SEE NO WAY TO DESTROY THE CREATURES'\nENTRYWAY ON THIS SIDE, SO YOU CLENCH YOUR\nTEETH AND PLUNGE THROUGH IT.\n\nTHERE MUST BE A WAY TO CLOSE IT ON THE\nOTHER SIDE. WHAT DO YOU CARE IF YOU'VE\nGOT TO GO THROUGH HELL TO GET TO IT?";

    pub const C4TEXT: &str = "THE HORRENDOUS VISAGE OF THE BIGGEST\nDEMON YOU'VE EVER SEEN CRUMBLES BEFORE\nYOU, AFTER YOU PUMP YOUR ROCKETS INTO\nHIS EXPOSED BRAIN. THE MONSTER SHRIVELS\nUP AND DIES, ITS THRASHING LIMBS\nDEVASTATING UNTOLD MILES OF HELL'S\nSURFACE.\n\nYOU'VE DONE IT. THE INVASION IS OVER.\nEARTH IS SAVED. HELL IS A WRECK. YOU\nWONDER WHERE BAD FOLKS WILL GO WHEN THEY\nDIE, NOW. WIPING THE SWEAT FROM YOUR\nFOREHEAD YOU BEGIN THE LONG TREK BACK\nHOME. REBUILDING EARTH OUGHT TO BE A\nLOT MORE FUN THAN RUINING IT WAS.\n";

    pub const C5TEXT: &str = "CONGRATULATIONS, YOU'VE FOUND THE SECRET\nLEVEL! LOOKS LIKE IT'S BEEN BUILT BY\nHUMANS, RATHER THAN DEMONS. YOU WONDER\nWHO THE INMATES OF THIS CORNER OF HELL\nWILL BE.";

    pub const C6TEXT: &str = "CONGRATULATIONS, YOU'VE FOUND THE\nSUPER SECRET LEVEL!  YOU'D BETTER\nBLAZE THROUGH THIS ONE!\n";

    pub const P1TEXT: &str = "You gloat over the steaming carcass of the\nGuardian.  With its death, you've wrested\nthe Accelerator from the stinking claws\nof Hell.  You relax and glance around the\nroom.  Damn!  There was supposed to be at\nleast one working prototype, but you can't\nsee it. The demons must have taken it.\n\nYou must find the prototype, or all your\nstruggles will have been wasted. Keep\nmoving, keep fighting, keep killing.\nOh yes, keep living, too.";

    pub const P2TEXT: &str = "Even the deadly Arch-Vile labyrinth could\nnot stop you, and you've gotten to the\nprototype Accelerator which is soon\nefficiently and permanently deactivated.\n\nYou're good at that kind of thing.";

    pub const P3TEXT: &str = "You've bashed and battered your way into\nthe heart of the devil-hive.  Time for a\nSearch-and-Destroy mission, aimed at the\nGatekeeper, whose foul offspring is\ncascading to Earth.  Yeah, he's bad. But\nyou know who's worse!\n\nGrinning evilly, you check your gear, and\nget ready to give the bastard a little Hell\nof your own making!";

    pub const P4TEXT: &str = "The Gatekeeper's evil face is splattered\nall over the place.  As its tattered corpse\ncollapses, an inverted Gate forms and\nsucks down the shards of the last\nprototype Accelerator, not to mention the\nfew remaining demons.  You're done. Hell\nhas gone back to pounding bad dead folks \ninstead of good live ones.  Remember to\ntell your grandkids to put a rocket\nlauncher in your coffin. If you go to Hell\nwhen you die, you'll need it for some\nfinal cleaning-up ...";

    pub const P5TEXT: &str = "You've found the second-hardest level we\ngot. Hope you have a saved game a level or\ntwo previous.  If not, be prepared to die\naplenty. For master marines only.";

    pub const P6TEXT: &str = "Betcha wondered just what WAS the hardest\nlevel we had ready for ya?  Now you know.\nNo one gets out alive.";

    pub const T1TEXT: &str = "You've fought your way out of the infested\nexperimental labs.   It seems that UAC has\nonce again gulped it down.  With their\nhigh turnover, it must be hard for poor\nold UAC to buy corporate health insurance\nnowadays..\n\nAhead lies the military complex, now\nswarming with diseased horrors hot to get\ntheir teeth into you. With luck, the\ncomplex still has some warlike ordnance\nlaying around.";

    pub const T2TEXT: &str = "You hear the grinding of heavy machinery\nahead.  You sure hope they're not stamping\nout new hellspawn, but you're ready to\nream out a whole herd if you have to.\nThey might be planning a blood feast, but\nyou feel about as mean as two thousand\nmaniacs packed into one mad killer.\n\nYou don't plan to go down easy.";

    pub const T3TEXT: &str = "The vista opening ahead looks real damn\nfamiliar. Smells familiar, too -- like\nfried excrement. You didn't like this\nplace before, and you sure as hell ain't\nplanning to like it now. The more you\nbrood on it, the madder you get.\nHefting your gun, an evil grin trickles\nonto your face. Time to take some names.";

    pub const T4TEXT: &str = "Suddenly, all is silent, from one horizon\nto the other. The agonizing echo of Hell\nfades away, the nightmare sky turns to\nblue, the heaps of monster corpses start \nto evaporate along with the evil stench \nthat filled the air. Jeeze, maybe you've\ndone it. Have you really won?\n\nSomething rumbles in the distance.\nA blue light begins to glow inside the\nruined skull of the demon-spitter.";

    pub const T5TEXT: &str = "What now? Looks totally different. Kind\nof like King Tut's condo. Well,\nwhatever's here can't be any worse\nthan usual. Can it?  Or maybe it's best\nto let sleeping gods lie..";

    pub const T6TEXT: &str = "Time for a vacation. You've burst the\nbowels of hell and by golly you're ready\nfor a break. You mutter to yourself,\nMaybe someone else can kick Hell's ass\nnext time around. Ahead lies a quiet town,\nwith peaceful flowing water, quaint\nbuildings, and presumably no Hellspawn.\n\nAs you step off the transport, you hear\nthe stomp of a cyberdemon's iron shoe.";

    pub const CC_ZOMBIE: &str = "ZOMBIEMAN";

    pub const CC_SHOTGUN: &str = "SHOTGUN GUY";

    pub const CC_HEAVY: &str = "HEAVY WEAPON DUDE";

    pub const CC_IMP: &str = "IMP";

    pub const CC_DEMON: &str = "DEMON";

    pub const CC_LOST: &str = "LOST SOUL";

    pub const CC_CACO: &str = "CACODEMON";

    pub const CC_HELL: &str = "HELL KNIGHT";

    pub const CC_BARON: &str = "BARON OF HELL";

    pub const CC_ARACH: &str = "ARACHNOTRON";

    pub const CC_PAIN: &str = "PAIN ELEMENTAL";

    pub const CC_REVEN: &str = "REVENANT";

    pub const CC_MANCU: &str = "MANCUBUS";

    pub const CC_ARCH: &str = "ARCH-VILE";

    pub const CC_SPIDER: &str = "THE SPIDER MASTERMIND";

    pub const CC_CYBER: &str = "THE CYBERDEMON";

    pub const CC_HERO: &str = "OUR HERO";

    pub const TEXTSPEED: i32 = 3;

    pub const TEXTWAIT: usize = 250;

    pub(crate) const INITIAL_TEXTSCREENS: [TextScreen; 22] = [
        TextScreen {
            mission: GameMission::Doom,
            episode: 1,
            level: 8,
            background: "FLOOR4_8",
            text: E1TEXT,
        },
        TextScreen {
            mission: GameMission::Doom,
            episode: 2,
            level: 8,
            background: "SFLR6_1",
            text: E2TEXT,
        },
        TextScreen {
            mission: GameMission::Doom,
            episode: 3,
            level: 8,
            background: "MFLR8_4",
            text: E3TEXT,
        },
        TextScreen {
            mission: GameMission::Doom,
            episode: 4,
            level: 8,
            background: "MFLR8_3",
            text: E4TEXT,
        },
        TextScreen {
            mission: GameMission::Doom2,
            episode: 1,
            level: 6,
            background: "SLIME16",
            text: C1TEXT,
        },
        TextScreen {
            mission: GameMission::Doom2,
            episode: 1,
            level: 11,
            background: "RROCK14",
            text: C2TEXT,
        },
        TextScreen {
            mission: GameMission::Doom2,
            episode: 1,
            level: 20,
            background: "RROCK07",
            text: C3TEXT,
        },
        TextScreen {
            mission: GameMission::Doom2,
            episode: 1,
            level: 30,
            background: "RROCK17",
            text: C4TEXT,
        },
        TextScreen {
            mission: GameMission::Doom2,
            episode: 1,
            level: 15,
            background: "RROCK13",
            text: C5TEXT,
        },
        TextScreen {
            mission: GameMission::Doom2,
            episode: 1,
            level: 31,
            background: "RROCK19",
            text: C6TEXT,
        },
        TextScreen {
            mission: GameMission::PackTnt,
            episode: 1,
            level: 6,
            background: "SLIME16",
            text: T1TEXT,
        },
        TextScreen {
            mission: GameMission::PackTnt,
            episode: 1,
            level: 11,
            background: "RROCK14",
            text: T2TEXT,
        },
        TextScreen {
            mission: GameMission::PackTnt,
            episode: 1,
            level: 20,
            background: "RROCK07",
            text: T3TEXT,
        },
        TextScreen {
            mission: GameMission::PackTnt,
            episode: 1,
            level: 30,
            background: "RROCK17",
            text: T4TEXT,
        },
        TextScreen {
            mission: GameMission::PackTnt,
            episode: 1,
            level: 15,
            background: "RROCK13",
            text: T5TEXT,
        },
        TextScreen {
            mission: GameMission::PackTnt,
            episode: 1,
            level: 31,
            background: "RROCK19",
            text: T6TEXT,
        },
        TextScreen {
            mission: GameMission::PackPlut,
            episode: 1,
            level: 6,
            background: "SLIME16",
            text: P1TEXT,
        },
        TextScreen {
            mission: GameMission::PackPlut,
            episode: 1,
            level: 11,
            background: "RROCK14",
            text: P2TEXT,
        },
        TextScreen {
            mission: GameMission::PackPlut,
            episode: 1,
            level: 20,
            background: "RROCK07",
            text: P3TEXT,
        },
        TextScreen {
            mission: GameMission::PackPlut,
            episode: 1,
            level: 30,
            background: "RROCK17",
            text: P4TEXT,
        },
        TextScreen {
            mission: GameMission::PackPlut,
            episode: 1,
            level: 15,
            background: "RROCK13",
            text: P5TEXT,
        },
        TextScreen {
            mission: GameMission::PackPlut,
            episode: 1,
            level: 31,
            background: "RROCK19",
            text: P6TEXT,
        },
    ];

    pub(crate) const INITIAL_CASTORDER: [CastInfo; 18] = [
        CastInfo {
            name: Some(CC_ZOMBIE),
            kind: MobjType::Possessed,
        },
        CastInfo {
            name: Some(CC_SHOTGUN),
            kind: MobjType::Shotguy,
        },
        CastInfo {
            name: Some(CC_HEAVY),
            kind: MobjType::Chainguy,
        },
        CastInfo {
            name: Some(CC_IMP),
            kind: MobjType::Troop,
        },
        CastInfo {
            name: Some(CC_DEMON),
            kind: MobjType::Sergeant,
        },
        CastInfo {
            name: Some(CC_LOST),
            kind: MobjType::Skull,
        },
        CastInfo {
            name: Some(CC_CACO),
            kind: MobjType::Head,
        },
        CastInfo {
            name: Some(CC_HELL),
            kind: MobjType::Knight,
        },
        CastInfo {
            name: Some(CC_BARON),
            kind: MobjType::Bruiser,
        },
        CastInfo {
            name: Some(CC_ARACH),
            kind: MobjType::Baby,
        },
        CastInfo {
            name: Some(CC_PAIN),
            kind: MobjType::Pain,
        },
        CastInfo {
            name: Some(CC_REVEN),
            kind: MobjType::Undead,
        },
        CastInfo {
            name: Some(CC_MANCU),
            kind: MobjType::Fatso,
        },
        CastInfo {
            name: Some(CC_ARCH),
            kind: MobjType::Vile,
        },
        CastInfo {
            name: Some(CC_SPIDER),
            kind: MobjType::Spider,
        },
        CastInfo {
            name: Some(CC_CYBER),
            kind: MobjType::Cyborg,
        },
        CastInfo {
            name: Some(CC_HERO),
            kind: MobjType::Player,
        },
        CastInfo {
            name: None,
            kind: MobjType::Player,
        },
    ];
}

pub(crate) mod g_game {
    use crate::d_player::CheatFlags;
    use crate::d_player::WeaponType;
    use crate::d_player::{Player, PlayerState};
    use crate::d_ticcmd::TicCmd;
    use crate::doomdef::MAXPLAYERS;
    use crate::enum_array::EnumArray;
    use crate::m_fixed::Fixed;
    use crate::p_mobj::PspDef;

    pub(crate) const NEW_PLAYER: Player = Player {
        mo: None,
        playerstate: PlayerState::Live,
        cmd: TicCmd {
            forwardmove: 0,
            sidemove: 0,
            angleturn: 0,
            chatchar: 0,
            buttons: 0,
            consistancy: 0,
            buttons2: 0,
            inventory: 0,
            lookfly: 0,
            arti: 0,
        },
        viewz: Fixed::ZERO,
        viewheight: Fixed::ZERO,
        deltaviewheight: Fixed::ZERO,
        bob: Fixed::ZERO,
        health: 0,
        armorpoints: 0,
        armortype: 0,
        powers: EnumArray::new([0; 6]),
        cards: EnumArray::new([false; 6]),
        backpack: false,
        frags: [0; MAXPLAYERS],
        readyweapon: WeaponType::Fist,
        pendingweapon: WeaponType::Fist,
        weaponowned: EnumArray::new([false; 9]),
        ammo: EnumArray::new([0; 4]),
        maxammo: EnumArray::new([0; 4]),
        attackdown: false,
        usedown: false,
        cheats: CheatFlags::empty(),
        refire: 0,
        killcount: 0,
        itemcount: 0,
        secretcount: 0,
        message: None,
        damagecount: 0,
        bonuscount: 0,
        attacker: None,
        extralight: 0,
        fixedcolormap: 0,
        colormap: 0,
        psprites: [PspDef {
            state: None,
            tics: 0,
            sx: Fixed::ZERO,
            sy: Fixed::ZERO,
        }; 2],
        didsecret: false,
    };

    pub const DEH_DEFAULT_INITIAL_HEALTH: i32 = 100;

    pub const DEH_DEFAULT_INITIAL_BULLETS: i32 = 50;

    pub const DEH_INITIAL_HEALTH: i32 = DEH_DEFAULT_INITIAL_HEALTH;

    pub const DEH_INITIAL_BULLETS: i32 = DEH_DEFAULT_INITIAL_BULLETS;

    pub const DOOM_191_VERSION: u8 = 111;

    pub const SAVEGAMESIZE: usize = 0x2c000;

    pub const TURBOTHRESHOLD: i32 = 0x32;

    pub const SLOWTURNTICS: i32 = 6;

    pub const NUMKEYS: i32 = 256;

    pub const MAX_JOY_BUTTONS: i32 = 20;

    pub const BODYQUESIZE: usize = 32;

    pub const DEMOMARKER: u8 = 0x80;

    pub const MAX_MOUSE_BUTTONS: i32 = 8;
}

pub(crate) mod genmidi {
    pub const NUM_INSTRUMENTS: usize = 175;

    /// Index of the first percussion instrument; key 35 plays this one.
    pub(crate) const PERCUSSION_BASE: usize = 128;

    /// First and last General MIDI percussion key that has an instrument.
    pub(crate) const PERCUSSION_KEYS: core::ops::RangeInclusive<u8> = 35..=81;

    pub(crate) const TAG: &[u8; 8] = b"#OPL_II#";

    pub(crate) const INSTRUMENT_LEN: usize = 36;

    pub(crate) const VOICE_LEN: usize = 16;

    /// The instrument plays one fixed note whatever key is pressed.
    pub const FLAG_FIXED: u16 = 0x01;

    /// The instrument uses both of its voices.
    pub const FLAG_TWO_VOICE: u16 = 0x04;
}

pub(crate) mod hu_lib {
    pub const HU_MAXLINELENGTH: i32 = 80;
}

pub(crate) mod hu_stuff {
    use crate::doomdef::MAXPLAYERS;
    use crate::doomdef::TICRATE;
    use crate::m_controls::KEY_RALT;

    pub const KEY_LALT: i32 = KEY_RALT;

    pub const HU_FONTSTART: i32 = '!' as i32;

    pub const HU_FONTEND: i32 = '_' as i32;

    pub const HU_FONTSIZE: i32 = HU_FONTEND - HU_FONTSTART + 1;

    pub const HU_BROADCAST: u8 = 5;

    pub const HU_MSGX: i32 = 0;

    pub const HU_MSGY: i32 = 0;

    pub const HU_MSGHEIGHT: i32 = 1;

    pub const HU_MSGTIMEOUT: i32 = 4 * TICRATE;

    pub const HUSTR_E1M1: &str = "E1M1: Hangar";

    pub const HUSTR_E1M2: &str = "E1M2: Nuclear Plant";

    pub const HUSTR_E1M3: &str = "E1M3: Toxin Refinery";

    pub const HUSTR_E1M4: &str = "E1M4: Command Control";

    pub const HUSTR_E1M5: &str = "E1M5: Phobos Lab";

    pub const HUSTR_E1M6: &str = "E1M6: Central Processing";

    pub const HUSTR_E1M7: &str = "E1M7: Computer Station";

    pub const HUSTR_E1M8: &str = "E1M8: Phobos Anomaly";

    pub const HUSTR_E1M9: &str = "E1M9: Military Base";

    pub const HUSTR_E2M1: &str = "E2M1: Deimos Anomaly";

    pub const HUSTR_E2M2: &str = "E2M2: Containment Area";

    pub const HUSTR_E2M3: &str = "E2M3: Refinery";

    pub const HUSTR_E2M4: &str = "E2M4: Deimos Lab";

    pub const HUSTR_E2M5: &str = "E2M5: Command Center";

    pub const HUSTR_E2M6: &str = "E2M6: Halls of the Damned";

    pub const HUSTR_E2M7: &str = "E2M7: Spawning Vats";

    pub const HUSTR_E2M8: &str = "E2M8: Tower of Babel";

    pub const HUSTR_E2M9: &str = "E2M9: Fortress of Mystery";

    pub const HUSTR_E3M1: &str = "E3M1: Hell Keep";

    pub const HUSTR_E3M2: &str = "E3M2: Slough of Despair";

    pub const HUSTR_E3M3: &str = "E3M3: Pandemonium";

    pub const HUSTR_E3M4: &str = "E3M4: House of Pain";

    pub const HUSTR_E3M5: &str = "E3M5: Unholy Cathedral";

    pub const HUSTR_E3M6: &str = "E3M6: Mt. Erebus";

    pub const HUSTR_E3M7: &str = "E3M7: Limbo";

    pub const HUSTR_E3M8: &str = "E3M8: Dis";

    pub const HUSTR_E3M9: &str = "E3M9: Warrens";

    pub const HUSTR_E4M1: &str = "E4M1: Hell Beneath";

    pub const HUSTR_E4M2: &str = "E4M2: Perfect Hatred";

    pub const HUSTR_E4M3: &str = "E4M3: Sever The Wicked";

    pub const HUSTR_E4M4: &str = "E4M4: Unruly Evil";

    pub const HUSTR_E4M5: &str = "E4M5: They Will Repent";

    pub const HUSTR_E4M6: &str = "E4M6: Against Thee Wickedly";

    pub const HUSTR_E4M7: &str = "E4M7: And Hell Followed";

    pub const HUSTR_E4M8: &str = "E4M8: Unto The Cruel";

    pub const HUSTR_E4M9: &str = "E4M9: Fear";

    pub const HUSTR_1: &str = "level 1: entryway";

    pub const HUSTR_2: &str = "level 2: underhalls";

    pub const HUSTR_3: &str = "level 3: the gantlet";

    pub const HUSTR_4: &str = "level 4: the focus";

    pub const HUSTR_5: &str = "level 5: the waste tunnels";

    pub const HUSTR_6: &str = "level 6: the crusher";

    pub const HUSTR_7: &str = "level 7: dead simple";

    pub const HUSTR_8: &str = "level 8: tricks and traps";

    pub const HUSTR_9: &str = "level 9: the pit";

    pub const HUSTR_10: &str = "level 10: refueling base";

    pub const HUSTR_11: &str = "level 11: 'o' of destruction!";

    pub const HUSTR_12: &str = "level 12: the factory";

    pub const HUSTR_13: &str = "level 13: downtown";

    pub const HUSTR_14: &str = "level 14: the inmost dens";

    pub const HUSTR_15: &str = "level 15: industrial zone";

    pub const HUSTR_16: &str = "level 16: suburbs";

    pub const HUSTR_17: &str = "level 17: tenements";

    pub const HUSTR_18: &str = "level 18: the courtyard";

    pub const HUSTR_19: &str = "level 19: the citadel";

    pub const HUSTR_20: &str = "level 20: gotcha!";

    pub const HUSTR_21: &str = "level 21: nirvana";

    pub const HUSTR_22: &str = "level 22: the catacombs";

    pub const HUSTR_23: &str = "level 23: barrels o' fun";

    pub const HUSTR_24: &str = "level 24: the chasm";

    pub const HUSTR_25: &str = "level 25: bloodfalls";

    pub const HUSTR_26: &str = "level 26: the abandoned mines";

    pub const HUSTR_27: &str = "level 27: monster condo";

    pub const HUSTR_28: &str = "level 28: the spirit world";

    pub const HUSTR_29: &str = "level 29: the living end";

    pub const HUSTR_30: &str = "level 30: icon of sin";

    pub const HUSTR_31: &str = "level 31: wolfenstein";

    pub const HUSTR_32: &str = "level 32: grosse";

    pub const PHUSTR_1: &str = "level 1: congo";

    pub const PHUSTR_2: &str = "level 2: well of souls";

    pub const PHUSTR_3: &str = "level 3: aztec";

    pub const PHUSTR_4: &str = "level 4: caged";

    pub const PHUSTR_5: &str = "level 5: ghost town";

    pub const PHUSTR_6: &str = "level 6: baron's lair";

    pub const PHUSTR_7: &str = "level 7: caughtyard";

    pub const PHUSTR_8: &str = "level 8: realm";

    pub const PHUSTR_9: &str = "level 9: abattoire";

    pub const PHUSTR_10: &str = "level 10: onslaught";

    pub const PHUSTR_11: &str = "level 11: hunted";

    pub const PHUSTR_12: &str = "level 12: speed";

    pub const PHUSTR_13: &str = "level 13: the crypt";

    pub const PHUSTR_14: &str = "level 14: genesis";

    pub const PHUSTR_15: &str = "level 15: the twilight";

    pub const PHUSTR_16: &str = "level 16: the omen";

    pub const PHUSTR_17: &str = "level 17: compound";

    pub const PHUSTR_18: &str = "level 18: neurosphere";

    pub const PHUSTR_19: &str = "level 19: nme";

    pub const PHUSTR_20: &str = "level 20: the death domain";

    pub const PHUSTR_21: &str = "level 21: slayer";

    pub const PHUSTR_22: &str = "level 22: impossible mission";

    pub const PHUSTR_23: &str = "level 23: tombstone";

    pub const PHUSTR_24: &str = "level 24: the final frontier";

    pub const PHUSTR_25: &str = "level 25: the temple of darkness";

    pub const PHUSTR_26: &str = "level 26: bunker";

    pub const PHUSTR_27: &str = "level 27: anti-christ";

    pub const PHUSTR_28: &str = "level 28: the sewers";

    pub const PHUSTR_29: &str = "level 29: odyssey of noises";

    pub const PHUSTR_30: &str = "level 30: the gateway of hell";

    pub const PHUSTR_31: &str = "level 31: cyberden";

    pub const PHUSTR_32: &str = "level 32: go 2 it";

    pub const THUSTR_1: &str = "level 1: system control";

    pub const THUSTR_2: &str = "level 2: human bbq";

    pub const THUSTR_3: &str = "level 3: power control";

    pub const THUSTR_4: &str = "level 4: wormhole";

    pub const THUSTR_5: &str = "level 5: hanger";

    pub const THUSTR_6: &str = "level 6: open season";

    pub const THUSTR_7: &str = "level 7: prison";

    pub const THUSTR_8: &str = "level 8: metal";

    pub const THUSTR_9: &str = "level 9: stronghold";

    pub const THUSTR_10: &str = "level 10: redemption";

    pub const THUSTR_11: &str = "level 11: storage facility";

    pub const THUSTR_12: &str = "level 12: crater";

    pub const THUSTR_13: &str = "level 13: nukage processing";

    pub const THUSTR_14: &str = "level 14: steel works";

    pub const THUSTR_15: &str = "level 15: dead zone";

    pub const THUSTR_16: &str = "level 16: deepest reaches";

    pub const THUSTR_17: &str = "level 17: processing area";

    pub const THUSTR_18: &str = "level 18: mill";

    pub const THUSTR_19: &str = "level 19: shipping/respawning";

    pub const THUSTR_20: &str = "level 20: central processing";

    pub const THUSTR_21: &str = "level 21: administration center";

    pub const THUSTR_22: &str = "level 22: habitat";

    pub const THUSTR_23: &str = "level 23: lunar mining project";

    pub const THUSTR_24: &str = "level 24: quarry";

    pub const THUSTR_25: &str = "level 25: baron's den";

    pub const THUSTR_26: &str = "level 26: ballistyx";

    pub const THUSTR_27: &str = "level 27: mount pain";

    pub const THUSTR_28: &str = "level 28: heck";

    pub const THUSTR_29: &str = "level 29: river styx";

    pub const THUSTR_30: &str = "level 30: last call";

    pub const THUSTR_31: &str = "level 31: pharaoh";

    pub const THUSTR_32: &str = "level 32: caribbean";

    pub const PLAYER_NAMES: [&str; MAXPLAYERS] =
        ["Green: ", "Indigo: ", "Brown: ", "Red: "];

    pub const HU_TITLEX: i32 = 0;

    pub const HU_INPUTX: i32 = HU_MSGX;

    pub const QUEUESIZE: i32 = 128;
}

pub(crate) mod i_joystick {
    pub const NUM_VIRTUAL_BUTTONS: usize = 10;
}

pub(crate) mod i_sound {
    pub(crate) const CHUNK_FRAMES: usize = 512;
}

pub(crate) mod i_system {
    pub const DOS_MEM_DUMP_SIZE: i32 = 10;
}

pub(crate) mod m_controls {
    pub const KEY_RIGHTARROW: i32 = 0xae;

    pub const KEY_LEFTARROW: i32 = 0xac;

    pub const KEY_UPARROW: i32 = 0xad;

    pub const KEY_DOWNARROW: i32 = 0xaf;

    pub const KEY_STRAFE_L: i32 = 0xa0;

    pub const KEY_STRAFE_R: i32 = 0xa1;

    pub const KEY_USE: i32 = 0xa2;

    pub const KEY_FIRE: i32 = 0xa3;

    pub const KEY_ESCAPE: i32 = 27;

    pub const KEY_ENTER: i32 = 13;

    pub const KEY_TAB: i32 = 9;

    pub const KEY_F1: i32 = 0x80 + 0x3b;

    pub const KEY_F2: i32 = 0x80 + 0x3c;

    pub const KEY_F3: i32 = 0x80 + 0x3d;

    pub const KEY_F4: i32 = 0x80 + 0x3e;

    pub const KEY_F5: i32 = 0x80 + 0x3f;

    pub const KEY_F6: i32 = 0x80 + 0x40;

    pub const KEY_F7: i32 = 0x80 + 0x41;

    pub const KEY_F8: i32 = 0x80 + 0x42;

    pub const KEY_F9: i32 = 0x80 + 0x43;

    pub const KEY_F10: i32 = 0x80 + 0x44;

    pub const KEY_F11: i32 = 0x80 + 0x57;

    pub const KEY_F12: i32 = 0x80 + 0x58;

    pub const KEY_BACKSPACE: i32 = 0x7f;

    pub const KEY_PAUSE: i32 = 0xff;

    pub const KEY_EQUALS: i32 = 0x3d;

    pub const KEY_MINUS: i32 = 0x2d;

    pub const KEY_RSHIFT: i32 = 0x80 + 0x36;

    pub const KEY_RALT: i32 = 0x80 + 0x38;

    pub const KEY_HOME: i32 = 0x80 + 0x47;

    pub const KEY_END: i32 = 0x80 + 0x4f;

    pub const KEY_PGUP: i32 = 0x80 + 0x49;

    pub const KEY_PGDN: i32 = 0x80 + 0x51;

    pub const KEY_INS: i32 = 0x80 + 0x52;

    pub const KEY_DEL: i32 = 0x80 + 0x53;

    pub const KEY_CAPSLOCK: i32 = 0x80 + 0x3a;

    pub const KEY_SCRLCK: i32 = 0x80 + 0x46;
}

pub(crate) mod m_fixed {
    use crate::m_fixed::Fixed;

    pub const FRACBITS: u32 = 16;

    pub const INT_MAX: i32 = i32::MAX;

    pub const INT_MIN: i32 = i32::MIN;

    pub const FRACUNIT: Fixed = Fixed(1 << FRACBITS);
}

pub(crate) mod m_menu {
    /// Rows in the load and save menus; also the number of save slots on
    /// screen.
    pub const SAVE_SLOTS: usize = 6;

    pub const KEY_NUMLOCK: i32 = 0x80 + 0x45;

    pub const GAMMALVL0: &str = "Gamma correction OFF\0";

    pub const GAMMALVL1: &str = "Gamma correction level 1\0";

    pub const GAMMALVL2: &str = "Gamma correction level 2\0";

    pub const GAMMALVL3: &str = "Gamma correction level 3\0";

    pub const GAMMALVL4: &str = "Gamma correction level 4\0";

    pub const EMPTYSTRING: &str = "empty slot\0";

    pub const NUM_QUITMESSAGES: i32 = 8;

    pub const SAVESTRINGSIZE: usize = 24;

    pub const SKULLXOFF: i32 = -32;

    pub const LINEHEIGHT: i32 = 16;
}

pub(crate) mod mus {
    /// MUS ticks per second.
    pub const TICKS_PER_SECOND: u32 = 140;

    pub(crate) const HEADER_ID: [u8; 4] = *b"MUS\x1a";

    pub(crate) const HEADER_LEN: usize = 16;

    /// The channel MUS uses for percussion.
    pub const PERCUSSION_CHANNEL: u8 = 15;
}

pub(crate) mod opl_music {
    pub(crate) const NUM_VOICES: usize = 9;

    pub(crate) const NUM_CHANNELS: usize = 16;

    /// Register offset of each voice's modulator; the carrier is 3 further on.
    pub(crate) const OPERATOR_OFFSETS: [u8; NUM_VOICES] =
        [0, 1, 2, 8, 9, 10, 16, 17, 18];

    pub(crate) const REG_TREMOLO: u8 = 0x20;

    pub(crate) const REG_LEVEL: u8 = 0x40;

    pub(crate) const REG_ATTACK: u8 = 0x60;

    pub(crate) const REG_SUSTAIN: u8 = 0x80;

    pub(crate) const REG_FREQ_LOW: u8 = 0xa0;

    pub(crate) const REG_KEY_ON: u8 = 0xb0;

    pub(crate) const REG_FEEDBACK: u8 = 0xc0;

    pub(crate) const REG_WAVEFORM: u8 = 0xe0;

    pub(crate) const KEY_ON: u8 = 0x20;

    /// The chip's output is quiet next to the sound effects (about a quarter of
    /// full scale for a loud passage), so it is raised to match.
    pub(crate) const MUSIC_GAIN: i32 = 2;

    /// Steps per octave in the pitch table: 64 per semitone, the resolution of
    /// the MUS pitch bend (128 steps = two semitones).
    pub(crate) const STEPS_PER_OCTAVE: usize = 12 * 64;

    /// Highest pitch position the table is asked for: note 127 plus a full
    /// bend.
    pub(crate) const MAX_POSITION: i32 = 128 * 64 + 128;

    /// F-number of MIDI note 0 (8.18 Hz) at block 0, times 2^40. For a note the
    /// F-number is `f * 2^20 / (3579545 / 72)`; the chip's block halves it.
    pub(crate) const NOTE0_FNUM_Q40: u64 = 189_598_375_178_259;

    /// `2^(1/768)` times 2^40: one step of the pitch table.
    pub(crate) const STEP_Q40: u64 = 1_100_504_423_883;

    /// `2^(i / 768)` times [`NOTE0_FNUM_Q40`], by repeated multiplication.
    /// Rounding error over 768 steps is far below one cent.
    pub(crate) const PITCH_TABLE: [u64; STEPS_PER_OCTAVE] = {
        let mut table = [0u64; STEPS_PER_OCTAVE];
        table[0] = NOTE0_FNUM_Q40;
        let mut i = 1;
        while i < STEPS_PER_OCTAVE {
            table[i] = ((table[i - 1] as u128 * STEP_Q40 as u128) >> 40) as u64;
            i += 1;
        }
        table
    };

    /// Attenuation in 0.75 dB steps (the chip's total level unit) of a MIDI
    /// volume or velocity, for a `40 * log10(v / 127)` dB curve; 63 is
    /// silence.
    pub(crate) const ATTENUATION: [u8; 128] = [
        63, 63, 63, 63, 63, 63, 63, 63, 63, 61, 59, 57, 55, 53, 51, 49, //
        48, 47, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 33, //
        32, 31, 31, 30, 29, 29, 28, 27, 27, 26, 26, 25, 25, 24, 24, 23, //
        23, 22, 22, 21, 21, 20, 20, 19, 19, 19, 18, 18, 17, 17, 17, 16, //
        16, 16, 15, 15, 14, 14, 14, 13, 13, 13, 13, 12, 12, 12, 11, 11, //
        11, 10, 10, 10, 10, 9, 9, 9, 8, 8, 8, 8, 7, 7, 7, 7, //
        6, 6, 6, 6, 6, 5, 5, 5, 5, 4, 4, 4, 4, 4, 3, 3, //
        3, 3, 3, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 0, 0, 0, //
    ];
}

pub(crate) mod p_ceilng {
    use crate::m_fixed::FRACUNIT;
    use crate::m_fixed::Fixed;

    pub const CEILSPEED: Fixed = FRACUNIT;

    pub const MAXCEILINGS: usize = 30;
}

pub(crate) mod p_doors {
    pub const VDOORWAIT: i32 = 150;
}

pub(crate) mod p_enemy {
    use crate::m_fixed::Fixed;
    use crate::tables::ANG90;
    use crate::tables::Angle;

    pub const MELEERANGE: Fixed = Fixed::from_int(64);

    pub const MISSILERANGE: Fixed = Fixed::from_int(32 * 64);

    pub const TRACEANGLE: Angle = Angle(0x0c00_0000);

    pub const FATSPREAD: Angle = Angle(ANG90.to_bits() / 8);

    pub const SKULLSPEED: Fixed = Fixed::from_int(20);
}

pub(crate) mod p_floor {
    use crate::m_fixed::FRACUNIT;
    use crate::m_fixed::Fixed;

    pub const FLOORSPEED: Fixed = FRACUNIT;
}

pub(crate) mod p_inter {
    pub const NUMCARDS: usize = 6;

    pub const IRONTICS: i32 = 2100;

    pub const INFRATICS: i32 = 4200;

    pub const INVISTICS: i32 = 2100;

    pub const INVULNTICS: i32 = 1050;

    pub const DEH_DEFAULT_MAX_HEALTH: i32 = 200;

    pub const DEH_DEFAULT_MAX_ARMOR: i32 = 200;

    pub const DEH_DEFAULT_GREEN_ARMOR_CLASS: i32 = 1;

    pub const DEH_DEFAULT_BLUE_ARMOR_CLASS: i32 = 2;

    pub const DEH_DEFAULT_MAX_SOULSPHERE: i32 = 200;

    pub const DEH_DEFAULT_SOULSPHERE_HEALTH: i32 = 100;

    pub const DEH_DEFAULT_MEGASPHERE_HEALTH: i32 = 200;

    pub const DEH_MAX_HEALTH: i32 = DEH_DEFAULT_MAX_HEALTH;

    pub const DEH_MAX_ARMOR: i32 = DEH_DEFAULT_MAX_ARMOR;

    pub const DEH_GREEN_ARMOR_CLASS: i32 = DEH_DEFAULT_GREEN_ARMOR_CLASS;

    pub const DEH_BLUE_ARMOR_CLASS: i32 = DEH_DEFAULT_BLUE_ARMOR_CLASS;

    pub const DEH_MAX_SOULSPHERE: i32 = DEH_DEFAULT_MAX_SOULSPHERE;

    pub const DEH_SOULSPHERE_HEALTH: i32 = DEH_DEFAULT_SOULSPHERE_HEALTH;

    pub const DEH_MEGASPHERE_HEALTH: i32 = DEH_DEFAULT_MEGASPHERE_HEALTH;

    pub const MAXHEALTH: i32 = 100;

    pub const BASETHRESHOLD: i32 = 100;

    pub const BONUSADD: i32 = 6;
}

pub(crate) mod p_lights {
    pub const GLOWSPEED: i32 = 8;

    pub const STROBEBRIGHT: i32 = 5;

    pub const SLOWDARK: i32 = 35;
}

pub(crate) mod p_map {
    use crate::m_fixed::Fixed;

    pub const DEH_DEFAULT_SPECIES_INFIGHTING: i32 = 0;

    pub const DEH_SPECIES_INFIGHTING: i32 = DEH_DEFAULT_SPECIES_INFIGHTING;

    pub const USERANGE: Fixed = Fixed::from_int(64);

    pub const MAXSPECIALCROSS_ORIGINAL: i32 = 8;

    pub const DEFAULT_SPECHIT_MAGIC: u32 = 0x1c09c98;
}

pub(crate) mod p_maputl {
    use crate::m_fixed::FRACBITS;
    use crate::m_fixed::Fixed;

    pub const MAPBLOCKUNITS: i32 = 128;

    pub const MAPBLOCKSIZE: Fixed = Fixed::from_int(MAPBLOCKUNITS);

    pub const MAPBLOCKSHIFT: u32 = FRACBITS + 7;

    pub const MAPBTOFRAC: u32 = MAPBLOCKSHIFT - FRACBITS;

    pub const MAXINTERCEPTS_ORIGINAL: i32 = 128;

    pub const PT_ADDLINES: i32 = 1;

    pub const PT_ADDTHINGS: i32 = 2;

    pub const PT_EARLYOUT: i32 = 4;
}

pub(crate) mod p_mobj {
    use crate::m_fixed::FRACUNIT;
    use crate::m_fixed::Fixed;
    use crate::m_fixed::INT_MAX;
    use crate::m_fixed::INT_MIN;

    pub const MTF_AMBUSH: i32 = 8;

    pub const FLOATSPEED: Fixed = Fixed::from_int(4);

    pub const GRAVITY: Fixed = FRACUNIT;

    pub const MAXMOVE: Fixed = Fixed::from_int(30);

    pub const ONFLOORZ: i32 = INT_MIN;

    pub const ONCEILINGZ: i32 = INT_MAX;

    pub const ITEMQUESIZE: i32 = 128;

    pub const STOPSPEED: i32 = 0x1000;

    pub const FRICTION: i32 = 0xe800;
}

pub(crate) mod p_plats {
    use crate::m_fixed::FRACUNIT;
    use crate::m_fixed::Fixed;

    pub const PLATWAIT: i32 = 3;

    pub const PLATSPEED: Fixed = FRACUNIT;

    pub const MAXPLATS: usize = 30;
}

pub(crate) mod p_pspr {
    pub const DEH_DEFAULT_BFG_CELLS_PER_SHOT: i32 = 40;

    pub const DEH_BFG_CELLS_PER_SHOT: i32 = DEH_DEFAULT_BFG_CELLS_PER_SHOT;
}

pub(crate) mod p_saveg {
    pub const SAVEGAME_EOF: u8 = 0x1d;

    pub const VERSIONSIZE: usize = 16;
}

pub(crate) mod p_setup {
    use crate::enum_array::EnumArray;
    use crate::m_bbox::BBox;
    use crate::m_fixed::Fixed;
    use crate::p_mobj::LineFlags;
    use crate::p_mobj::{
        DegenMobj, Line, Sector, SlopeType, Thinker, ThinkerFn,
    };
    use crate::p_setup::VertexId;
    use alloc::vec::Vec;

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

    pub(crate) const MAPVERTEX_SIZE: usize = 4;

    pub(crate) const MAPSIDEDEF_SIZE: usize = 30;

    pub(crate) const MAPLINEDEF_SIZE: usize = 14;

    pub(crate) const MAPSECTOR_SIZE: usize = 26;

    pub(crate) const MAPSUBSECTOR_SIZE: usize = 4;

    pub(crate) const MAPSEG_SIZE: usize = 12;

    pub(crate) const MAPNODE_SIZE: usize = 28;

    pub(crate) const MAPTHING_SIZE: usize = 10;
}

pub(crate) mod p_spec {
    pub const FASTDARK: i32 = 15;

    pub const MAXLINEANIMS: i32 = 64;

    pub const MAX_ADJOINING_SECTORS: i32 = 20;

    pub const DONUT_FLOORHEIGHT_DEFAULT: i32 = 0;

    pub const DONUT_FLOORPIC_DEFAULT: i32 = 0x16;
}

pub(crate) mod p_switch {
    use crate::p_setup::LineId;
    use crate::p_setup::SectorId;
    use crate::p_spec::Button;
    use crate::p_switch::BWhere;

    pub const MAXSWITCHES: usize = 50;

    pub const MAXBUTTONS: usize = 16;

    pub const BUTTONTIME: i32 = 35;

    pub const EMPTY_BUTTON: Button = Button {
        line: LineId(0),
        position: BWhere::Top,
        btexture: 0,
        btimer: 0,
        soundorg: SectorId(0),
    };
}

pub(crate) mod p_user {
    use crate::m_fixed::Fixed;
    use crate::tables::ANG90;
    use crate::tables::Angle;

    pub const VIEWHEIGHT: Fixed = Fixed::from_int(41);

    pub const INVERSECOLORMAP: i32 = 32;

    pub const MAXBOB: i32 = 0x100000;

    pub const ANG5: Angle = Angle(ANG90.to_bits() / 18);
}

pub(crate) mod r_bsp {
    pub const NF_SUBSECTOR: i32 = 0x8000;
}

pub(crate) mod r_draw {
    pub const SBARHEIGHT: i32 = 32;

    pub const FUZZTABLE: i32 = 50;

    pub const FUZZOFF: i32 = 320;
}

pub(crate) mod r_main {
    use crate::m_fixed::FRACBITS;

    pub const SLOPEBITS: u32 = 11;

    pub const DBITS: u32 = FRACBITS - SLOPEBITS;

    pub const FIELDOFVIEW: i32 = 2048;

    pub const DISTMAP: i32 = 2;

    pub const LIGHTLEVELS: i32 = 16;

    pub const MAXLIGHTSCALE: usize = 48;

    pub const LIGHTSCALESHIFT: u32 = 12;

    pub const MAXLIGHTZ: usize = 128;

    pub const LIGHTZSHIFT: u32 = 20;

    pub const NUMCOLORMAPS: i32 = 32;

    pub const LIGHTSEGSHIFT: u32 = 4;
}

pub(crate) mod r_plane {
    pub const ANGLETOSKYSHIFT: u32 = 22;

    pub const MAXVISPLANES: usize = 128;
}

pub(crate) mod r_segs {
    pub const SHRT_MAX: i32 = __SHRT_MAX__;

    pub const SIL_BOTTOM: i32 = 1;

    pub const SIL_TOP: i32 = 2;

    pub const SIL_BOTH: i32 = 3;

    pub const MAXDRAWSEGS: usize = 256;

    pub const HEIGHTBITS: u32 = 12;

    pub const HEIGHTUNIT: i32 = 1 << HEIGHTBITS;

    pub const __SHRT_MAX__: i32 = 32767;
}

pub(crate) mod r_things {
    use crate::m_fixed::Fixed;

    pub const FF_FULLBRIGHT: i32 = 0x8000;

    pub const FF_FRAMEMASK: i32 = 0x7fff;

    pub const MAXVISSPRITES: usize = 128;

    pub const MINZ: Fixed = Fixed::from_int(4);

    pub const BASEYCENTER: i32 = 100;
}

pub(crate) mod s_sound {
    use crate::m_fixed::Fixed;

    pub const S_CLIPPING_DIST: Fixed = Fixed::from_int(1200);

    pub const S_CLOSE_DIST: Fixed = Fixed::from_int(200);

    pub const S_ATTENUATOR: i32 =
        S_CLIPPING_DIST.to_int() - S_CLOSE_DIST.to_int();

    pub const S_STEREO_SWING: Fixed = Fixed::from_int(96);

    pub const NORM_SEP: i32 = 128;
}

pub(crate) mod sfx_mixer {
    /// Same as `NUM_CHANNELS` in `i_sdlsound.c`; Doom itself uses
    /// `snd_channels` (default 8) of them.
    pub const NUM_CHANNELS: usize = 16;

    /// Bytes of header before the samples in a DMX sound lump.
    pub(crate) const HEADER_LEN: usize = 8;

    /// DMX drops this many bytes from both ends of the sample data.
    pub(crate) const DMX_TRIM: usize = 16;

    /// Lumps whose header length is this or less are rejected, as DMX does. The
    /// length counts the trimmed bytes too, so 17 samples is the minimum that
    /// passes.
    pub(crate) const MIN_LENGTH: usize = 48;

    pub(crate) const CHUNK_FRAMES: usize = 256;
}

pub(crate) mod sounds {
    pub const NUMMUSIC: i32 = 68;

    pub const NUMSFX: usize = 109;

    /// The lump name of each piece of music (without the `d_` prefix), in
    /// `MusicName` order.
    pub(crate) const MUSIC_NAMES: [&str; 68] = [
        "", "e1m1", "e1m2", "e1m3", "e1m4", "e1m5", "e1m6", "e1m7", "e1m8",
        "e1m9", "e2m1", "e2m2", "e2m3", "e2m4", "e2m5", "e2m6", "e2m7", "e2m8",
        "e2m9", "e3m1", "e3m2", "e3m3", "e3m4", "e3m5", "e3m6", "e3m7", "e3m8",
        "e3m9", "inter", "intro", "bunny", "victor", "introa", "runnin",
        "stalks", "countd", "betwee", "doom", "the_da", "shawn", "ddtblu",
        "in_cit", "dead", "stlks2", "theda2", "doom2", "ddtbl2", "runni2",
        "dead2", "stlks3", "romero", "shawn2", "messag", "count2", "ddtbl3",
        "ampie", "theda3", "adrian", "messg2", "romer2", "tense", "shawn3",
        "openin", "evil", "ultima", "read_m", "dm2ttl", "dm2int",
    ];

    /// The lump name (without the `ds` prefix) and priority of each sound
    /// effect, in `SfxName` order.
    pub(crate) const SFX_TABLE: [(&str, i32); NUMSFX] = [
        ("none", 0),
        ("pistol", 64),
        ("shotgn", 64),
        ("sgcock", 64),
        ("dshtgn", 64),
        ("dbopn", 64),
        ("dbcls", 64),
        ("dbload", 64),
        ("plasma", 64),
        ("bfg", 64),
        ("sawup", 64),
        ("sawidl", 118),
        ("sawful", 64),
        ("sawhit", 64),
        ("rlaunc", 64),
        ("rxplod", 70),
        ("firsht", 70),
        ("firxpl", 70),
        ("pstart", 100),
        ("pstop", 100),
        ("doropn", 100),
        ("dorcls", 100),
        ("stnmov", 119),
        ("swtchn", 78),
        ("swtchx", 78),
        ("plpain", 96),
        ("dmpain", 96),
        ("popain", 96),
        ("vipain", 96),
        ("mnpain", 96),
        ("pepain", 96),
        ("slop", 78),
        ("itemup", 78),
        ("wpnup", 78),
        ("oof", 96),
        ("telept", 32),
        ("posit1", 98),
        ("posit2", 98),
        ("posit3", 98),
        ("bgsit1", 98),
        ("bgsit2", 98),
        ("sgtsit", 98),
        ("cacsit", 98),
        ("brssit", 94),
        ("cybsit", 92),
        ("spisit", 90),
        ("bspsit", 90),
        ("kntsit", 90),
        ("vilsit", 90),
        ("mansit", 90),
        ("pesit", 90),
        ("sklatk", 70),
        ("sgtatk", 70),
        ("skepch", 70),
        ("vilatk", 70),
        ("claw", 70),
        ("skeswg", 70),
        ("pldeth", 32),
        ("pdiehi", 32),
        ("podth1", 70),
        ("podth2", 70),
        ("podth3", 70),
        ("bgdth1", 70),
        ("bgdth2", 70),
        ("sgtdth", 70),
        ("cacdth", 70),
        ("skldth", 70),
        ("brsdth", 32),
        ("cybdth", 32),
        ("spidth", 32),
        ("bspdth", 32),
        ("vildth", 32),
        ("kntdth", 32),
        ("pedth", 32),
        ("skedth", 32),
        ("posact", 120),
        ("bgact", 120),
        ("dmact", 120),
        ("bspact", 100),
        ("bspwlk", 100),
        ("vilact", 100),
        ("noway", 78),
        ("barexp", 60),
        ("punch", 64),
        ("hoof", 70),
        ("metal", 70),
        ("chgun", 64),
        ("tink", 60),
        ("bdopn", 100),
        ("bdcls", 100),
        ("itmbk", 100),
        ("flame", 32),
        ("flamst", 32),
        ("getpow", 60),
        ("bospit", 70),
        ("boscub", 70),
        ("bossit", 70),
        ("bospn", 70),
        ("bosdth", 70),
        ("manatk", 70),
        ("mandth", 70),
        ("sssit", 70),
        ("ssdth", 70),
        ("keenpn", 70),
        ("keendt", 70),
        ("skeact", 70),
        ("skesit", 70),
        ("skeatk", 70),
        ("radio", 60),
    ];
}

pub(crate) mod st_stuff {
    use crate::doomdef::SCREENHEIGHT;
    use crate::doomdef::SCREENWIDTH;
    use crate::doomdef::TICRATE;

    pub const DEH_DEFAULT_GOD_MODE_HEALTH: i32 = 100;

    pub const DEH_DEFAULT_IDFA_ARMOR: i32 = 200;

    pub const DEH_DEFAULT_IDFA_ARMOR_CLASS: i32 = 2;

    pub const DEH_DEFAULT_IDKFA_ARMOR: i32 = 200;

    pub const DEH_DEFAULT_IDKFA_ARMOR_CLASS: i32 = 2;

    pub const DEH_GOD_MODE_HEALTH: i32 = DEH_DEFAULT_GOD_MODE_HEALTH;

    pub const DEH_IDFA_ARMOR: i32 = DEH_DEFAULT_IDFA_ARMOR;

    pub const DEH_IDFA_ARMOR_CLASS: i32 = DEH_DEFAULT_IDFA_ARMOR_CLASS;

    pub const DEH_IDKFA_ARMOR: i32 = DEH_DEFAULT_IDKFA_ARMOR;

    pub const DEH_IDKFA_ARMOR_CLASS: i32 = DEH_DEFAULT_IDKFA_ARMOR_CLASS;

    pub const ST_HEIGHT: i32 = 32;

    pub const ST_WIDTH: i32 = SCREENWIDTH;

    pub const ST_Y: i32 = SCREENHEIGHT - ST_HEIGHT;

    pub const STARTREDPALS: i32 = 1;

    pub const STARTBONUSPALS: i32 = 9;

    pub const NUMREDPALS: i32 = 8;

    pub const NUMBONUSPALS: i32 = 4;

    pub const RADIATIONPAL: i32 = 13;

    pub const ST_X: i32 = 0;

    pub const ST_FX: i32 = 143;

    pub const ST_NUMPAINFACES: i32 = 5;

    pub const ST_NUMSTRAIGHTFACES: i32 = 3;

    pub const ST_NUMTURNFACES: i32 = 2;

    pub const ST_NUMSPECIALFACES: i32 = 3;

    pub const ST_FACESTRIDE: i32 =
        ST_NUMSTRAIGHTFACES + ST_NUMTURNFACES + ST_NUMSPECIALFACES;

    pub const ST_TURNOFFSET: i32 = 3;

    pub const ST_OUCHOFFSET: i32 = ST_TURNOFFSET + ST_NUMTURNFACES;

    pub const ST_EVILGRINOFFSET: i32 = ST_OUCHOFFSET + 1;

    pub const ST_RAMPAGEOFFSET: i32 = ST_EVILGRINOFFSET + 1;

    pub const ST_GODFACE: i32 = ST_NUMPAINFACES * ST_FACESTRIDE;

    pub const ST_DEADFACE: i32 = ST_GODFACE + 1;

    pub const ST_FACESX: i32 = 143;

    pub const ST_FACESY: i32 = 168;

    pub const ST_EVILGRINCOUNT: i32 = 2 * TICRATE;

    pub const ST_STRAIGHTFACECOUNT: i32 = TICRATE / 2;

    pub const ST_TURNCOUNT: i32 = TICRATE;

    pub const ST_RAMPAGEDELAY: i32 = 2 * TICRATE;

    pub const ST_MUCHPAIN: i32 = 20;

    pub const ST_AMMOWIDTH: i32 = 3;

    pub const ST_AMMOX: i32 = 44;

    pub const ST_AMMOY: i32 = 171;

    pub const ST_HEALTHX: i32 = 90;

    pub const ST_HEALTHY: i32 = 171;

    pub const ST_ARMSX: i32 = 111;

    pub const ST_ARMSY: i32 = 172;

    pub const ST_ARMSBGX: i32 = 104;

    pub const ST_ARMSBGY: i32 = 168;

    pub const ST_ARMSXSPACE: i32 = 12;

    pub const ST_ARMSYSPACE: i32 = 10;

    pub const ST_FRAGSX: i32 = 138;

    pub const ST_FRAGSY: i32 = 171;

    pub const ST_FRAGSWIDTH: i32 = 2;

    pub const ST_ARMORX: i32 = 221;

    pub const ST_ARMORY: i32 = 171;

    pub const ST_KEY0X: i32 = 239;

    pub const ST_KEY0Y: i32 = 171;

    pub const ST_KEY1X: i32 = 239;

    pub const ST_KEY1Y: i32 = 181;

    pub const ST_KEY2X: i32 = 239;

    pub const ST_KEY2Y: i32 = 191;

    pub const ST_AMMO0WIDTH: i32 = 3;

    pub const ST_AMMO0X: i32 = 288;

    pub const ST_AMMO0Y: i32 = 173;

    pub const ST_AMMO1WIDTH: i32 = ST_AMMO0WIDTH;

    pub const ST_AMMO1X: i32 = 288;

    pub const ST_AMMO1Y: i32 = 179;

    pub const ST_AMMO2WIDTH: i32 = ST_AMMO0WIDTH;

    pub const ST_AMMO2X: i32 = 288;

    pub const ST_AMMO2Y: i32 = 191;

    pub const ST_AMMO3WIDTH: i32 = ST_AMMO0WIDTH;

    pub const ST_AMMO3X: i32 = 288;

    pub const ST_AMMO3Y: i32 = 185;

    pub const ST_MAXAMMO0WIDTH: i32 = 3;

    pub const ST_MAXAMMO0X: i32 = 314;

    pub const ST_MAXAMMO0Y: i32 = 173;

    pub const ST_MAXAMMO1WIDTH: i32 = ST_MAXAMMO0WIDTH;

    pub const ST_MAXAMMO1X: i32 = 314;

    pub const ST_MAXAMMO1Y: i32 = 179;

    pub const ST_MAXAMMO2WIDTH: i32 = ST_MAXAMMO0WIDTH;

    pub const ST_MAXAMMO2X: i32 = 314;

    pub const ST_MAXAMMO2Y: i32 = 191;

    pub const ST_MAXAMMO3WIDTH: i32 = ST_MAXAMMO0WIDTH;

    pub const ST_MAXAMMO3X: i32 = 314;

    pub const ST_MAXAMMO3Y: i32 = 185;

    /// Where the three key boxes go on the status bar.
    pub(crate) const KEYBOX_POSITIONS: [(i32, i32); 3] = [
        (ST_KEY0X, ST_KEY0Y),
        (ST_KEY1X, ST_KEY1Y),
        (ST_KEY2X, ST_KEY2Y),
    ];

    /// Position and width of the current-ammo number of each ammo type.
    pub(crate) const AMMO_WIDGETS: [(i32, i32, i32); 4] = [
        (ST_AMMO0X, ST_AMMO0Y, ST_AMMO0WIDTH),
        (ST_AMMO1X, ST_AMMO1Y, ST_AMMO1WIDTH),
        (ST_AMMO2X, ST_AMMO2Y, ST_AMMO2WIDTH),
        (ST_AMMO3X, ST_AMMO3Y, ST_AMMO3WIDTH),
    ];

    /// Position and width of the maximum-ammo number of each ammo type.
    pub(crate) const MAXAMMO_WIDGETS: [(i32, i32, i32); 4] = [
        (ST_MAXAMMO0X, ST_MAXAMMO0Y, ST_MAXAMMO0WIDTH),
        (ST_MAXAMMO1X, ST_MAXAMMO1Y, ST_MAXAMMO1WIDTH),
        (ST_MAXAMMO2X, ST_MAXAMMO2Y, ST_MAXAMMO2WIDTH),
        (ST_MAXAMMO3X, ST_MAXAMMO3Y, ST_MAXAMMO3WIDTH),
    ];
}

pub(crate) mod tables {
    use crate::tables::Angle;

    pub const FINEANGLES: i32 = 8192;

    pub const SLOPERANGE: i32 = 2048;

    /// Number of entries in the tangent table.
    pub const FINETANGENT_LEN: usize = 4096;

    pub const ANGLETOFINESHIFT: u32 = 19;

    pub const ANG45: Angle = Angle(0x2000_0000);

    pub const ANG90: Angle = Angle(0x4000_0000);

    pub const ANG180: Angle = Angle(0x8000_0000);

    pub const ANG270: Angle = Angle(0xc000_0000);

    pub const FINEMASK: i32 = FINEANGLES - 1;
}

pub(crate) mod v_video {
    pub const MOUSE_SPEED_BOX_WIDTH: i32 = 120;

    pub const MOUSE_SPEED_BOX_HEIGHT: i32 = 9;
}

pub(crate) mod w_wad {
    use crate::fixed_cstr::FixedCStr;

    pub const PROGRAM_PREFIX: FixedCStr<12> = FixedCStr(*b"doomgeneric\0");

    pub(crate) const CACHE_PAD: usize = 128;
}

pub(crate) mod wi_stuff {
    use crate::doomdef::SCREENHEIGHT;

    pub const NUMMAPS: usize = 9;

    pub const WI_TITLEY: i32 = 2;

    pub const WI_SPACINGY: i32 = 33;

    pub const SP_STATSX: i32 = 50;

    pub const SP_STATSY: i32 = 50;

    pub const SP_TIMEX: i32 = 16;

    pub const SP_TIMEY: i32 = SCREENHEIGHT - 32;

    pub const NG_STATSY: i32 = 50;

    pub const NG_SPACINGX: i32 = 64;

    pub const DM_MATRIXX: i32 = 42;

    pub const DM_MATRIXY: i32 = 68;

    pub const DM_SPACINGX: i32 = 40;

    pub const DM_TOTALSX: i32 = 269;

    pub const DM_KILLERSX: i32 = 10;

    pub const DM_KILLERSY: i32 = 100;

    pub const DM_VICTIMSX: i32 = 5;

    pub const DM_VICTIMSY: i32 = 50;

    pub const SHOWNEXTLOCDELAY: i32 = 4;
}
