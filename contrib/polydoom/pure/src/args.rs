//! Turns the text of `RUN/polydoom.args` into the engine's [`Options`].
//!
//! The option rules come from the Doom2Rust `doomgeneric_cmdline` crate
//! (GPL-2.0, michaelvoelkl@zoho.com), which keeps vanilla's `M_CheckParm`
//! lookup: names match case-insensitively, the first occurrence wins, and an
//! option counts once the values it needs follow it. Numbers read like C's
//! `atoi`; `-skill`, `-episode` and `-warp` read the first character.
//!
//! The guest consumes `-polydoom-tics N` and `-polydoom-split` itself and
//! hands the rest to DOOM.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

use polydoom_engine::{Options, Warp};

/// Arguments the guest uses when `RUN/polydoom.args` is absent.
pub const DEFAULT_ARGS: &str = "-iwad doom1.wad";

/// The IWAD the guest names when the arguments carry no `-iwad`.
pub const DEFAULT_IWAD: &str = "doom1.wad";

/// Everything one run starts from.
pub struct Launch {
    /// The options DOOM starts with.
    pub options: Options,
    /// The gametic that ends the run (`-polydoom-tics N`).
    pub tic_limit: Option<i32>,
    /// `-polydoom-split`: the CPU work calls `polydoom_tic` and
    /// `polydoom_render` per frame instead of `polydoom_frame`.
    pub split: bool,
    /// `-timedemo` runs as fast as the machine goes.
    pub unpaced: bool,
    /// Files the guest loads into memory before DOOM starts, as named in
    /// `RUN`.
    pub preload: Vec<String>,
}

impl Launch {
    /// Reads the whitespace-separated argument text.
    pub fn parse(text: &str) -> Self {
        let mut argv: Vec<String> = Vec::new();
        argv.push("polydoom".to_string());
        let mut tic_limit = None;
        let mut split = false;
        let mut tokens = text.split_whitespace();
        while let Some(token) = tokens.next() {
            if token.eq_ignore_ascii_case("-polydoom-tics") {
                tic_limit = tokens.next().map(argv_atoi);
            } else if token.eq_ignore_ascii_case("-polydoom-split") {
                split = true;
            } else {
                argv.push(token.to_string());
            }
        }

        let mut options = parse(&argv);
        if options.iwad.is_none() {
            options.iwad = Some(DEFAULT_IWAD.to_string());
        }

        let mut preload: Vec<String> = Vec::new();
        preload.extend(options.iwad.iter().cloned());
        preload.extend(options.file.iter().flatten().cloned());
        let demo = options.playdemo.as_ref().or(options.timedemo.as_ref());
        if let Some(name) = demo {
            if name.len() >= 4
                && name[name.len() - 4..].eq_ignore_ascii_case(".lmp")
            {
                preload.push(name.clone());
            } else {
                preload.push(format!("{name}.lmp"));
            }
        }

        Self {
            unpaced: options.timedemo.is_some(),
            options,
            tic_limit,
            split,
            preload,
        }
    }
}

/// The index in `argv` of `check`, with at least `num_args` more arguments
/// after it. Index 0 holds the program name.
#[inline]
fn find(argv: &[String], check: &str, num_args: usize) -> Option<usize> {
    (1..argv.len().saturating_sub(num_args))
        .find(|&i| argv[i].eq_ignore_ascii_case(check))
}

/// Reads the options out of `argv`, whose first element names the program.
fn parse(argv: &[String]) -> Options {
    let switch = |name: &str| find(argv, name, 0).is_some();
    let value = |name: &str| find(argv, name, 1).map(|p| argv[p + 1].clone());
    let number =
        |name: &str| find(argv, name, 1).map(|p| argv_atoi(&argv[p + 1]));
    let digit =
        |name: &str| find(argv, name, 1).map(|p| first_digit(&argv[p + 1]));
    Options {
        altdeath: switch("-altdeath"),
        avg: switch("-avg"),
        deathmatch: switch("-deathmatch"),
        devparm: switch("-devparm"),
        fast: switch("-fast"),
        left: switch("-left"),
        longtics: switch("-longtics"),
        netdemo: switch("-netdemo"),
        nodraw: switch("-nodraw"),
        nomonsters: switch("-nomonsters"),
        nomusic: switch("-nomusic"),
        nosfx: switch("-nosfx"),
        nosound: switch("-nosound"),
        record: switch("-record"),
        reject_pad_with_ff: switch("-reject_pad_with_ff"),
        respawn: switch("-respawn"),
        right: switch("-right"),
        solo_net: switch("-solo-net"),
        statdump: switch("-statdump"),
        controlsmode: switch("-controlsmode"),

        config: value("-config"),
        donut: find(argv, "-donut", 2)
            .map(|p| (argv[p + 1].clone(), argv[p + 2].clone())),
        episode: digit("-episode"),
        extraconfig: value("-extraconfig"),
        // every argument after `-file` up to the next option
        file: find(argv, "-file", 1).map(|p| {
            argv[p + 1..]
                .iter()
                .take_while(|arg| !arg.starts_with('-'))
                .cloned()
                .collect::<Vec<_>>()
        }),
        gameversion: value("-gameversion"),
        gfxmode: value("-gfxmode"),
        iwad: value("-iwad"),
        loadgame: number("-loadgame"),
        maxdemo: number("-maxdemo"),
        pack: value("-pack"),
        playdemo: value("-playdemo"),
        record_file: value("-record"),
        scaling: number("-scaling"),
        setmem: find(argv, "-setmem", 1).map(|p| argv[p + 1..].to_vec()),
        skill: digit("-skill"),
        spechit: value("-spechit"),
        statdump_file: value("-statdump"),
        timedemo: value("-timedemo"),
        timer: number("-timer"),
        // `-turbo` with an optional value after it
        turbo: find(argv, "-turbo", 0)
            .map(|p| argv.get(p + 1).map(|arg| argv_atoi(arg))),
        // read both ways: the engine picks by game mode
        warp: find(argv, "-warp", 1).map(|p| Warp {
            map_number: argv_atoi(&argv[p + 1]),
            episode: first_digit(&argv[p + 1]),
            episode_map: argv.get(p + 2).map_or(1, |arg| first_digit(arg)),
        }),
    }
}

/// The digit a level or episode argument starts with; an empty argument reads
/// as 0 minus '0', as the C code read a NUL byte.
#[inline]
fn first_digit(arg: &str) -> i32 {
    i32::from(arg.as_bytes().first().copied().unwrap_or(0)) - i32::from(b'0')
}

/// C's `atoi`: leading whitespace, an optional sign, then digits. Overflow
/// wraps.
#[inline]
fn argv_atoi(arg: &str) -> i32 {
    let bytes = arg.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let negative = i < bytes.len() && bytes[i] == b'-';
    if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        i += 1;
    }
    let mut value: i32 = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value
            .wrapping_mul(10)
            .wrapping_add(i32::from(bytes[i] - b'0'));
        i += 1;
    }
    if negative { -value } else { value }
}
