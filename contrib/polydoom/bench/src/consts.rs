//! Every constant this crate defines.

/// The DOOM arguments of W1.
pub(crate) const W1_ARGS: &str = "-iwad doom1.wad -warp 1 1 -skill 3";

/// The DOOM arguments of W2.
pub(crate) const W2_ARGS: &str = "-iwad doom1.wad -timedemo demo1";

/// The IWAD a run reads unless `--wad` names another.
pub(crate) const DEFAULT_WAD: &str = "/mnt/build/polydoom/wad/doom1.wad";

/// The directory of the final frame and the console log unless `--out`
/// names another.
pub(crate) const DEFAULT_OUT: &str = "/mnt/build/polydoom/scratch/bench/native";
