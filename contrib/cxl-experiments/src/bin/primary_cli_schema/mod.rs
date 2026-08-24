//! Canonical public command-line schema shared by the Primary driver and
//! evidence-producing supervisors that invoke it.

pub const PRIMARY_VALUE_OPTIONS: &[&str] = &[
    "--repo",
    "--output",
    "--target-dir",
    "--work-dir",
    "--profile",
    "--cpus",
    "--placement",
    "--producer-cpus",
    "--consumer-cpus",
    "--channel-credits",
    "--stream-bytes",
    "--region-bytes",
    "--chunk-bytes",
    "--credits",
    "--ring-capacity",
    "--pool-min-chunks",
    "--window-slots",
    "--blocks",
    "--repetitions",
    "--warmups",
    "--seed",
    "--input-seed",
    "--max-sign-flips",
    "--max-source-watch-directories",
    "--criterion",
    "--arm-timeout-ms",
    "--peer-timeout-ms",
    "--poll-ms",
    "--kill-grace-ms",
    "--build-timeout-ms",
    "--capability",
    "--runner",
    "--foldpipe",
    "--foldwindow",
    "--wasm",
    "--aot",
    "--input",
    "--cargo",
    "--rustc",
    "--git",
    "--tcp-bind",
    "--source-path",
];

pub const PRIMARY_FLAG_OPTIONS: &[&str] =
    &["--accept-artifacts", "--build-artifacts"];

pub const PRIMARY_DELEGATED_PROVENANCE_SCHEMA_KEY: &str =
    "delegated_runtime_provenance_schema";
pub const PRIMARY_DELEGATED_PROVENANCE_SCHEMA: &str =
    "epipe-primary-delegated-runtime-v1:arm_timeout_ms,peer_timeout_ms,poll_ms,kill_grace_ms";
pub const PRIMARY_DELEGATED_RUNTIME_PROVENANCE_KEYS: &[&str] = &[
    "arm_timeout_ms",
    "peer_timeout_ms",
    "poll_ms",
    "kill_grace_ms",
];

pub const PRIMARY_SOURCE_WATCH_MODE_INOTIFY: &str = "inotify+identity-ctime";
pub const PRIMARY_SOURCE_WATCH_MODE_FALLBACK: &str = "identity-ctime-fallback";
