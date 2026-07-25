# Evidence corrections

## Executable license metadata

The immutable trial manifest with SHA-256 `6541c158ba76f09aefd7da8cfde91eb8cdc42c00309adf598768199323034429` incorrectly records `program_license=MIT`.

The byte-identical executable used by all roles has SHA-256 `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`. Its authoritative package manifest is preserved byte-for-byte in this artifact as `SOURCE-Cargo.toml` with SHA-256 `7c961ca5046abd8e9dece2913ed0ce76c672a3e581fb8cde3b721d6a3fde3cbb`. It declares:

`GPL-3.0-or-later WITH Classpath-exception-2.0`

The frozen trial manifest is retained unchanged because both operation records bind to its SHA-256. This correction supersedes only that license field. It changes no executable byte, experimental factor, stage, endpoint record, data identity, result, or acceptance decision. The manuscript and final artifact inventory must use the authoritative license.
