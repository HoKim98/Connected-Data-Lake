//! Reads the scenario lists: one work name per line, `#` starting a comment.

use std::{fs, io, path::PathBuf};

/// Answers every scenario the lists at `paths` name, in their order, each
/// once.
pub(crate) fn read(paths: &[PathBuf]) -> io::Result<Vec<String>> {
    let mut scenarios = Vec::new();
    for path in paths {
        let text = fs::read_to_string(path)?;
        for line in text.lines() {
            let name = line.split('#').next().unwrap_or_default().trim();
            if !name.is_empty() && !scenarios.iter().any(|seen| seen == name) {
                scenarios.push(name.to_owned());
            }
        }
    }
    Ok(scenarios)
}

/// Answers the pattern that selects exactly `scenarios` by name.
pub(crate) fn pattern(scenarios: &[String]) -> String {
    format!("^(?:{})$", scenarios.join("|"))
}
