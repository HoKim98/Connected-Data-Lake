//! The catalog, the architecture map and the fixture manifest describe one
//! model universe. Every required model carries a mapping row, and every
//! fixture row satisfies the acceptance run's model gate.
use std::collections::{BTreeMap, BTreeSet};

fn catalog() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/ollama-catalog.json"))
        .expect("pinned catalog")
}

fn coverage() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-model-coverage.json"))
        .expect("pinned architecture map")
}

fn fixtures() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-catalog-fixtures.json"))
        .expect("pinned fixture manifest")
}

fn names(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| {
            entry["name"].as_str().expect("name entry").to_owned()
        })
        .collect()
}

#[test]
fn every_required_model_carries_an_architecture_row() {
    let required: Vec<String> = catalog()["models"]
        .as_array()
        .expect("catalog models")
        .iter()
        .map(|value| value.as_str().expect("model name").to_owned())
        .collect();
    let mapped: BTreeSet<String> =
        names(&coverage()["models"]).into_iter().collect();
    let unique: BTreeSet<String> = required.iter().cloned().collect();
    assert_eq!(unique.len(), mapped.len(), "one row per required model");
    for name in &unique {
        assert!(mapped.contains(name), "{name} keeps an architecture row");
    }
}

#[test]
fn ready_rows_name_an_architecture_the_decoder_executes() {
    // The decoder executes every configuration the architecture table names,
    // so the coverage map draws its architecture names from that table.
    let native: BTreeSet<&str> =
        polytime_machine_npu::arch::furiosa::rngd::model::ARCHITECTURES
            .iter()
            .map(|architecture| architecture.name)
            .collect();
    let map = coverage();
    let mut ready = 0;
    for row in map["models"].as_array().expect("rows") {
        let name = row["name"].as_str().expect("name");
        if row["native_decoder_ready"].as_bool() == Some(true) {
            let architecture =
                row["native_architecture"].as_str().expect("architecture");
            assert!(native.contains(architecture), "{name} names {architecture}");
            assert!(
                row["config_class"].is_string(),
                "{name} names its configuration class"
            );
            assert!(row["structure"].is_string(), "{name} states its structure");
            ready += 1;
        } else {
            assert!(
                row["native_architecture"].is_null(),
                "{name} waits for a decoder"
            );
        }
    }
    assert_eq!(
        map["models_with_a_ready_decoder"].as_u64(),
        Some(ready),
        "the summary counts the same rows"
    );
}

#[test]
fn every_fixture_satisfies_the_acceptance_model_gate() {
    // The decoder executes every configuration the architecture table names,
    // so the coverage map draws its architecture names from that table.
    let native: BTreeSet<&str> =
        polytime_machine_npu::arch::furiosa::rngd::model::ARCHITECTURES
            .iter()
            .map(|architecture| architecture.name)
            .collect();
    let manifest = fixtures();
    let rows = manifest.as_array().expect("fixture rows");
    let mut seen = BTreeMap::new();
    for row in rows {
        let name = row["name"].as_str().expect("fixture name");
        assert!(
            seen.insert(name, ()).is_none(),
            "{name} appears once in the manifest"
        );
        let architecture = row["architecture"].as_str().expect("architecture");
        assert!(native.contains(architecture), "{name} names {architecture}");
        assert_eq!(
            row["checkpoint_format"].as_str(),
            Some("BF16 safetensors"),
            "{name} ships the format the gate requires"
        );
        assert_eq!(row["synthetic"].as_bool(), Some(true), "{name} is synthetic");
        assert!(
            row["remote_checkpoint_manifest"].is_string(),
            "{name} pins its checkpoint manifest"
        );
        assert!(
            row["generated_tokens"].as_u64().is_some_and(|count| count > 0),
            "{name} generates at least one token"
        );
        let files = row["files"].as_object().expect("file hashes");
        assert!(!files.is_empty(), "{name} pins every checkpoint file");
        for (file, hash) in files {
            assert_eq!(
                hash.as_str().map(str::len),
                Some(64),
                "{name}/{file} carries a SHA-256"
            );
        }
    }
}

#[test]
fn fixtures_cover_every_model_whose_decoder_stands() {
    let map = coverage();
    let ready: BTreeSet<String> = map["models"]
        .as_array()
        .expect("rows")
        .iter()
        .filter(|row| row["native_decoder_ready"].as_bool() == Some(true))
        .map(|row| row["name"].as_str().expect("name").to_owned())
        .collect();
    let built: BTreeSet<String> = names(&fixtures()).into_iter().collect();
    assert_eq!(ready, built, "each ready model keeps its own fixture");
}
