use clap::Parser;
#[derive(Parser)]
struct Settings {
    #[arg(env = "OUT_DIR")]
    output: std::path::PathBuf,
    #[arg(env = "DATASET_DIR", default_value = "data")]
    dataset: String,
    #[arg(env = "LOG_DATASET_EXPECTED", default_value = "")]
    expected: String,
}
fn main() {
    let settings = Settings::parse_from(["build"]);
    let expected = if settings.expected.is_empty() {
        String::new()
    } else {
        format!("expect=\"{}\"", settings.expected)
    };
    std::fs::write(
        settings.output.join("dataset.rs"),
        format!(
            "const DATASET_DIR: &str = {:?};\nconst EXPECTED: &str = {:?};\n",
            settings.dataset, expected
        ),
    )
    .unwrap();
    println!("cargo:rerun-if-env-changed=DATASET_DIR");
    println!("cargo:rerun-if-env-changed=LOG_DATASET_EXPECTED");
}
