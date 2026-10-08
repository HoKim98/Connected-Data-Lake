//! Export the exact compiled fixed inputs; this binary performs no timing.
#[path = "../../../guest/src/kernels.rs"]
mod kernels;
#[path = "../payload_digest.rs"]
mod payload_digest;

fn main() -> std::io::Result<()> {
    let directory = wasm_direct_example_base::arguments()
        .into_iter()
        .map(std::ffi::OsString::from)
        .nth(1)
        .expect("kernel-data OUTPUT_DIRECTORY");
    let directory = std::path::Path::new(&directory);
    std::fs::create_dir_all(directory)?;
    let inputs = [
        ("crc32-256.bin", kernels::CRC_INPUT[..256].to_vec()),
        ("crc32-65536.bin", kernels::CRC_INPUT.to_vec()),
        (
            "dot-left-f64le.bin",
            kernels::DOT_LEFT
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
        (
            "dot-right-f64le.bin",
            kernels::DOT_RIGHT
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
        (
            "gather-values-u32le.bin",
            kernels::GATHER_INPUT
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
        (
            "gather-indices-u32le.bin",
            kernels::GATHER_INDICES
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect(),
        ),
    ];
    for (name, bytes) in inputs {
        let mut digest = payload_digest::Sha256::new();
        digest.update(&bytes);
        std::fs::write(directory.join(name), &bytes)?;
        println!("input\t{name}\t{}\t{}", bytes.len(), digest.finish());
    }
    println!("oracle\tcrc32-256\t{}", kernels::CRC_EXPECTED_256);
    println!("oracle\tcrc32-65536\t{}", kernels::CRC_EXPECTED_65536);
    println!("oracle\tdot-f64-4096\t{}", kernels::DOT_EXPECTED);
    println!("oracle\tgather-u32-4096\t{}", kernels::GATHER_EXPECTED);
    Ok(())
}
