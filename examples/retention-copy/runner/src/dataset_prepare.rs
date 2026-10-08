use std::{
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = wasm_direct_example_base::arguments();
    if a.len() != 3 {
        return Err(
            "usage: retention-dataset-prepare SNAPSHOT.pcd NEW_LEFT_ROWS"
                .into(),
        );
    }
    let mut r = BufReader::new(File::open(&a[1])?);
    let mut h = [0u8; 36];
    r.read_exact(&mut h)?;
    if &h[..4] != b"PCD1" {
        return Err("snapshot magic".into());
    }
    let count = u64::from_le_bytes(h[28..36].try_into()?);
    let mut w = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&a[2])?,
    );
    let mut left = 0;
    for _ in 0..count {
        let mut row = [0u8; 26];
        r.read_exact(&mut row)?;
        if row[0] == 0 {
            if row[9] != 1 {
                return Err("null order key".into());
            }
            w.write_all(&row)?;
            left += 1;
        }
    }
    let mut tail = [0u8; 1];
    if r.read(&mut tail)? != 0 {
        return Err("trailing snapshot bytes".into());
    }
    w.flush()?;
    w.get_ref().sync_all()?;
    println!(
        "left_rows={left}; row_bytes=26; source_records={count}; values preserve signed decimal coefficients at scale two"
    );
    Ok(())
}
