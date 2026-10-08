//! Parquet input adapter for the COST join/update example; no timing code.
use wasm_direct_example_placement_cost_parquet_guest::engine;

use arrow_array::{
    Array, Decimal128Array, Int32Array, Int64Array, UInt32Array, UInt64Array,
};
use arrow_schema::DataType;
#[cfg(test)]
use engine::Table;
use engine::{Row, Store};
use parquet::arrow::{
    ProjectionMask, arrow_reader::ParquetRecordBatchReaderBuilder,
};
use std::{
    collections::BTreeSet,
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn integer(array: &dyn Array, index: usize, value: bool) -> Result<i64> {
    if array.is_null(index) {
        return Err(invalid(
            "NULL value cannot be represented by the integer product operator",
        )
        .into());
    }
    Ok(match array.data_type() {
        DataType::Int32 => i64::from(
            array
                .as_any()
                .downcast_ref::<Int32Array>()
                .unwrap()
                .value(index),
        ),
        DataType::Int64 => array
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap()
            .value(index),
        DataType::UInt32 => i64::from(
            array
                .as_any()
                .downcast_ref::<UInt32Array>()
                .unwrap()
                .value(index),
        ),
        DataType::UInt64 => i64::try_from(
            array
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap()
                .value(index),
        )?,
        DataType::Decimal128(_, scale) if value || *scale == 0 => {
            i64::try_from(
                array
                    .as_any()
                    .downcast_ref::<Decimal128Array>()
                    .unwrap()
                    .value(index),
            )?
        }
        other => {
            return Err(invalid(format!(
                "unsupported {} column type: {other:?}",
                if value { "value" } else { "key" }
            ))
            .into());
        }
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Imported {
    rows: u64,
    value_scale: i8,
}
fn visit(
    files: &[PathBuf],
    key: &str,
    value: &str,
    mut emit: impl FnMut(Row) -> Result<()>,
) -> Result<Imported> {
    if files.is_empty() {
        return Err(invalid(
            "at least one Parquet file per relation is required",
        )
        .into());
    }
    let mut seen = BTreeSet::new();
    let mut count = 0u64;
    let mut scale = None;
    for path in files {
        if !seen.insert(fs::canonicalize(path)?) {
            return Err(
                invalid("duplicate input file within one relation").into()
            );
        }
        let builder =
            ParquetRecordBatchReaderBuilder::try_new(File::open(path)?)?;
        let schema = builder.schema();
        let k = schema.index_of(key)?;
        let v = schema.index_of(value)?;
        match schema.field(k).data_type() {
            DataType::Int32
            | DataType::Int64
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Decimal128(_, 0) => {}
            other => {
                return Err(
                    invalid(format!("unsupported key type {other:?}")).into()
                );
            }
        }
        let file_scale = match schema.field(v).data_type() {
            DataType::Decimal128(_, scale) => *scale,
            DataType::Int32
            | DataType::Int64
            | DataType::UInt32
            | DataType::UInt64 => 0,
            other => {
                return Err(invalid(format!(
                    "unsupported value type {other:?}"
                ))
                .into());
            }
        };
        if scale.is_some_and(|s| s != file_scale) {
            return Err(invalid(
                "value scale differs between files of the same relation",
            )
            .into());
        }
        scale = Some(file_scale);
        let projection =
            ProjectionMask::roots(builder.parquet_schema(), [k, v]);
        let reader = builder
            .with_projection(projection)
            .with_batch_size(8192)
            .build()?;
        for batch in reader {
            let batch = batch?;
            let keys = batch.column(batch.schema().index_of(key)?);
            let values = batch.column(batch.schema().index_of(value)?);
            for index in 0..batch.num_rows() {
                // Signed keys map bijectively to the engine's equality labels;
                // unsigned values exceeding i64 are rejected above.
                let key = if keys.is_null(index) {
                    None
                } else {
                    Some(integer(keys.as_ref(), index, false)? as u64)
                };
                let value = integer(values.as_ref(), index, true)?;
                emit(Row {
                    id: count,
                    key,
                    value,
                })?;
                count = count
                    .checked_add(1)
                    .ok_or_else(|| invalid("row identity overflow"))?;
            }
        }
    }
    Ok(Imported {
        rows: count,
        value_scale: scale.unwrap(),
    })
}

#[cfg(test)]
fn import(
    files: &[PathBuf],
    key: &str,
    value: &str,
    table: &mut Table,
) -> Result<Imported> {
    visit(files, key, value, |row| {
        table.put(row);
        Ok(())
    })
}

fn publish_with<T>(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> Result<T>,
) -> Result<T> {
    let directory = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| invalid("output filename required"))?;
    let pending = directory.join(format!(
        "{}.{}.pending",
        name.to_string_lossy(),
        std::process::id()
    ));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&pending)?;
    let mut file = BufWriter::with_capacity(64 * 1024, file);
    let result = write(&mut file)?;
    file.flush()?;
    file.get_ref().sync_all()?;
    drop(file);
    fs::hard_link(&pending, path)?;
    File::open(directory)?.sync_all()?;
    fs::remove_file(pending)?;
    File::open(directory)?.sync_all()?;
    Ok(result)
}
#[cfg(test)]
fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    publish_with(path, |file| {
        file.write_all(bytes)?;
        Ok(())
    })
}
fn stream_snapshot(
    output: &Path,
    left: &[PathBuf],
    lk: &str,
    lv: &str,
    right: &[PathBuf],
    rk: &str,
    rv: &str,
) -> Result<(Imported, Imported)> {
    publish_with(output, |file| {
        // The established empty snapshot provides the fixed header. Only its
        // final row count is patched; relation contents are never accumulated.
        file.write_all(&engine::encode(&Store::new().snapshot()))?;
        let mut relation =
            |paths: &[PathBuf], key: &str, value: &str, right: bool| {
                visit(paths, key, value, |row| {
                    file.write_all(&[u8::from(right)])?;
                    file.write_all(&row.id.to_le_bytes())?;
                    file.write_all(&[u8::from(row.key.is_some())])?;
                    file.write_all(&row.key.unwrap_or(0).to_le_bytes())?;
                    file.write_all(&row.value.to_le_bytes())?;
                    Ok(())
                })
            };
        let l = relation(left, lk, lv, false)?;
        let r = relation(right, rk, rv, true)?;
        let rows = l
            .rows
            .checked_add(r.rows)
            .ok_or_else(|| invalid("snapshot row count overflow"))?;
        file.seek(SeekFrom::Start(28))?;
        file.write_all(&rows.to_le_bytes())?;
        Ok((l, r))
    })
}

fn demo() -> Result<()> {
    use arrow_array::RecordBatch;
    use arrow_schema::{Field, Schema};
    use parquet::arrow::ArrowWriter;
    use std::sync::Arc;

    let base = wasm_direct_example_base::setting_os("EXAMPLE_DATA_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            wasm_direct_example_base::temporary_root().join("cdl-examples")
        });
    fs::create_dir_all(&base)?;
    let root = base.join(format!(
        "parquet-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    fs::create_dir(&root)?;
    let input = root.join("relation.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("key", DataType::Int64, false),
        Field::new("value", DataType::Int64, false),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1, 2, 3])),
            Arc::new(Int64Array::from(vec![10, 20, 30])),
        ],
    )?;
    let mut writer = ArrowWriter::try_new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&input)?,
        schema,
        None,
    )?;
    writer.write(&batch)?;
    writer.close()?;
    let output = root.join("snapshot.pcd");
    let (left, right) = stream_snapshot(
        &output,
        &[input.clone()],
        "key",
        "value",
        &[input],
        "key",
        "value",
    )?;
    println!(
        "left_rows={} right_rows={} output={}",
        left.rows,
        right.rows,
        output.display()
    );
    Ok(())
}

use clap::Parser;
#[derive(Parser)]
struct Args {
    #[arg(long, env = "EXAMPLE_PARQUET_LEFT")]
    left: Vec<PathBuf>,
    #[arg(long, env = "EXAMPLE_PARQUET_RIGHT")]
    right: Vec<PathBuf>,
    #[arg(long, env = "EXAMPLE_PARQUET_LEFT_KEY", default_value = "key")]
    left_key: String,
    #[arg(long, env = "EXAMPLE_PARQUET_LEFT_VALUE", default_value = "value")]
    left_value: String,
    #[arg(long, env = "EXAMPLE_PARQUET_RIGHT_KEY", default_value = "key")]
    right_key: String,
    #[arg(long, env = "EXAMPLE_PARQUET_RIGHT_VALUE", default_value = "value")]
    right_value: String,
    #[arg(long, env = "EXAMPLE_PARQUET_OUTPUT")]
    output: Option<PathBuf>,
}
fn main() -> Result<()> {
    let args = Args::parse();
    if args.left.is_empty() && args.right.is_empty() && args.output.is_none() {
        return demo();
    }
    let output = match args.output {
        Some(path) => path,
        None => {
            wasm_direct_example_base::work_dir("parquet")?.join("snapshot.pcd")
        }
    };
    let (l, r) = stream_snapshot(
        &output,
        &args.left,
        &args.left_key,
        &args.left_value,
        &args.right,
        &args.right_key,
        &args.right_value,
    )?;
    println!(
        "left_rows={} right_rows={} left_value_scale={} right_value_scale={} product_scale={}",
        l.rows,
        r.rows,
        l.value_scale,
        r.value_scale,
        i16::from(l.value_scale) + i16::from(r.value_scale)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arrow_array::RecordBatch;
    use arrow_schema::{Field, Schema};
    use parquet::arrow::ArrowWriter;
    use std::sync::Arc;

    #[test]
    fn parquet_projection_preserves_null_keys_decimal_values_and_row_identity()
    {
        let root = PathBuf::from(
            wasm_direct_example_base::setting_os("PLACEMENT_TEST_ROOT")
                .unwrap_or_else(|| {
                    wasm_direct_example_base::temporary_root().into_os_string()
                }),
        );
        let directory =
            root.join(format!("parquet-input-check-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("relation.parquet");
        let schema = Arc::new(Schema::new(vec![
            Field::new("unused", DataType::Int32, false),
            Field::new("join_key", DataType::Int64, true),
            Field::new("amount", DataType::Decimal128(15, 2), false),
        ]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(Int32Array::from(vec![9, 8, 7])),
                Arc::new(Int64Array::from(vec![Some(-1), None, Some(3)])),
                Arc::new(
                    Decimal128Array::from(vec![105, -207, 0])
                        .with_precision_and_scale(15, 2)
                        .unwrap(),
                ),
            ],
        )
        .unwrap();
        let mut writer =
            ArrowWriter::try_new(File::create(&path).unwrap(), schema, None)
                .unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
        let mut table = Table::new();
        assert_eq!(
            import(&[path.clone()], "join_key", "amount", &mut table).unwrap(),
            Imported {
                rows: 3,
                value_scale: 2
            }
        );
        assert_eq!(
            table.rows[&0],
            Row {
                id: 0,
                key: Some((-1i64) as u64),
                value: 105
            }
        );
        assert_eq!(
            table.rows[&1],
            Row {
                id: 1,
                key: None,
                value: -207
            }
        );
        assert_eq!(
            table.rows[&2],
            Row {
                id: 2,
                key: Some(3),
                value: 0
            }
        );
        let mut input = Store::new();
        input.left = table.clone();
        input.right = table;
        let encoded = engine::encode(&input.snapshot());
        let destination = directory.join("selected.pcd");
        publish(&destination, &encoded).unwrap();
        let decoded = Store::from_snapshot(
            &engine::decode(&fs::read(&destination).unwrap()).unwrap(),
        )
        .unwrap();
        let mut products = Vec::new();
        decoded
            .join(1, |batch| {
                products.extend(batch.iter().map(|row| row.value));
                Ok::<_, ()>(())
            })
            .unwrap();
        assert_eq!(products, vec![11025, 0]);
        let streamed = directory.join("streamed.pcd");
        let (l, r) = stream_snapshot(
            &streamed,
            &[path.clone()],
            "join_key",
            "amount",
            &[path.clone()],
            "join_key",
            "amount",
        )
        .unwrap();
        assert_eq!((l.rows, r.rows), (3, 3));
        assert_eq!(fs::read(&streamed).unwrap(), encoded);
        let multi = directory.join("multiple-batches.parquet");
        let mut writer = ArrowWriter::try_new(
            File::create(&multi).unwrap(),
            batch.schema(),
            None,
        )
        .unwrap();
        for _ in 0..3000 {
            writer.write(&batch).unwrap();
        }
        writer.close().unwrap();
        let multi_output = directory.join("multiple-batches.pcd");
        let (l, r) = stream_snapshot(
            &multi_output,
            &[multi.clone(), path.clone()],
            "join_key",
            "amount",
            &[path.clone()],
            "join_key",
            "amount",
        )
        .unwrap();
        assert_eq!((l.rows, r.rows), (9003, 3));
        let state = Store::from_snapshot(
            &engine::decode(&fs::read(&multi_output).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(state.left.rows.len(), 9003);
        for id in 0..9003 {
            let row = &state.left.rows[&id];
            assert_eq!(row.id, id);
            assert_eq!(
                row.key,
                [Some((-1i64) as u64), None, Some(3)][id as usize % 3]
            );
            assert_eq!(row.value, [105, -207, 0][id as usize % 3]);
        }
        let failed = directory.join("failed.pcd");
        assert!(
            stream_snapshot(
                &failed,
                &[path.clone()],
                "join_key",
                "amount",
                &[path.clone()],
                "missing",
                "amount"
            )
            .is_err()
        );
        assert!(!failed.exists());
        assert!(publish(&destination, b"replacement").is_err());
        assert_eq!(fs::read(&destination).unwrap(), encoded);
        assert!(
            import(
                &[path.clone(), path.clone()],
                "join_key",
                "amount",
                &mut Table::new()
            )
            .is_err()
        );
        assert!(
            import(&[path], "missing", "amount", &mut Table::new()).is_err()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unsupported_or_inexact_values_are_rejected() {
        let values = UInt64Array::from(vec![u64::MAX]);
        assert!(integer(&values, 0, false).is_err());
        let missing = Int64Array::from(vec![None]);
        assert!(integer(&missing, 0, true).is_err());
        let fractional = Decimal128Array::from(vec![15])
            .with_precision_and_scale(15, 1)
            .unwrap();
        assert!(integer(&fractional, 0, false).is_err());
        assert_eq!(integer(&fractional, 0, true).unwrap(), 15);
    }
}
