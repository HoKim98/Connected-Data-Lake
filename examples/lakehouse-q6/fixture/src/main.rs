use std::{fs::File, path::PathBuf, sync::Arc};

use arrow_array::{Date32Array, Decimal128Array, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use parquet::{
    arrow::ArrowWriter, basic::Compression, file::properties::WriterProperties,
};

/// Writes the five-row TPC-H Q6 `lineitem` sample as one Parquet file.
#[derive(Debug, ::clap::Parser)]
#[command(version, about, long_about = None)]
struct Arguments {
    /// The Parquet file to write.
    #[arg(value_name = "PATH")]
    path: PathBuf,
}

fn decimal(values: Vec<i128>) -> Decimal128Array {
    Decimal128Array::from(values)
        .with_precision_and_scale(15, 2)
        .unwrap()
}

fn main() {
    let Arguments { path } = ::clap::Parser::parse();
    let schema = Arc::new(Schema::new(vec![
        Field::new("l_quantity", DataType::Decimal128(15, 2), false),
        Field::new("l_extendedprice", DataType::Decimal128(15, 2), false),
        Field::new("l_discount", DataType::Decimal128(15, 2), false),
        Field::new("l_shipdate", DataType::Date32, false),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(decimal(vec![2_300, 1_000, 1_000, 2_400, 1_000])),
            Arc::new(decimal(vec![10_000, 20_000, 30_000, 40_000, 50_000])),
            Arc::new(decimal(vec![5, 6, 8, 5, 5])),
            Arc::new(Date32Array::from(vec![
                8_766, 9_000, 9_000, 9_000, 9_131,
            ])),
        ],
    )
    .unwrap();
    let properties = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_max_row_group_row_count(Some(2))
        .build();
    let file = File::create(path).unwrap();
    let mut writer =
        ArrowWriter::try_new(file, schema, Some(properties)).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();
}
