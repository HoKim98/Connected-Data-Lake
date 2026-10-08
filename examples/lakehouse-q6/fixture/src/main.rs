use std::{fs::File, sync::Arc};

use arrow_array::{Date32Array, Decimal128Array, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use parquet::{
    arrow::ArrowWriter, basic::Compression, file::properties::WriterProperties,
};

fn decimal(values: Vec<i128>) -> Decimal128Array {
    Decimal128Array::from(values)
        .with_precision_and_scale(15, 2)
        .unwrap()
}

fn main() {
    let path = wasm_direct_example_base::arguments().into_iter()
        .nth(1)
        .expect("usage: lakehouse-q6-fixture PATH");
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
