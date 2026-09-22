//! The pinned native indirect Tensor DMA run must agree with an independent
//! recomputation of the additive index model, and the encoder must produce the
//! descriptor opcodes the embedded `dma_desc_t` assigns.
use polytime_machine_npu::arch::furiosa::rngd::tuc::{
    IndirectDma, IndirectEntry, Indirection, TensorDma,
};

const ROWS: usize = 8;
const ROW: usize = 32;
const SPAN: usize = ROWS * ROW;
const UPLOADED: usize = SPAN + 192;
const EMPTY: i32 = 0xff;
const INDICES: [i32; ROWS] = [96, 32, 224, 0, 160, 64, 192, 128];

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-indirect-dma.json"))
        .expect("pinned indirect DMA evidence")
}

/// The uploaded source image: eight tagged rows, then three index tables.
fn source_image() -> Vec<u8> {
    let mut image = vec![0_u8; UPLOADED];
    for (row, chunk) in image[..SPAN].chunks_exact_mut(ROW).enumerate() {
        chunk.fill(u8::try_from(row).expect("row tag"));
    }
    for (slot, value) in INDICES.iter().enumerate() {
        let offset = u64::try_from(*value).expect("table offset");
        image[SPAN + 4 * slot..SPAN + 4 * slot + 4]
            .copy_from_slice(&value.to_le_bytes());
        image[SPAN + 64 + 8 * slot..SPAN + 64 + 8 * slot + 8]
            .copy_from_slice(&offset.to_le_bytes());
        image[SPAN + 128 + 8 * slot..SPAN + 128 + 8 * slot + 8]
            .copy_from_slice(&(0xc010_8000_00_u64 + offset).to_le_bytes());
    }
    image
}

fn reach(index: usize) -> usize {
    usize::try_from(
        i32::try_from(index).expect("iteration") * i32::try_from(ROW).expect("row")
            + INDICES[index],
    )
    .expect("the probed indices stay positive")
}

fn tags(rows: &[u8]) -> Vec<i32> {
    rows.chunks_exact(ROW)
        .map(|chunk| {
            if chunk.iter().all(|byte| *byte == chunk[0]) {
                i32::from(chunk[0])
            } else {
                -1
            }
        })
        .collect()
}

fn recorded(case: &str) -> serde_json::Value {
    evidence()["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|row| row["case"] == serde_json::json!(case))
        .expect("the run records this case")
        .clone()
}

#[test]
fn source_indirection_gathers_at_base_plus_stride_plus_index() {
    let image = source_image();
    let mut model = vec![u8::try_from(EMPTY).expect("fill"); SPAN];
    for index in 0..ROWS {
        let offset = reach(index);
        model[index * ROW..index * ROW + ROW]
            .copy_from_slice(&image[offset..offset + ROW]);
    }
    let row = recorded("source-address");
    assert_eq!(row["descriptor_opcode"].as_u64(), Some(1));
    assert_eq!(row["destination_rows"], serde_json::json!(tags(&model)));
    assert_eq!(row["matches_additive_model"].as_bool(), Some(true));
}

#[test]
fn destination_indirection_scatters_at_base_plus_stride_plus_index() {
    let image = source_image();
    let mut model = vec![u8::try_from(EMPTY).expect("fill"); SPAN];
    for index in 0..ROWS {
        let offset = reach(index);
        if offset + ROW <= SPAN {
            model[offset..offset + ROW]
                .copy_from_slice(&image[index * ROW..index * ROW + ROW]);
        }
    }
    let row = recorded("destination-address");
    assert_eq!(row["descriptor_opcode"].as_u64(), Some(2));
    assert_eq!(row["destination_rows"], serde_json::json!(tags(&model)));
    assert_eq!(row["matches_additive_model"].as_bool(), Some(true));
}

#[test]
fn list_entry_cases_keep_the_loop_addresses() {
    // Every candidate table encoding leaves the linear loop order in place,
    // so the recorded rows read as an identity copy.
    let identity: Vec<i32> =
        (0..ROWS).map(|row| i32::try_from(row).expect("tag")).collect();
    for case in [
        "source-list-word-offsets",
        "source-list-double-offsets",
        "source-list-double-addresses",
        "destination-list-double-offsets",
        "destination-list-double-addresses",
    ] {
        let row = recorded(case);
        assert_eq!(
            row["destination_rows"],
            serde_json::json!(identity),
            "{case} keeps the loop order"
        );
    }
}

#[test]
fn encoder_emits_the_descriptor_opcodes_the_run_publishes() {
    let loop_descriptor = TensorDma {
        source: 0xc010_8000_00,
        destination: 0xc010_8100_00,
        source_limits: [8, 1, 1, 1, 1, 1, 1, 1],
        source_strides: [32, 0, 0, 0, 0, 0, 0, 0],
        destination_limits: [8, 1, 1, 1, 1, 1, 1, 1],
        destination_strides: [32, 0, 0, 0, 0, 0, 0, 0],
    };
    let mut indices = [0_i32; 32];
    indices[..ROWS].copy_from_slice(&INDICES);
    for (indirection, opcode) in
        [(Indirection::Source, 1_u8), (Indirection::Destination, 2)]
    {
        let bytes = IndirectDma {
            loop_descriptor,
            indirection,
            dimension: 0,
            entry: IndirectEntry::Address,
            indices,
        }
        .encode()
        .expect("descriptor");
        assert_eq!(bytes[0], opcode);
        for (slot, value) in INDICES.iter().enumerate() {
            let recorded = i32::from_le_bytes(
                bytes[128 + 4 * slot..132 + 4 * slot]
                    .try_into()
                    .expect("index word"),
            );
            assert_eq!(recorded, *value);
        }
    }
}
