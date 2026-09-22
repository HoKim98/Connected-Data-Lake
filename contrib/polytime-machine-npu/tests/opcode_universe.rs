//! The pinned hardware sweep must answer for every encodable command value,
//! and each probed word must be the one the crate's encoder produces.
use polytime_machine_npu::arch::furiosa::rngd::{
    instruction::Instruction, opcode,
};

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-opcode-universe.json"))
        .expect("pinned opcode universe evidence")
}

#[test]
fn sweep_answers_for_every_value_of_the_seven_bit_opcode_field() {
    let universe = evidence();
    let opcodes = universe["opcodes"].as_array().expect("opcode rows");
    assert_eq!(opcodes.len(), 128, "the field encodes exactly 128 values");
    for (expected, row) in (0..128_u64).zip(opcodes) {
        assert_eq!(row["opcode"].as_u64(), Some(expected));
        let probes = row["probes"].as_array().expect("probes");
        assert_eq!(probes.len(), 4, "opcode {expected} keeps four probed words");
        for probe in probes {
            let outcome = probe["outcome"].as_str().expect("outcome");
            assert!(
                matches!(outcome, "Retired" | "Pending" | "LaunchFailed"),
                "opcode {expected} reports a known outcome, found {outcome}"
            );
        }
    }
}

#[test]
fn probed_words_match_the_crate_encoder() {
    let universe = evidence();
    for row in universe["opcodes"].as_array().expect("opcode rows") {
        let value =
            u8::try_from(row["opcode"].as_u64().expect("opcode")).expect("byte");
        for probe in row["probes"].as_array().expect("probes") {
            let operands: Vec<u8> = probe["operands"]
                .as_array()
                .expect("operands")
                .iter()
                .map(|v| u8::try_from(v.as_u64().expect("index")).expect("byte"))
                .collect();
            let operands: [u8; 4] = operands.try_into().expect("four operands");
            let option = probe["option"].as_bool().expect("option bit");
            let word = opcode::command_word(value, operands, option)
                .expect("encodable word");
            let recorded = probe["command_word"].as_str().expect("word text");
            assert_eq!(format!("{word:#010x}"), recorded);
        }
    }
}

#[test]
fn every_pinned_name_carries_its_own_probed_response() {
    let universe = evidence();
    let named: Vec<u64> = universe["named_opcodes"]
        .as_array()
        .expect("named list")
        .iter()
        .map(|value| value.as_u64().expect("opcode"))
        .collect();
    assert!(named.len() >= 22, "the serializer and header pin 22 or more names");
    let rows = universe["opcodes"].as_array().expect("opcode rows");
    for value in named {
        let row = &rows[usize::try_from(value).expect("index")];
        assert_eq!(row["opcode"].as_u64(), Some(value));
        assert!(
            row["serializer_name"].is_string() || row["header_name"].is_string(),
            "opcode {value} keeps the name that pinned it"
        );
        assert_eq!(row["probes"].as_array().expect("probes").len(), 4);
    }
    // A pinned name the controller never retires needs its operand schedule
    // before any data effect is claimed; the evidence names those values.
    let stalling = universe["named_without_a_decoded_response"]
        .as_array()
        .expect("stalling list");
    for value in stalling {
        let row = &rows[usize::try_from(value.as_u64().expect("opcode"))
            .expect("index")];
        assert_eq!(
            row["classification"].as_str(),
            Some("no retiring effect under any probed operand word")
        );
    }
}

#[test]
fn zero_operand_words_the_sweep_retires_stay_encodable() {
    let universe = evidence();
    for row in universe["opcodes"].as_array().expect("opcode rows") {
        let value =
            u8::try_from(row["opcode"].as_u64().expect("opcode")).expect("byte");
        let retires = row["probes"].as_array().expect("probes")[0]["outcome"]
            == serde_json::json!("Retired");
        if !retires || row["serializer_name"].is_null() {
            continue;
        }
        let word = opcode::command_word(value, [0; 4], false).expect("word");
        let decoded = Instruction::decode(word.to_le_bytes())
            .expect("a retiring named word decodes");
        assert_eq!(decoded.encode().expect("re-encode"), word.to_le_bytes());
    }
}

#[test]
fn universe_evidence_declares_its_establishment() {
    let universe = evidence();
    assert_eq!(
        universe["hardware_instruction_universe_established"].as_bool(),
        Some(true)
    );
    assert_eq!(universe["probes_per_opcode"].as_u64(), Some(4));
    assert_eq!(universe["sweep_rows"].as_u64(), Some(512));
}
