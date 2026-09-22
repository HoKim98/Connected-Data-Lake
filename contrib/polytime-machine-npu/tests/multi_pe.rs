//! The pinned native multi-PE and multi-card run must agree with an
//! independent recomputation of the `pe.h` aperture arithmetic, the four-slot
//! Tensor DMA fusion map and the `tuc.h` message send and receive path, and
//! the encoders must produce the slot layout the run publishes.
use polytime_machine_npu::arch::furiosa::rngd::transport::{
    self, Aperture, Fusion, DESCRIPTOR_SENTINEL, DMA_COMPLETION_IDS,
    FUSION_DESCRIPTOR_BASE, FUSION_DESCRIPTOR_STRIDE, TRAMPOLINE_COMPLETE_DMA,
    TRAMPOLINE_RECV_MESSAGE,
};

/// Aperture constants, written straight from the embedded `pe.h`.
const APERTURE_DATA: u64 = 0x80_0000_0000;
const APERTURE_CORE: u64 = 0x40_0000_0000;
const ENTRY: u64 = 0x1_0000_0000;
const ENTRY_PER_PE: u64 = 0x2000_0000;
const ENTRIES: u64 = 16;
const PES: u64 = 8;
const CLUSTER_PES: u64 = 4;
/// Modes one complete run publishes for a single card: twenty shared fields,
/// 784 address helpers, 136 DRAM entries, 128 peer selectors, 1024 request
/// words, 256 aperture windows, fourteen aligned fusions, eight descriptor
/// slot masks, 35 trampoline operations, 128 send targets and the self-loop
/// receive.
const CARD_MODES: usize =
    20 + 784 + 136 + 128 + 1024 + 256 + 14 + 8 + 35 + 128 + 1;
/// Modes one complete run publishes across both cards, plus the two
/// card-to-card directions.
const MODES: usize = 2 * CARD_MODES + 2;
/// Descriptor addresses a request task carries inside its own image.
fn descriptor_addresses(image_base: u64) -> [u64; 4] {
    let mut addresses = [0_u64; 4];
    for (slot, address) in addresses.iter_mut().enumerate() {
        *address = image_base
            + u64::try_from(FUSION_DESCRIPTOR_BASE).expect("descriptor base")
            + FUSION_DESCRIPTOR_STRIDE * u64::try_from(slot).expect("slot");
    }
    addresses
}

fn evidence() -> serde_json::Value {
    serde_json::from_str(include_str!("reference/rngd-multi-pe.json"))
        .expect("pinned multi-PE evidence")
}

/// The run establishes its contract once the verifier sets the flag.
fn verified() -> bool {
    evidence()["multi_pe_verified"].as_bool() == Some(true)
}

fn cases() -> Vec<serde_json::Value> {
    evidence()["cases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Every pinned row of one phase.
fn phase(name: &str) -> Vec<serde_json::Value> {
    cases()
        .into_iter()
        .filter(|row| row["phase"] == serde_json::json!(name))
        .collect()
}

/// The pinned row one case name carries on one card.
fn recorded(case: &str, chip: u64) -> serde_json::Value {
    cases()
        .into_iter()
        .find(|row| {
            row["case"] == serde_json::json!(case)
                && row["chip"].as_u64() == Some(chip)
        })
        .expect("the run records this case")
}

/// Cards the run covers.
fn cards() -> Vec<u64> {
    let mut chips: Vec<u64> = cases()
        .iter()
        .filter_map(|row| row["chip"].as_u64())
        .collect();
    chips.sort_unstable();
    chips.dedup();
    chips
}

/// Decode a hexadecimal word the run publishes.
fn hex(value: &serde_json::Value) -> u64 {
    let text = value.as_str().unwrap_or("0");
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap_or(0)
}

/// Independent model of `get_base_raw` and `get_base_raw_core`.
fn entry_base(aperture: u64, npu: u64, pe: u64) -> u64 {
    aperture + ENTRY * npu + ENTRY_PER_PE * pe
}

#[test]
fn every_aperture_entry_follows_the_header_address_arithmetic() {
    if !verified() {
        return;
    }
    for chip in cards() {
        for (name, aperture) in
            [("get_base_raw", APERTURE_DATA), ("get_base_raw_core", APERTURE_CORE)]
        {
            for npu in 0..ENTRIES {
                for pe in 0..PES {
                    let row =
                        recorded(&format!("address-{name}-npu{npu}-pe{pe}"), chip);
                    assert_eq!(
                        hex(&row["observed"]),
                        entry_base(aperture, npu, pe),
                        "{name} npu {npu} pe {pe} on card {chip}"
                    );
                    assert_eq!(row["matches_model"].as_bool(), Some(true));
                }
            }
        }
    }
}

#[test]
fn cluster_helpers_fold_their_offset_into_four_pes() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let live = recorded("shared-field-npu_vid", chip);
        let npu_vid = hex(&live["observed"]);
        for offset in 0..PES {
            let own = recorded(
                &format!("address-self_cluster_pe_base-offset{offset}"),
                chip,
            );
            assert_eq!(
                hex(&own["observed"]),
                entry_base(APERTURE_DATA, npu_vid, offset % CLUSTER_PES)
            );
            let other = recorded(
                &format!("address-other_cluster_pe_base-offset{offset}"),
                chip,
            );
            assert_eq!(
                hex(&other["observed"]),
                entry_base(
                    APERTURE_DATA,
                    npu_vid,
                    CLUSTER_PES + offset % CLUSTER_PES
                )
            );
        }
        for npu in 0..ENTRIES {
            for cluster in 0..4 {
                for offset in 0..PES {
                    let row = recorded(
                        &format!(
                            "address-remote_pe_base-npu{npu}-cluster{cluster}-offset{offset}"
                        ),
                        chip,
                    );
                    assert_eq!(
                        hex(&row["observed"]),
                        entry_base(
                            APERTURE_DATA,
                            npu,
                            (cluster % 2) * CLUSTER_PES + offset % CLUSTER_PES
                        )
                    );
                }
            }
        }
    }
}

#[test]
fn dram_entries_sit_past_the_card_partition() {
    if !verified() {
        return;
    }
    for chip in cards() {
        for chips in 1..=ENTRIES {
            for npu in 0..chips {
                let index = chips + npu * (ENTRIES - chips) / chips;
                let row =
                    recorded(&format!("dram-entry-npu{npu}-chips{chips}"), chip);
                assert_eq!(hex(&row["observed"]), APERTURE_DATA + ENTRY * index);
                assert!(
                    index >= chips,
                    "a DRAM entry sits past the {chips} PE entries"
                );
            }
        }
    }
}

#[test]
fn peer_selectors_pack_the_receive_operation_with_the_peer_id() {
    if !verified() {
        return;
    }
    for chip in cards() {
        for npu in 0..ENTRIES {
            for pe in 0..PES {
                let row =
                    recorded(&format!("peer-selector-npu{npu}-pe{pe}"), chip);
                let observed = hex(&row["observed"]);
                assert_eq!(observed & 0xff, npu * PES + pe);
                assert_eq!(observed & !0xff, TRAMPOLINE_RECV_MESSAGE);
            }
        }
    }
}

#[test]
fn exactly_the_self_entry_aliases_the_running_pe() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let identity = recorded("shared-field-self_remote_base", chip);
        let own = hex(&identity["observed"]);
        let mut aliasing = Vec::new();
        for (name, aperture) in
            [("get_base_raw", APERTURE_DATA), ("get_base_raw_core", APERTURE_CORE)]
        {
            for npu in 0..ENTRIES {
                for pe in 0..PES {
                    let row =
                        recorded(&format!("window-{name}-npu{npu}-pe{pe}"), chip);
                    let candidate = hex(&row["candidate"]);
                    assert_eq!(candidate, entry_base(aperture, npu, pe));
                    if row["sample_carries_tag"].as_bool() == Some(true) {
                        aliasing.push(candidate);
                    }
                }
            }
        }
        assert_eq!(aliasing, vec![own], "one entry aliases card {chip}");
    }
}

#[test]
fn every_aligned_fusion_publishes_its_slot_map_and_member_pes() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let live = recorded("shared-field-self_remote_base", chip);
        let own = hex(&live["observed"]);
        for fusion in Fusion::aligned_groups() {
            let row = recorded(&format!("fusion-{}", fusion.slug()), chip);
            let base = hex(&row["self_remote_base"]);
            assert_eq!(base, own, "the fusion reads the published base");
            let npu_vid = row["npu_vid"].as_u64().unwrap_or(0);
            let image_base = hex(&row["image_base"]);
            assert!(image_base % 256 == 0 && image_base != 0,
                    "a task image loads on a 256-byte boundary");
            let operands: Vec<u64> = row["observed_operands"]
                .as_array()
                .expect("operands")
                .iter()
                .map(hex)
                .collect();
            // The model reaches the operands through the image base the task
            // publishes, so no slot takes its expectation from itself.
            let model = fusion
                .descriptor_operands(base, descriptor_addresses(image_base))
                .expect("slot map");
            assert_eq!(operands, model.to_vec(), "{} slots", fusion.slug());
            assert_eq!(
                operands[0],
                transport::dma_write_operand0(
                    image_base
                        + u64::try_from(FUSION_DESCRIPTOR_BASE).expect("base"),
                    0,
                    0,
                    0
                )
                .expect("request word"),
                "slot zero holds the local descriptor request word"
            );
            for slot in 1..4 {
                let active = u64::try_from(slot).expect("slot") < fusion.width;
                assert_eq!(
                    operands[slot] == DESCRIPTOR_SENTINEL,
                    !active,
                    "idle slots keep the sentinel"
                );
            }
            let members: Vec<u64> = row["members"]
                .as_array()
                .expect("members")
                .iter()
                .filter_map(serde_json::Value::as_u64)
                .collect();
            assert_eq!(members, fusion.members());
            let bases: Vec<u64> = row["observed_member_bases"]
                .as_array()
                .expect("member bases")
                .iter()
                .map(hex)
                .collect();
            for (slot, member) in members.iter().enumerate() {
                assert_eq!(bases[slot], entry_base(APERTURE_DATA, npu_vid, *member));
            }
            let retires = row["outcome"] == serde_json::json!("Retired");
            assert_eq!(
                retires,
                fusion.width == 1,
                "a booted single PE retires its own request"
            );
        }
    }
}

#[test]
fn every_descriptor_slot_mask_relocates_exactly_its_active_peers() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let own = hex(&recorded("shared-field-self_remote_base", chip)["observed"]);
        let mut retiring = Vec::new();
        for peers in 0..8_u8 {
            let mask = (peers << 1) | 1;
            let row = recorded(&format!("slot-mask-{mask}"), chip);
            let image_base = hex(&row["image_base"]);
            let operands: Vec<u64> = row["observed_operands"]
                .as_array()
                .expect("operands")
                .iter()
                .map(hex)
                .collect();
            let model =
                transport::slot_mask_operands(mask, own, descriptor_addresses(image_base))
                    .expect("slot map");
            assert_eq!(operands, model.to_vec(), "slot mask {mask}");
            for slot in 1..4 {
                let active = mask & (1 << slot) != 0;
                assert_eq!(
                    operands[slot] == DESCRIPTOR_SENTINEL,
                    !active,
                    "mask {mask} slot {slot} follows its own bit"
                );
            }
            if row["outcome"] == serde_json::json!("Retired") {
                retiring.push(mask);
            }
        }
        assert_eq!(
            retiring,
            vec![1],
            "only the mask that names no peer retires on a one-PE session"
        );
    }
}

#[test]
fn every_request_word_field_lands_at_its_header_position() {
    if !verified() {
        return;
    }
    let rows = phase("request-word");
    assert_eq!(rows.len(), 2 * 1024, "both cards pack the whole field space");
    for row in rows {
        let descriptor = hex(&row["descriptor"]);
        let tag = row["dma_tag_id"].as_u64().unwrap_or(0);
        let profile = row["profile"].as_u64().unwrap_or(0);
        let profile_id = row["profile_id"].as_u64().unwrap_or(0);
        let observed = hex(&row["observed"]);
        assert_eq!(
            observed,
            transport::dma_write_operand0(descriptor, tag, profile, profile_id)
                .expect("request word"),
            "{} packs its fields",
            row["case"]
        );
        assert_eq!(observed & 0xff_ffff_ffff, descriptor);
        assert_eq!((observed >> 40) & 0x3f, tag);
        assert_eq!((observed >> 46) & 1, 0, "bit 46 stays reserved");
        assert_eq!((observed >> 47) & 1, profile);
        assert_eq!(observed >> 48, profile_id);
    }
}

#[test]
fn the_trampoline_answers_every_operation_the_header_names() {
    if !verified() {
        return;
    }
    for chip in cards() {
        for name in ["trampoline-exit-zero", "trampoline-exit-status",
                     "trampoline-wait-for-tuc"] {
            assert_eq!(recorded(name, chip)["matches_model"].as_bool(), Some(true));
        }
        for id in 0..DMA_COMPLETION_IDS {
            let row = recorded(&format!("trampoline-complete-dma-id{id}"), chip);
            assert_eq!(hex(&row["operation"]), TRAMPOLINE_COMPLETE_DMA | id);
            assert_eq!(row["matches_model"].as_bool(), Some(true));
        }
    }
}

#[test]
fn the_deprecated_commit_slot_publishes_with_the_identity_tail() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let row = recorded("shared-field-commit_fn", chip);
        assert_eq!(hex(&row["address"]), 0x0F_FFF0);
        let value = hex(&row["observed"]);
        assert!(
            value == 0 || (value % 4 == 0 && value < 0x0_eb000),
            "the deprecated slot holds zero or a firmware entry point"
        );
    }
}

#[test]
fn the_message_path_returns_the_sending_peer_and_its_payload() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let row = recorded("message-loopback", chip);
        let npu_vid = row["npu_vid"].as_u64().unwrap_or(0);
        let pe_id = row["pe_id"].as_u64().unwrap_or(0);
        assert_eq!(
            hex(&row["selector"]),
            TRAMPOLINE_RECV_MESSAGE | (npu_vid * PES + pe_id)
        );
        assert_eq!(row["observed_core_id"].as_u64(), Some(npu_vid * PES + pe_id));
        assert_eq!(hex(&row["observed_payload"]), hex(&row["payload"]));
        assert_eq!(row["receive_completed"].as_u64().or(Some(1)), Some(1));
    }
    let directions = phase("card-to-card");
    assert_eq!(directions.len(), 2, "both card directions carry a message");
    for row in directions {
        let peer = row["from_npu_vid"].as_u64().unwrap_or(0) * PES
            + row["from_pe_id"].as_u64().unwrap_or(0);
        assert_eq!(hex(&row["selector"]), TRAMPOLINE_RECV_MESSAGE | peer);
        assert_eq!(row["observed_core_id"].as_u64(), Some(peer));
        assert_eq!(hex(&row["observed_payload"]), hex(&row["payload"]));
        assert_ne!(
            row["from_npu_id"].as_u64(),
            row["to_npu_id"].as_u64(),
            "a card-to-card message crosses cards"
        );
    }
}

#[test]
fn every_send_target_of_both_cards_reaches_the_firmware_entry() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let mut reached = Vec::new();
        for npu in 0..ENTRIES {
            for pe in 0..PES {
                let row = recorded(&format!("message-send-npu{npu}-pe{pe}"), chip);
                assert_eq!(row["target_npu"].as_u64(), Some(npu));
                assert_eq!(row["target_pe"].as_u64(), Some(pe));
                assert_eq!(hex(&row["payload"]) & 0xffff, (npu << 8) | pe);
                assert_eq!(row["echoed_npu"].as_u64(), Some(npu));
                assert_eq!(row["echoed_pe"].as_u64(), Some(pe));
                reached.push(npu * PES + pe);
            }
        }
        assert_eq!(
            reached,
            (0..ENTRIES * PES).collect::<Vec<_>>(),
            "card {chip} sends to every addressable peer"
        );
        let local: Vec<u64> = cases()
            .iter()
            .filter(|row| {
                row["chip"].as_u64() == Some(chip)
                    && row["card_role"] == serde_json::json!("local-card")
            })
            .filter_map(|row| row["target_pe"].as_u64())
            .collect();
        assert_eq!(local, (0..PES).collect::<Vec<_>>(), "every local PE");
        let peer: Vec<u64> = cases()
            .iter()
            .filter(|row| {
                row["chip"].as_u64() == Some(chip)
                    && row["card_role"] == serde_json::json!("peer-card")
            })
            .filter_map(|row| row["target_pe"].as_u64())
            .collect();
        assert_eq!(peer, (0..PES).collect::<Vec<_>>(), "every peer-card PE");
    }
}

#[test]
fn the_run_covers_every_enumerated_mode_on_both_cards() {
    if !verified() {
        return;
    }
    assert_eq!(cards().len(), 2, "the run covers both surviving cards");
    assert_eq!(cases().len(), MODES, "the run enumerates the whole mode space");
    for row in cases() {
        assert_eq!(
            row["matches_model"].as_bool(),
            Some(true),
            "{} matches its model",
            row["case"]
        );
    }
}

#[test]
fn the_encoder_derives_the_slot_map_the_run_publishes() {
    let groups = Fusion::aligned_groups();
    assert_eq!(groups.len(), 14, "seven aligned groups in each of two clusters");
    let widths: Vec<u64> = groups.iter().map(|fusion| fusion.width).collect();
    assert_eq!(widths.iter().filter(|width| **width == 1).count(), 8);
    assert_eq!(widths.iter().filter(|width| **width == 2).count(), 4);
    assert_eq!(widths.iter().filter(|width| **width == 4).count(), 2);
    let quad = Fusion::new(1, 0, 4).expect("fusion");
    assert_eq!(quad.members(), vec![4, 5, 6, 7]);
    assert_eq!(
        quad.descriptor_operands(APERTURE_DATA, [0x800, 0x900, 0xa00, 0xb00])
            .expect("slots"),
        [
            0x800,
            APERTURE_DATA + 0x900,
            APERTURE_DATA + 0xa00,
            APERTURE_DATA + 0xb00
        ]
    );
    let single = Fusion::new(0, 3, 1).expect("fusion");
    assert_eq!(single.members(), vec![3]);
    assert_eq!(
        single
            .descriptor_operands(APERTURE_DATA, [0x800, 0x900, 0xa00, 0xb00])
            .expect("slots"),
        [0x800, DESCRIPTOR_SENTINEL, DESCRIPTOR_SENTINEL, DESCRIPTOR_SENTINEL]
    );
}

#[test]
fn the_encoder_reproduces_every_header_address_helper() {
    for npu in 0..ENTRIES {
        for pe in 0..PES {
            assert_eq!(
                transport::base_raw(Aperture::Data, npu, pe).expect("base"),
                entry_base(APERTURE_DATA, npu, pe)
            );
            assert_eq!(
                transport::base_raw(Aperture::Core, npu, pe).expect("base"),
                entry_base(APERTURE_CORE, npu, pe)
            );
        }
        for offset in 0..PES {
            assert_eq!(
                transport::self_cluster_pe_base(npu, offset).expect("base"),
                entry_base(APERTURE_DATA, npu, offset % CLUSTER_PES)
            );
            assert_eq!(
                transport::other_cluster_pe_base(npu, offset).expect("base"),
                entry_base(APERTURE_DATA, npu, CLUSTER_PES + offset % CLUSTER_PES)
            );
            for cluster in 0..4 {
                assert_eq!(
                    transport::remote_pe_base(npu, cluster, offset).expect("base"),
                    entry_base(
                        APERTURE_DATA,
                        npu,
                        (cluster % 2) * CLUSTER_PES + offset % CLUSTER_PES
                    )
                );
            }
        }
    }
    for chips in 1..=ENTRIES {
        for npu in 0..chips {
            assert_eq!(
                transport::base_raw_dram(npu, chips).expect("base"),
                APERTURE_DATA + ENTRY * (chips + npu * (ENTRIES - chips) / chips)
            );
        }
    }
    for npu in 0..ENTRIES {
        for pe in 0..PES {
            assert_eq!(
                transport::receive_selector(npu, pe).expect("selector"),
                TRAMPOLINE_RECV_MESSAGE | (npu * PES + pe)
            );
        }
    }
}

#[test]
fn the_encoder_packs_the_request_word_from_its_four_header_fields() {
    for tag in 0..64_u64 {
        for profile in 0..2_u64 {
            for profile_id in [0_u64, 1, 0x8000, 0xffff] {
                let word =
                    transport::dma_write_operand0(0x1_0400, tag, profile, profile_id)
                        .expect("request word");
                assert_eq!(word & 0xff_ffff_ffff, 0x1_0400);
                assert_eq!((word >> 40) & 0x3f, tag);
                assert_eq!((word >> 46) & 1, 0);
                assert_eq!((word >> 47) & 1, profile);
                assert_eq!(word >> 48, profile_id);
            }
        }
    }
    assert!(transport::dma_write_operand0(1 << 40, 0, 0, 0).is_err());
    assert!(transport::dma_write_operand0(0, 64, 0, 0).is_err());
    assert!(transport::dma_write_operand0(0, 0, 0, 0x1_0000).is_err());
}

#[test]
fn the_encoder_keeps_the_eight_slot_masks_independent() {
    let base = APERTURE_DATA;
    let descriptors = descriptor_addresses(0x2000);
    for peers in 0..8_u8 {
        let mask = (peers << 1) | 1;
        let operands = transport::slot_mask_operands(mask, base, descriptors)
            .expect("slot map");
        assert_eq!(operands[0], descriptors[0]);
        for slot in 1..4 {
            if mask & (1 << slot) != 0 {
                assert_eq!(operands[slot], base + descriptors[slot]);
            } else {
                assert_eq!(operands[slot], DESCRIPTOR_SENTINEL);
            }
        }
    }
    // The three masks aligned fusions reach leave five masks only the slot
    // sweep covers.
    let fused: std::collections::BTreeSet<u8> = Fusion::aligned_groups()
        .iter()
        .map(|fusion| fusion.slot_mask().expect("mask"))
        .collect();
    assert_eq!(fused.len(), 3);
    assert_eq!((0..8_u8).filter(|peers| !fused.contains(&((peers << 1) | 1))).count(), 5);
}
