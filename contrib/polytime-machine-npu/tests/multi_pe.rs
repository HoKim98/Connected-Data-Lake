//! The pinned native multi-PE and multi-card run must agree with an
//! independent recomputation of the `pe.h` aperture arithmetic, the four-slot
//! Tensor DMA fusion map and the `tuc.h` message send and receive path, and
//! the encoders must produce the slot layout the run publishes.
use polytime_machine_npu::arch::furiosa::rngd::transport::{
    self, Aperture, EntryRole, Fusion, ALIAS_ABSENT, DESCRIPTOR_SENTINEL,
    DMA_COMPLETION_IDS, FUSION_DESCRIPTOR_BASE, FUSION_DESCRIPTOR_STRIDE,
    TRAMPOLINE_COMPLETE_DMA, TRAMPOLINE_RECV_MESSAGE, WINDOW_DESCRIPTOR_BASE,
    WINDOW_TASK_BYTES,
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
/// Text the runtime answers with for a launch that never completes. A task
/// that waits inside firmware keeps the launch IPC outstanding until the
/// session timeout, so a model that predicts a wait names this text and a
/// nonzero exit ("RNGD task launch failed") stays a separate outcome.
const HELD: &str = "missing or mismatched IPC completion";
/// Text the runtime answers with for a launch that ends on a nonzero status.
/// PERT refuses a receive that names the running PE's own peer id, so that
/// receive carries this text.
const REFUSED: &str = "RNGD task launch failed";
/// Base of the card's own DRAM, written straight from the embedded `pe.h`.
const DRAM_BASE: u64 = 0xc0_0000_0000;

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
fn every_window_serves_its_own_offset_space() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let identity = recorded("shared-field-self_remote_base", chip);
        let own = hex(&identity["observed"]);
        let peers = recorded("shared-field-num_peers", chip);
        let peers = hex(&peers["observed"]).clamp(1, ENTRIES);
        let mut owned = Vec::new();
        for (name, aperture) in
            [("get_base_raw", APERTURE_DATA), ("get_base_raw_core", APERTURE_CORE)]
        {
            for npu in 0..ENTRIES {
                for pe in 0..PES {
                    let row =
                        recorded(&format!("window-{name}-npu{npu}-pe{pe}"), chip);
                    let candidate = hex(&row["candidate"]);
                    assert_eq!(candidate, entry_base(aperture, npu, pe));
                    let partition = aperture == APERTURE_DATA
                        && transport::data_entry_role(npu, peers).expect("role")
                            == EntryRole::Dram;
                    assert_eq!(
                        row["entry_role"].as_str(),
                        Some(if partition { "dram-partition" } else { "pe-window" })
                    );
                    if partition {
                        let alias = transport::dram_alias(
                            npu,
                            pe,
                            transport::SHARED_AREA,
                            peers,
                        )
                        .expect("alias");
                        assert_eq!(hex(&row["alias"]), alias);
                        assert_eq!(row["alias_outcome"].as_u64(), Some(0));
                        let sample = row["observed"].as_array().expect("sample");
                        let mirror =
                            row["alias_sample"].as_array().expect("alias sample");
                        assert_eq!(
                            sample, mirror,
                            "a DRAM entry repeats the DRAM behind it"
                        );
                        continue;
                    }
                    assert_eq!(
                        row["sample_carries_tag"].as_bool(),
                        Some(false),
                        "a window sample stays outside the sender's shared area"
                    );
                    assert_eq!(row["alias_outcome"].as_u64(), Some(ALIAS_ABSENT));
                    for value in row["observed"].as_array().expect("sample") {
                        assert_eq!(hex(value), 0, "a window sample reads zero");
                    }
                    if row["aliases_self_remote_base"].as_bool() == Some(true) {
                        owned.push(candidate);
                    }
                }
            }
        }
        assert_eq!(owned, vec![own], "one entry carries the base of card {chip}");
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
            assert_eq!(
                image_base,
                transport::TASK_IMAGE_BASE,
                "a task image loads at the first byte past shared_field_t"
            );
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
            // Every peer slot adds self_cluster_pe_base, which masks the PE
            // index with three, so a PE inside the first four cluster
            // positions reads its own window back and the controller retires
            // the request whatever the mask names.
            let pe_id = hex(&recorded("shared-field-pe_id", chip)["observed"]);
            let retires = row["outcome"] == serde_json::json!("Retired");
            assert_eq!(
                retires,
                pe_id < CLUSTER_PES,
                "a PE inside its own cluster window retires every fusion"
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
            assert_eq!(
                image_base,
                transport::TASK_IMAGE_BASE,
                "a task image loads at the first byte past shared_field_t"
            );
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
        let pe_id = hex(&recorded("shared-field-pe_id", chip)["observed"]);
        let every: Vec<u8> = (0..8_u8).map(|peers| (peers << 1) | 1).collect();
        assert_eq!(
            retiring,
            if pe_id < CLUSTER_PES { every } else { vec![1] },
            "a PE inside its own cluster window retires every slot mask"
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
        assert_eq!(
            hex(&row["observed"]),
            0,
            "the deprecated slot stays zero while no task publishes it"
        );
    }
}

#[test]
fn the_message_path_follows_the_aperture_entry_it_names() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let row = recorded("message-loopback", chip);
        let npu_vid = row["npu_vid"].as_u64().unwrap_or(0);
        let pe_id = row["pe_id"].as_u64().unwrap_or(0);
        let peers = row["num_peers"].as_u64().unwrap_or(0);
        assert_eq!(
            hex(&row["selector"]),
            TRAMPOLINE_RECV_MESSAGE | (npu_vid * PES + pe_id)
        );
        if peers > 1 {
            assert_eq!(
                row["observed_core_id"].as_u64(),
                Some(npu_vid * PES + pe_id)
            );
            assert_eq!(hex(&row["observed_payload"]), hex(&row["payload"]));
            assert_eq!(row["receive_completed"].as_u64(), Some(1));
        } else {
            assert_eq!(
                row["observed"].as_str(),
                Some(HELD),
                "a one-PE session holds the launch until the session timeout"
            );
        }
    }
    let directions = phase("card-to-card");
    assert_eq!(directions.len(), 2, "both card directions carry a message");
    for row in directions {
        let sender = row["from_npu_vid"].as_u64().unwrap_or(0);
        let receiver = row["to_npu_vid"].as_u64().unwrap_or(0);
        let peer = sender * PES + row["from_pe_id"].as_u64().unwrap_or(0);
        assert_eq!(hex(&row["selector"]), TRAMPOLINE_RECV_MESSAGE | peer);
        assert_ne!(
            row["from_npu_id"].as_u64(),
            row["to_npu_id"].as_u64(),
            "a card-to-card message names two cards"
        );
        assert_eq!(
            transport::cards_reach_each_other(sender, receiver),
            sender != receiver
        );
        if sender != receiver {
            assert_eq!(row["observed_core_id"].as_u64(), Some(peer));
            assert_eq!(hex(&row["observed_payload"]), hex(&row["payload"]));
        } else {
            let running = receiver * PES + row["to_pe_id"].as_u64().unwrap_or(0);
            let waits =
                transport::receive_waits_for_peer(running, peer).expect("rule");
            assert_eq!(row["receive_waits"].as_bool(), Some(waits));
            let answer = if waits { HELD } else { REFUSED };
            assert_eq!(
                row["observed"].as_str(),
                Some(&format!("send {HELD} receive {answer}")[..]),
                "the send holds and the receive names the running PE"
            );
        }
    }
}

#[test]
fn every_send_target_of_both_cards_follows_the_entry_rule() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let own = recorded("message-send-npu0-pe0", chip)["npu_vid"]
            .as_u64()
            .unwrap_or(0);
        let mut named = Vec::new();
        for npu in 0..ENTRIES {
            for pe in 0..PES {
                let row = recorded(&format!("message-send-npu{npu}-pe{pe}"), chip);
                assert_eq!(row["target_npu"].as_u64(), Some(npu));
                assert_eq!(row["target_pe"].as_u64(), Some(pe));
                assert_eq!(hex(&row["payload"]) & 0xffff, (npu << 8) | pe);
                let returns = transport::send_returns_without_waiting(own, npu, pe)
                    .expect("send rule");
                assert_eq!(
                    row["card_role"],
                    serde_json::json!(if returns { "remote-entry" } else { "own-entry" })
                );
                if returns {
                    assert_eq!(row["echoed_npu"].as_u64(), Some(npu));
                    assert_eq!(row["echoed_pe"].as_u64(), Some(pe));
                    assert_eq!(hex(&row["echoed_payload"]), hex(&row["payload"]));
                } else {
                    assert_eq!(
                        row["observed"].as_str(),
                        Some(HELD),
                        "a send inside the running card holds a one-PE session"
                    );
                }
                named.push(npu * PES + pe);
            }
        }
        assert_eq!(
            named,
            (0..ENTRIES * PES).collect::<Vec<_>>(),
            "card {chip} names every addressable peer"
        );
        let local: Vec<u64> = cases()
            .iter()
            .filter(|row| {
                row["chip"].as_u64() == Some(chip)
                    && row["card_role"] == serde_json::json!("own-entry")
            })
            .filter_map(|row| row["target_pe"].as_u64())
            .collect();
        assert_eq!(local, (0..PES).collect::<Vec<_>>(), "every PE of one entry");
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

#[test]
fn the_identity_tail_carries_the_two_slots_the_task_publishes() {
    if !verified() {
        return;
    }
    for chip in cards() {
        let image = hex(&recorded("shared-field-pert_isr", chip)["image_base"]);
        assert_eq!(
            image,
            transport::TASK_IMAGE_BASE,
            "a task image loads at the first byte past shared_field_t"
        );
        let handler = u64::try_from(transport::SHARED_FIELD_HANDLER)
            .expect("handler offset");
        assert_eq!(
            hex(&recorded("shared-field-pert_isr", chip)["observed"]),
            image + handler,
            "the slot reads back the handler the task publishes"
        );
        let base = recorded("shared-field-self_remote_base", chip);
        let npu_vid = hex(&recorded("shared-field-npu_vid", chip)["observed"]);
        let pe_id = hex(&recorded("shared-field-pe_id", chip)["observed"]);
        assert_eq!(
            hex(&base["observed"]),
            transport::self_cluster_pe_base(npu_vid, pe_id).expect("base"),
            "the slot reads back the self cluster PE base"
        );
        for field in ["is_any_valid", "dma_desc", "profile_count", "commit_fn"] {
            assert_eq!(
                hex(&recorded(&format!("shared-field-{field}"), chip)["observed"]),
                0,
                "{field} stays zero while no task publishes it"
            );
        }
    }
}

#[test]
fn every_completion_identifier_rides_a_request_that_carries_it() {
    if !verified() {
        return;
    }
    for chip in cards() {
        for id in 0..DMA_COMPLETION_IDS {
            let row = recorded(&format!("trampoline-complete-dma-id{id}"), chip);
            assert_eq!(hex(&row["operation"]), TRAMPOLINE_COMPLETE_DMA | id);
            assert_eq!(row["dma_tag_id"].as_u64(), Some(id));
            assert_eq!(
                row["observed"].as_u64(),
                Some(1),
                "the trampoline answers the staged request"
            );
        }
    }
}

#[test]
fn every_case_names_the_rule_it_applies() {
    if !verified() {
        return;
    }
    for row in cases() {
        assert!(
            row["rule"].as_str().is_some_and(|rule| !rule.is_empty()),
            "{} names the rule it applies",
            row["case"]
        );
    }
}

#[test]
fn the_encoder_reads_the_completion_task_back_from_its_tag() {
    for id in 0..DMA_COMPLETION_IDS {
        let record = 0xc0_10a0_8000;
        let task =
            transport::trampoline_dma_probe(id, record + 0x4000, record + 0x6000, record)
                .expect("task");
        assert_eq!(task.len(), transport::TRAMPOLINE_DMA_TASK_BYTES);
        let source = u64::from_le_bytes(
            task[FUSION_DESCRIPTOR_BASE + 16..FUSION_DESCRIPTOR_BASE + 24]
                .try_into()
                .expect("source"),
        );
        assert_eq!(source, record + 0x4000);
    }
    assert!(transport::trampoline_dma_probe(
        DMA_COMPLETION_IDS,
        0xc0_10a0_c000,
        0xc0_10a0_e000,
        0xc0_10a0_8000
    )
    .is_err());
}

#[test]
fn the_encoder_states_the_message_routing_rule() {
    for entry in 0..ENTRIES {
        for pe in 0..PES {
            assert_eq!(
                transport::send_returns_without_waiting(0, entry, pe)
                    .expect("send rule"),
                entry != 0
            );
        }
    }
    assert!(transport::cards_reach_each_other(0, 1));
    assert!(!transport::cards_reach_each_other(0, 0));
}

#[test]
fn the_encoder_derives_the_self_cluster_base_from_the_live_identity() {
    for npu_vid in 0..ENTRIES {
        for pe_id in 0..PES {
            assert_eq!(
                transport::self_cluster_pe_base(npu_vid, pe_id).expect("base"),
                entry_base(APERTURE_DATA, npu_vid, pe_id & 3)
            );
        }
    }
}

#[test]
fn the_shared_field_layout_reaches_the_tensor_dma_mirror() {
    // `tuc.h` fixes `shared_field_t` at 0xeb000, sizes it 0x15000 and pins
    // `msg_send` at offset 0x14f98. Laying the members out in order from the
    // 4096-byte `shared_area` reaches `is_any_valid` at offset 0x14ec8 and
    // `msg_send` at the pinned offset, so every address between them follows.
    assert_eq!(transport::SHARED_FIELDS, 0x0_eb000);
    assert_eq!(transport::SHARED_FIELDS_BYTES, 0x1_5000);
    assert_eq!(
        transport::SHARED_MSG_SEND - transport::SHARED_FIELDS,
        0x1_4f98
    );
    assert_eq!(
        transport::SHARED_IS_ANY_VALID - transport::SHARED_FIELDS,
        0x1_4ec8
    );
    assert_eq!(
        transport::SHARED_DMA_DESC_ARENA,
        transport::SHARED_FIELDS + transport::SHARED_AREA_BYTES
    );
    assert_eq!(
        transport::SHARED_DMA_DESC_ARENA + transport::SHARED_DMA_DESC_ARENA_BYTES,
        0x0_fc000,
        "the descriptor arena ends on the TUC_DMA_DESC_ARENA_END anchor"
    );
    assert_eq!(
        transport::SHARED_DMA_QUEUE_HEAD,
        transport::SHARED_DMA_COMPLETION_ID_USAGE + 8
    );
    assert_eq!(
        transport::SHARED_DMA_QUEUE_TAIL,
        transport::SHARED_DMA_QUEUE_HEAD + 8
    );
    assert_eq!(
        transport::SHARED_DMA_QUEUE + DMA_COMPLETION_IDS,
        transport::SHARED_IS_ANY_VALID,
        "the completion ring ends where the task half of the tail begins"
    );
}

#[test]
fn the_data_aperture_holds_a_dram_partition_above_its_windows() {
    for npus in 1..=ENTRIES {
        for entry in 0..ENTRIES {
            let role = transport::data_entry_role(entry, npus).expect("role");
            assert_eq!(
                role,
                if entry < npus {
                    EntryRole::Window
                } else {
                    EntryRole::Dram
                }
            );
        }
        if npus == ENTRIES {
            // Sixteen cards fill the aperture with windows, so the partition
            // formula names the entry one past the last and the image keeps
            // no DRAM aperture at all.
            let base = transport::base_raw_dram(0, npus).expect("dram base");
            assert_eq!(base, APERTURE_DATA + ENTRY * ENTRIES);
            continue;
        }
        for npu in 0..npus {
            let base = transport::base_raw_dram(npu, npus).expect("dram base");
            let entry = (base - APERTURE_DATA) / ENTRY;
            assert_eq!(
                entry,
                npus + npu * (ENTRIES - npus) / npus,
                "the partition keeps the header's multiply-then-divide order"
            );
            assert_eq!(
                transport::data_entry_role(entry, npus).expect("role"),
                EntryRole::Dram,
                "get_base_raw_dram names an entry above the windows"
            );
        }
        for entry in npus..ENTRIES {
            let card = transport::dram_entry_card(entry, npus).expect("card");
            let opens = transport::dram_entry_index(card, npus).expect("opens");
            assert!(opens <= entry, "a card opens at or below its entries");
            for later in card + 1..npus {
                assert!(
                    transport::dram_entry_index(later, npus).expect("later")
                        > entry,
                    "the entry belongs to the last card that opens at it"
                );
            }
            for pe in 0..PES {
                assert_eq!(
                    transport::dram_alias(entry, pe, transport::SHARED_AREA, npus)
                        .expect("alias"),
                    DRAM_BASE
                        + ENTRY * (entry - opens)
                        + ENTRY_PER_PE * pe
                        + transport::SHARED_AREA,
                    "the entries a card spans add to its own DRAM base"
                );
            }
        }
    }
    assert!(transport::data_entry_role(ENTRIES, 1).is_err());
    assert!(transport::dram_alias(0, 0, 0, 1).is_err());
    assert!(transport::dram_alias(1, PES, 0, 1).is_err());
    assert!(transport::dram_alias(1, 0, ENTRY_PER_PE, 1).is_err());
}

#[test]
fn every_dram_entry_alias_follows_its_partition_offset() {
    for entry in 1..ENTRIES {
        for pe in 0..PES {
            assert_eq!(
                transport::dram_alias(entry, pe, transport::SHARED_AREA, 1)
                    .expect("alias"),
                DRAM_BASE
                    + ENTRY * (entry - 1)
                    + ENTRY_PER_PE * pe
                    + transport::SHARED_AREA
            );
        }
    }
}

#[test]
fn the_window_task_carries_its_aperture_and_alias_descriptors() {
    let landing = 0xc0_10a0_8040;
    let record = 0xc0_10a0_8000;
    for entry in 0..ENTRIES {
        for pe in 0..PES {
            let source = entry_base(APERTURE_DATA, entry, pe) + transport::SHARED_AREA;
            let alias = transport::dram_alias(entry, pe, transport::SHARED_AREA, 1).ok();
            let task = transport::remote_window_probe(source, alias, 0xa5, landing, record)
                .expect("task");
            assert_eq!(task.len(), WINDOW_TASK_BYTES);
            let read = |at: usize| {
                u64::from_le_bytes(task[at..at + 8].try_into().expect("word"))
            };
            assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 16), source);
            assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 24), landing);
            assert_eq!(
                read(WINDOW_DESCRIPTOR_BASE + 0x100 + 16),
                alias.unwrap_or(source)
            );
            assert_eq!(read(WINDOW_DESCRIPTOR_BASE + 0x100 + 24), landing + 32);
        }
    }
}

#[test]
fn every_completion_identifier_joins_the_shared_mirror_before_it_waits() {
    let mut usage = 0;
    let mut tail = 0;
    for id in 0..DMA_COMPLETION_IDS {
        let push = transport::record_dma_push(usage, tail, id).expect("push");
        assert_eq!(push.usage, usage | (1 << id));
        assert_eq!(push.slot, transport::SHARED_DMA_QUEUE + id);
        assert_eq!(push.tail, tail + 1);
        usage = push.usage;
        tail = push.tail;
    }
    assert_eq!(usage, (1 << DMA_COMPLETION_IDS) - 1);
    assert_eq!(
        transport::record_dma_push(0, DMA_COMPLETION_IDS, 0)
            .expect("push")
            .slot,
        transport::SHARED_DMA_QUEUE,
        "the ring wraps at the completion identifier count"
    );
    assert!(transport::record_dma_push(0, 0, DMA_COMPLETION_IDS).is_err());
}

#[test]
fn a_receive_answers_only_for_a_peer_other_than_the_running_pe() {
    for npu_vid in 0..ENTRIES {
        for pe in 0..PES {
            let peer = transport::peer_id(npu_vid, pe).expect("peer");
            assert_eq!(
                transport::receive_waits_for_peer(peer, peer).expect("rule"),
                false,
                "a selector naming the running PE asks for a self wait"
            );
            assert!(transport::receive_waits_for_peer(peer, (peer + 1) % 128)
                .expect("rule"));
        }
    }
}
