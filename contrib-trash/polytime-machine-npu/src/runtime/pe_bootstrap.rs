//! Authored AArch64 PE event loop, resident task table and TUC completion
//! bridge.

use std::collections::BTreeMap;

use super::wire;
use crate::consts::runtime::pe_bootstrap::{
    BASE, BATCH_ACTIVE, BATCH_COPY, BATCH_COUNT, BATCH_ENTRIES, BATCH_HEADER,
    BATCH_NEXT, BATCH_RUN, CACHED_TASKS, COMMAND_CACHE, CONFIG, CQ, EVENTS,
    HBM_GIB, INPUT, PATCHED_RUNS, PATCHED_TASKS, PROGRAM_CACHE,
    PROGRAM_CACHE_EXTRA, PROGRAM_CACHE_LIMIT, SLICE_CONTROL, SLICES, STACK,
    STATE, TABLES, TASK_STACK, TASKS, TUC,
};
pub(crate) use crate::consts::runtime::pe_bootstrap::{
    BOOT_REPORT, HBM_WRITE_BACK_ALIAS, PROGRAM_CACHE_REGIONS, TUC_RING_REPORT,
};

/// Emit the host-independent image; each cluster lead receives its bound queue
/// ID.
pub(crate) fn emit_image() -> Result<Vec<u8>, String> {
    let mut a = Image::default();
    a.label("start");
    boot_stage(&mut a, 0x10);
    a.mov(0, BASE);
    a.mov(1, 0);
    a.addr(2, "image_end");
    a.label("relocate");
    a.cmp(1, 2);
    a.cond(2, "relocated_jump");
    a.ldr(3, 1, 0, 8);
    a.str(3, 0, 0, 8);
    a.addi(1, 1, 8);
    a.addi(0, 0, 8);
    a.b("relocate");
    a.label("relocated_jump");
    a.addr(0, "el3");
    a.mov(1, BASE);
    a.add(0, 0, 1);
    a.br(0);
    a.label("el3");
    boot_stage(&mut a, 1);
    a.bl("publish_controls");
    a.mov(0, 0x480);
    a.word(0xd51e_1100); // SCR_EL3
    a.mov(0, BASE + 0x800);
    a.word(0xd518_c000); // VBAR_EL1
    a.mov(0, 0x30_0000);
    a.word(0xd518_1040); // CPACR_EL1
    a.mov(0, 25_000_000);
    a.word(0xd51b_e000); // CNTFRQ_EL0
    a.mov(0, STACK);
    a.word(0xd51c_4100); // SP_EL1
    a.mov(0, 0x3c5);
    a.word(0xd51e_4000); // SPSR_EL3, EL1h
    a.addr(0, "main");
    a.word(0xd51e_4020); // ELR_EL3
    a.word(0xd69f_03e0); // ERET
    a.pad(CONFIG)?;
    a.bytes.extend_from_slice(&[0; 64]);
    a.pad(0x800)?;
    for vector in 0..16 {
        a.b(if vector == 2 || vector == 6 {
            "tuc_interrupt"
        } else {
            "exception"
        });
        a.pad(a.bytes.len() + 124)?;
    }

    a.label("main");
    boot_stage(&mut a, 2);
    // Relocation leaves the low SPM arena available for compiled task storage.
    a.mov(0, 0);
    a.mov(1, PROGRAM_CACHE);
    a.label("clear_task_spm");
    a.str(31, 0, 0, 8);
    a.addi(0, 0, 8);
    a.cmp(0, 1);
    a.cond(3, "clear_task_spm");
    a.dsb();
    build_tables(&mut a);
    a.mov(0, TABLES);
    a.word(0xd518_2000);
    a.word(0xd518_2020); // TTBR0/1
    a.mov(0, 0xff44);
    a.word(0xd518_a200); // MAIR_EL1
    a.mov(0, 0x2_b598_3518);
    a.word(0xd518_2040); // TCR_EL1, 40-bit VA
    a.dsb();
    a.word(0xd508_871f);
    a.isb(); // TLBI VMALLE1
    a.mov(0, 0x1005);
    a.word(0xd518_1000);
    a.isb();
    boot_stage(&mut a, 3);
    a.mov(8, TUC + 8);
    a.ldr(9, 8, 0, 4);
    a.cbz(9, "lead_pe");
    boot_stage(&mut a, 4);
    a.label("fused_sibling");
    a.word(0xd503_205f);
    a.b("fused_sibling");
    a.label("lead_pe");
    boot_stage(&mut a, 5);
    a.word(0xd51b_441f);
    a.word(0xd51b_443f); // FPCR/FPSR = 0
    a.mov(0, STACK);
    a.word(0x9100_001f); // SP
    a.mov(0, STATE);
    a.mov(1, PATCHED_TASKS + u64::from(wire::TASK_LIMIT) * 4);
    a.label("clear_state");
    a.cmp(0, 1);
    a.cond(2, "hardware");
    a.str(31, 0, 0, 8);
    a.addi(0, 0, 8);
    a.b("clear_state");
    a.label("hardware");
    a.mov(8, STATE);
    a.mov(9, PROGRAM_CACHE);
    a.str(9, 8, 0xd0, 8);
    a.mov(8, 0xfc800);
    a.str(31, 8, 0, 8);
    a.str(31, 8, 8, 8);
    // Compiled synchronization reads the complete counter in each SQ's final
    // word.
    a.mov(8, 0x40_03f8);
    a.mov(9, 64);
    a.label("clear_peer_rendezvous");
    a.str(31, 8, 0, 8);
    a.addi(8, 8, 1024);
    a.subi(9, 9, 1);
    a.cbnz(9, "clear_peer_rendezvous");
    a.dsb();
    // PEC source 4 carries the tensor-unit completion FIQ.
    a.mov(8, 0x80_0c38);
    a.mov(9, 0x10);
    a.str(9, 8, 0, 4);
    a.mov(8, 0x80_0c30);
    a.mov(9, 0xffff_ffef);
    a.str(9, 8, 0, 4);
    a.mov(8, 0x80_0c0c);
    a.mov(9, 15);
    a.str(9, 8, 0, 4);
    // Keep the tensor-unit clock enabled throughout the resident session.
    a.mov(8, 0x80_0c10);
    a.ldr(9, 8, 0, 4);
    a.mov(10, 0xffff_f800);
    a.and(9, 9, 10);
    a.mov(10, 0x607);
    a.or(10, 9, 10);
    a.str(10, 8, 0, 4);
    a.mov(11, TUC);
    a.mov(10, 1);
    a.str(10, 11, 0, 4);
    a.str(10, 11, 4, 4);
    a.str(31, 11, 4, 4);
    a.mov(10, 0x601);
    a.or(10, 9, 10);
    a.str(10, 8, 0, 4);
    a.mov(10, 1);
    a.or(9, 9, 10);
    a.str(9, 8, 0, 4);
    a.str(10, 11, 0x40, 4);
    a.dsb();
    a.mov(19, BASE + CONFIG as u64);
    a.ldr(0, 19, 12, 4); // queue = peer*8+PE
    a.mov(8, 0x80_0800);
    a.lsl(9, 0, 2);
    a.add(8, 8, 9);
    a.mov(10, STATE);
    a.str(8, 10, 0x80, 8);
    a.addi(8, 8, 0x100);
    a.str(8, 10, 0x88, 8);
    a.mov(8, 0x40_0000);
    a.lsl(9, 0, 10);
    a.add(8, 8, 9);
    a.str(8, 10, 0x90, 8);
    a.mov(8, CQ);
    a.str(8, 10, 0x98, 8);
    a.mov(8, 1);
    a.str(8, 10, 0xa0, 8); // PE DMA request ID
    a.bl("install_callbacks");
    boot_stage(&mut a, 6);
    a.label("event_loop");
    a.bl("tuc_events");
    a.bl("receive");
    a.cbz(0, "event_loop");
    a.copy(19, 0);
    a.copy(20, 1);
    a.lsr(8, 19, 56);
    a.cmpi(8, 0x80);
    a.cond(0, "peer_reply");
    a.mov(21, INPUT);
    a.ldr(8, 21, 0, 4);
    a.mov(9, u64::from(wire::MAGIC));
    a.cmp(8, 9);
    a.cond(1, "bad_frame");
    a.ldr(22, 21, 4, 2);
    a.ldr(23, 21, 8, 4);
    a.cmpi(22, u64::from(wire::RUN_BATCH));
    a.cond(0, "batch");
    a.cmpi(22, u64::from(wire::RUN_CACHED));
    a.cond(0, "cached_run");
    a.cmpi(22, u64::from(wire::RUN));
    a.cond(0, "remember_run");
    a.cmpi(22, u64::from(wire::RUN_COPIES));
    a.cond(1, "dispatch");
    a.label("remember_run");
    a.ldr(8, 21, 6, 2);
    a.cbz(8, "dispatch");
    a.subi(8, 8, 1);
    a.lsl(8, 8, 3);
    a.mov(9, COMMAND_CACHE);
    a.add(9, 9, 8);
    a.add(10, 9, 20);
    a.mov(11, INPUT);
    a.cmp(10, 11);
    a.cond(8, "bad_task");
    a.mov(11, STATE);
    a.str(10, 11, 0xe0, 8);
    a.mov(10, 0);
    a.label("remember_word");
    a.cmp(10, 20);
    a.cond(2, "dispatch");
    a.add(11, 21, 10);
    a.ldr(12, 11, 0, 8);
    a.add(11, 9, 10);
    a.str(12, 11, 0, 8);
    a.addi(10, 10, 8);
    a.b("remember_word");
    a.label("cached_run");
    a.cmpi(20, 24);
    a.cond(3, "bad_task");
    a.ldr(13, 21, 16, 4);
    a.cbz(13, "bad_task");
    // A batch entry enters with its slot in X13 and its task in X23.
    a.label("cached_slot");
    a.subi(8, 13, 1);
    a.lsl(8, 8, 3);
    a.mov(9, COMMAND_CACHE);
    a.add(9, 9, 8);
    a.mov(10, STATE);
    a.ldr(10, 10, 0xe0, 8);
    a.addi(11, 9, 16);
    a.cmp(11, 10);
    a.cond(8, "bad_task");
    a.ldr(11, 9, 6, 2);
    a.cmp(11, 13);
    a.cond(1, "bad_task");
    a.ldr(11, 9, 8, 4);
    a.cmp(11, 23);
    a.cond(1, "bad_task");
    a.ldr(20, 9, 12, 4);
    a.addi(20, 20, 16);
    a.cmpi(20, 1000);
    a.cond(8, "bad_task");
    a.add(11, 9, 20);
    a.cmp(11, 10);
    a.cond(8, "bad_task");
    a.mov(10, 0);
    a.label("cached_word");
    a.cmp(10, 20);
    a.cond(2, "cached_ready");
    a.add(11, 9, 10);
    a.ldr(12, 11, 0, 8);
    a.add(11, 21, 10);
    a.str(12, 11, 0, 8);
    a.addi(10, 10, 8);
    a.b("cached_word");
    a.label("cached_ready");
    a.ldr(22, 21, 4, 2);
    a.cmpi(22, u64::from(wire::RUN));
    a.cond(0, "dispatch");
    a.cmpi(22, u64::from(wire::RUN_COPIES));
    a.cond(1, "bad_task");
    a.label("dispatch");
    a.cmpi(22, u64::from(wire::INIT));
    a.cond(0, "init");
    a.cmpi(22, u64::from(wire::COPY));
    a.cond(0, "copy_hbm");
    a.cmpi(22, u64::from(wire::PLACE));
    a.cond(0, "place");
    a.cmpi(23, 0);
    a.cond(0, "bad_task");
    a.mov(8, u64::from(wire::TASK_LIMIT));
    a.cmp(23, 8);
    a.cond(2, "bad_task");
    a.mov(24, TASKS);
    a.lsl(8, 23, 4);
    a.add(24, 24, 8);
    a.cmpi(22, u64::from(wire::LOAD));
    a.cond(0, "load");
    a.cmpi(22, u64::from(wire::RUN));
    a.cond(0, "run");
    a.cmpi(22, u64::from(wire::RUN_COPIES));
    a.cond(0, "run");
    a.b("bad_task");
    a.label("init");
    a.cmpi(20, 48);
    a.cond(3, "bad_task");
    a.ldr(8, 21, 20, 4);
    a.mov(9, 0xfffe8);
    a.str(8, 9, 0, 8);
    a.ldr(8, 21, 24, 4);
    a.mov(9, 0xfffe0);
    a.str(8, 9, 0, 8);
    a.ldr(8, 21, 32, 8);
    a.mov(9, STATE);
    a.str(8, 9, 0xa8, 8);
    a.ldr(8, 21, 40, 8);
    a.lsr(8, 8, 32);
    a.str(8, 9, 0xd8, 8);
    a.mov(8, COMMAND_CACHE);
    a.str(8, 9, 0xe0, 8);
    a.mov(0, 0);
    a.b("reply");
    a.label("load");
    a.cmpi(20, 32);
    a.cond(3, "bad_task");
    a.ldr(8, 21, 16, 8);
    a.ldr(9, 21, 24, 4);
    a.ldr(10, 21, 28, 4);
    a.cbz(9, "bad_task");
    a.mov(11, 0x10_0000);
    a.cmp(9, 11);
    a.cond(8, "bad_task");
    a.cmp(10, 9);
    a.cond(2, "bad_task");
    a.str(8, 24, 0, 8);
    a.str(9, 24, 8, 4);
    a.str(10, 24, 12, 4);
    a.mov(8, CACHED_TASKS);
    a.lsl(9, 23, 2);
    a.add(8, 8, 9);
    a.str(31, 8, 0, 4);
    a.mov(8, PATCHED_TASKS);
    a.add(8, 8, 9);
    a.str(31, 8, 0, 4);
    a.mov(0, 0);
    a.b("reply");
    a.label("run");
    a.cmpi(20, 24);
    a.cond(3, "bad_task");
    a.ldr(8, 21, 16, 4);
    a.cmpi(8, 122);
    a.cond(8, "bad_task");
    a.lsl(9, 8, 3);
    a.addi(9, 9, 24);
    a.cmp(9, 20);
    a.cond(8, "bad_task");
    a.cmpi(22, u64::from(wire::RUN_COPIES));
    a.cond(1, "run_program");
    a.add(27, 21, 9);
    a.add(18, 21, 20);
    a.ldr(8, 21, 20, 4);
    a.lsl(10, 8, 4);
    a.lsl(8, 8, 3);
    a.add(8, 8, 10);
    a.add(8, 8, 9);
    a.cmp(8, 20);
    a.cond(1, "bad_task");
    a.label("run_copy_record");
    a.cmp(27, 18);
    a.cond(2, "run_program");
    a.ldr(25, 27, 0, 8);
    a.ldr(26, 27, 8, 8);
    a.ldr(28, 27, 16, 8);
    a.label("run_copy_chunk");
    a.cbz(28, "run_copy_next");
    a.mov(16, 8 * 1024 * 1024);
    a.cmp(28, 16);
    a.cond(2, "run_copy_submit");
    a.copy(16, 28);
    a.label("run_copy_submit");
    a.copy(0, 26);
    a.copy(1, 25);
    a.copy(2, 16);
    a.bl("copy_program");
    a.cbnz(0, "reply");
    a.add(25, 25, 16);
    a.add(26, 26, 16);
    a.sub(28, 28, 16);
    a.b("run_copy_chunk");
    a.label("run_copy_next");
    a.addi(27, 27, 24);
    a.b("run_copy_record");
    a.label("run_program");
    a.ldr(1, 24, 0, 8);
    a.ldr(2, 24, 8, 4);
    a.cbz(2, "bad_task");
    a.word(0xd53b_e039); // CNTPCT_EL0 into X25
    a.mov(28, 0);
    a.mov(8, STATE);
    a.ldr(9, 8, 0xd8, 8);
    a.cbz(9, "program_copy");
    a.mov(27, CACHED_TASKS);
    a.lsl(9, 23, 2);
    a.add(27, 27, 9);
    a.ldr(28, 27, 0, 4);
    a.cbnz(28, "program_ready");
    a.ldr(28, 8, 0xd0, 8);
    a.addi(11, 2, 4095);
    a.mov(10, !4095u64);
    a.and(11, 11, 10);
    a.add(9, 28, 11);
    a.mov(10, BASE);
    a.cmp(28, 10);
    a.cond(2, "program_extra_bound");
    a.cmp(9, 10);
    a.cond(9, "program_cache_slot");
    a.mov(28, PROGRAM_CACHE_EXTRA);
    a.add(9, 28, 11);
    a.label("program_extra_bound");
    a.mov(10, PROGRAM_CACHE_LIMIT);
    a.cmp(9, 10);
    a.cond(8, "program_stream");
    a.label("program_cache_slot");
    a.str(9, 8, 0xd0, 8);
    a.b("program_copy");
    a.label("program_stream");
    a.mov(28, 0);
    a.label("program_copy");
    a.copy(0, 28);
    a.copy(8, 28);
    a.add(9, 28, 2);
    a.dsb();
    a.label("program_invalidate");
    a.word(0xd508_7628); // DC IVAC, X8
    a.addi(8, 8, 64);
    a.cmp(8, 9);
    a.cond(3, "program_invalidate");
    a.dsb();
    a.bl("copy_program");
    a.cbnz(0, "reply");
    a.cbz(28, "program_publish");
    a.str(28, 27, 0, 4);
    a.label("program_publish");
    // Scalar image tails reach the instruction and tensor engines through SPM.
    a.copy(8, 28);
    a.ldr(9, 24, 8, 4);
    a.add(9, 8, 9);
    // Clean and invalidate: the scalar tail reaches memory, and no line a
    // speculative fill took during the DMA copy outlives the copy.
    a.label("program_clean");
    a.word(0xd50b_7e28); // DC CIVAC, X8
    a.addi(8, 8, 64);
    a.cmp(8, 9);
    a.cond(3, "program_clean");
    a.dsb();
    a.word(0xd508_751f);
    a.isb(); // IC IALLU after a fresh copy
    a.label("program_ready");
    a.word(0xd53b_e03a);
    a.sub(25, 26, 25);
    a.mov(8, STATE);
    a.str(25, 8, 0xc0, 8);
    a.bl("install_callbacks");
    a.addi(0, 21, 24);
    a.ldr(1, 24, 12, 4);
    a.add(16, 1, 28);
    a.ldr(1, 21, 16, 4);
    a.mov(2, 0);
    // Two argument words [ARGV_MARKER, count]: the words the frame's copies
    // wrote at ARGV_AREA.
    a.cmpi(1, 2);
    a.cond(1, "argv_ready");
    a.ldr(8, 0, 0, 8);
    a.mov(9, wire::ARGV_MARKER);
    a.cmp(8, 9);
    a.cond(1, "argv_ready");
    a.ldr(1, 0, 8, 8);
    a.mov(0, wire::ARGV_AREA);
    a.label("argv_ready");
    a.word(0xd53b_e039);
    a.bl("enter_task");
    a.word(0xd53b_e03a);
    a.sub(25, 26, 25);
    a.mov(8, STATE);
    a.str(25, 8, 0xc8, 8);
    // A streamed program's bytes after one of its first PATCHED_RUNS runs
    // that answer zero go back to its HBM image: the relocation groups of
    // its next stream hold their bases already and keep their fields.
    a.cbnz(28, "patched_kept");
    a.cbnz(0, "patched_kept");
    a.mov(8, PATCHED_TASKS);
    a.lsl(9, 23, 2);
    a.add(27, 8, 9);
    a.ldr(9, 27, 0, 4);
    a.cmpi(9, PATCHED_RUNS);
    a.cond(2, "patched_kept");
    a.addi(9, 9, 1);
    a.str(9, 27, 0, 4);
    a.ldr(2, 24, 8, 4);
    a.mov(8, 0);
    // The copy reads PE memory beneath the caches: every line of the
    // program reaches it first.
    a.label("patched_clean");
    a.word(0xd50b_7a28); // DC CVAC, X8
    a.addi(8, 8, 64);
    a.cmp(8, 2);
    a.cond(3, "patched_clean");
    a.dsb();
    a.ldr(0, 24, 0, 8);
    a.mov(1, 0);
    a.bl("copy_program");
    a.mov(0, 0);
    a.label("patched_kept");
    a.b("reply");
    a.label("copy_hbm");
    a.cmpi(20, 40);
    a.cond(3, "bad_task");
    a.addi(24, 21, 16);
    a.add(18, 21, 20);
    a.label("copy_hbm_record");
    a.addi(8, 24, 24);
    a.cmp(8, 18);
    a.cond(8, "bad_task");
    a.ldr(25, 24, 0, 8);
    a.ldr(26, 24, 8, 8);
    a.ldr(27, 24, 16, 8);
    a.label("copy_hbm_next");
    a.cbz(27, "copy_hbm_done");
    a.mov(28, 8 * 1024 * 1024);
    a.cmp(27, 28);
    a.cond(2, "copy_hbm_chunk");
    a.copy(28, 27);
    a.label("copy_hbm_chunk");
    a.copy(0, 26);
    a.copy(1, 25);
    a.copy(2, 28);
    a.bl("copy_program");
    a.cbnz(0, "reply");
    a.add(25, 25, 28);
    a.add(26, 26, 28);
    a.sub(27, 27, 28);
    a.b("copy_hbm_next");
    a.label("copy_hbm_done");
    a.addi(24, 24, 24);
    a.cmp(24, 18);
    a.cond(3, "copy_hbm_record");
    a.mov(0, 0);
    a.b("reply");
    // PLACE: u32 count, u32 zero, then count u64 (task | cache address << 32).
    // Pass one drops every listed task whose address changes, so no cached
    // entry names bytes pass two overwrites; pass two copies each program
    // whose task names no address yet.
    a.label("place");
    a.cmpi(20, 24);
    a.cond(3, "bad_task");
    a.ldr(25, 21, 16, 4);
    a.cbz(25, "bad_task");
    a.cmpi(25, wire::BATCH_LIMIT as u64);
    a.cond(8, "bad_task");
    a.lsl(9, 25, 3);
    a.addi(9, 9, 24);
    a.cmp(9, 20);
    a.cond(8, "bad_task");
    a.mov(24, 0);
    a.label("place_clear");
    a.cmp(24, 25);
    a.cond(2, "place_copy_start");
    a.lsl(9, 24, 3);
    a.add(9, 21, 9);
    a.ldr(26, 9, 24, 8);
    a.addi(24, 24, 1);
    a.mov(10, 0xffff_ffff);
    a.and(10, 26, 10);
    a.lsr(28, 26, 32);
    a.cbz(10, "bad_task");
    a.mov(11, u64::from(wire::TASK_LIMIT));
    a.cmp(10, 11);
    a.cond(2, "bad_task");
    a.mov(27, CACHED_TASKS);
    a.lsl(11, 10, 2);
    a.add(27, 27, 11);
    a.ldr(11, 27, 0, 4);
    a.cmp(11, 28);
    a.cond(0, "place_clear");
    a.str(31, 27, 0, 4);
    a.b("place_clear");
    a.label("place_copy_start");
    // The host owns placement from here on: a first run takes no slot.
    a.mov(8, STATE);
    a.mov(9, PROGRAM_CACHE_LIMIT);
    a.str(9, 8, 0xd0, 8);
    a.mov(24, 0);
    a.label("place_copy");
    a.cmp(24, 25);
    a.cond(2, "place_done");
    a.lsl(9, 24, 3);
    a.add(9, 21, 9);
    a.ldr(26, 9, 24, 8);
    a.addi(24, 24, 1);
    a.lsr(28, 26, 32);
    a.cbz(28, "place_copy");
    a.mov(10, 0xffff_ffff);
    a.and(10, 26, 10);
    a.mov(27, CACHED_TASKS);
    a.lsl(11, 10, 2);
    a.add(27, 27, 11);
    a.ldr(11, 27, 0, 4);
    a.cbnz(11, "place_copy");
    a.mov(12, TASKS);
    a.lsl(11, 10, 4);
    a.add(12, 12, 11);
    a.ldr(1, 12, 0, 8);
    a.ldr(2, 12, 8, 4);
    a.cbz(2, "bad_task");
    // The program lies inside one cache region from a page boundary.
    a.mov(9, 4095);
    a.and(9, 28, 9);
    a.cbnz(9, "bad_task");
    a.add(9, 28, 2);
    a.mov(10, PROGRAM_CACHE);
    a.cmp(28, 10);
    a.cond(3, "bad_task");
    a.mov(10, BASE);
    a.cmp(28, 10);
    a.cond(2, "place_extra");
    a.cmp(9, 10);
    a.cond(8, "bad_task");
    a.b("place_fits");
    a.label("place_extra");
    a.mov(10, PROGRAM_CACHE_EXTRA);
    a.cmp(28, 10);
    a.cond(3, "bad_task");
    a.mov(10, PROGRAM_CACHE_LIMIT);
    a.cmp(9, 10);
    a.cond(8, "bad_task");
    a.label("place_fits");
    a.copy(0, 28);
    a.copy(8, 28);
    a.dsb();
    a.label("place_invalidate");
    a.word(0xd508_7628); // DC IVAC, X8
    a.addi(8, 8, 64);
    a.cmp(8, 9);
    a.cond(3, "place_invalidate");
    a.dsb();
    a.bl("copy_program");
    a.cbnz(0, "reply");
    a.mov(10, 0xffff_ffff);
    a.and(10, 26, 10);
    a.mov(12, TASKS);
    a.lsl(11, 10, 4);
    a.add(12, 12, 11);
    a.ldr(9, 12, 8, 4);
    a.add(9, 28, 9);
    a.copy(8, 28);
    a.label("place_clean");
    a.word(0xd50b_7e28); // DC CIVAC, X8
    a.addi(8, 8, 64);
    a.cmp(8, 9);
    a.cond(3, "place_clean");
    a.dsb();
    a.str(28, 27, 0, 4);
    a.b("place_copy");
    a.label("place_done");
    a.word(0xd508_751f);
    a.isb(); // IC IALLU after fresh copies
    a.mov(0, 0);
    a.b("reply");
    a.label("bad_frame");
    a.ldr(22, 21, 4, 2);
    a.ldr(23, 21, 8, 4);
    a.label("bad_task");
    a.mov(0, (-22i64) as u64);
    a.label("reply");
    // Inside a batch, a finished task adds its ticks and the next entry
    // runs; a failure ends the batch with its status.
    a.mov(9, STATE);
    a.ldr(10, 9, BATCH_ACTIVE, 8);
    a.cbz(10, "reply_plain");
    a.ldr(11, 9, 0xc0, 8);
    a.ldr(12, 9, BATCH_COPY, 8);
    a.add(12, 12, 11);
    a.str(12, 9, BATCH_COPY, 8);
    a.ldr(11, 9, 0xc8, 8);
    a.ldr(12, 9, BATCH_RUN, 8);
    a.add(12, 12, 11);
    a.str(12, 9, BATCH_RUN, 8);
    a.cbnz(0, "batch_failed");
    a.bl("tuc_events");
    a.b("batch_next");
    a.label("batch_failed");
    a.str(31, 9, BATCH_ACTIVE, 8);
    a.ldr(19, 9, BATCH_HEADER, 8);
    a.mov(22, u64::from(wire::RUN_BATCH));
    a.mov(23, 0);
    a.label("reply_plain");
    // A failed command leaves the tensor-unit queue words in the boot report.
    a.cbz(0, "reply_frame");
    a.mov(8, TUC);
    a.mov(10, BOOT_REPORT);
    for (from, into) in [(0x20u32, 32u32), (0x28, 40), (0, 48), (8, 56)] {
        a.ldr(9, 8, from, 8);
        a.str(9, 10, into, 8);
    }
    // The command and operand cells follow at TUC_RING_REPORT.
    a.addi(8, 8, 0x100);
    a.mov(10, TUC_RING_REPORT);
    a.mov(11, 0x300);
    a.label("report_ring");
    a.ldr(9, 8, 0, 8);
    a.str(9, 10, 0, 8);
    a.addi(8, 8, 8);
    a.addi(10, 10, 8);
    a.subi(11, 11, 8);
    a.cbnz(11, "report_ring");
    // Then the TUC event ring indices and the PEC interrupt words.
    for (from, into) in [
        (TUC + 0x50, 0x300u32),
        (TUC + 0x58, 0x308),
        (0x80_0c30, 0x310),
        (0x80_0c34, 0x318),
        (0x80_0c38, 0x320),
        (0x80_0c10, 0x328),
    ] {
        a.mov(8, from);
        a.ldr(9, 8, 0, 4);
        a.mov(10, TUC_RING_REPORT);
        a.str(9, 10, into, 8);
    }
    a.dsb();
    a.label("reply_frame");
    a.mov(1, INPUT + 0x800);
    a.mov(8, u64::from(wire::MAGIC));
    a.str(8, 1, 0, 4);
    a.str(22, 1, 4, 2);
    a.str(31, 1, 6, 2);
    a.str(23, 1, 8, 4);
    a.str(0, 1, 12, 4);
    a.mov(8, 0xff00_ffff_ffff_ffff);
    a.and(0, 19, 8);
    a.mov(8, 2u64 << 48);
    a.or(0, 0, 8);
    a.mov(2, 2);
    a.cmpi(22, u64::from(wire::RUN));
    a.cond(0, "reply_timing");
    a.cmpi(22, u64::from(wire::RUN_BATCH));
    a.cond(0, "reply_timing");
    a.cmpi(22, u64::from(wire::RUN_COPIES));
    a.cond(1, "reply_publish");
    a.label("reply_timing");
    a.mov(8, STATE);
    a.ldr(9, 8, 0xc0, 8);
    a.str(9, 1, 16, 8);
    a.ldr(9, 8, 0xc8, 8);
    a.str(9, 1, 24, 8);
    a.mov(8, 2u64 << 48);
    a.add(0, 0, 8);
    a.mov(2, 4);
    a.label("reply_publish");
    a.bl("publish");
    a.b("event_loop");
    a.label("peer_reply");
    a.mov(8, 255);
    a.and(8, 19, 8);
    a.mov(9, STATE + 0x1000);
    a.lsl(8, 8, 3);
    a.add(9, 9, 8);
    a.mov(8, INPUT);
    a.ldr(8, 8, 0, 8);
    a.str(8, 9, 0, 8);
    a.b("event_loop");

    // RUN_BATCH: u32 count, u32 zero, then count u64 (task | slot << 32).
    // Every entry runs its remembered frame as RUN_CACHED would; the batch
    // answers once with the summed ticks.
    a.label("batch");
    a.cmpi(20, 24);
    a.cond(3, "bad_task");
    a.ldr(8, 21, 16, 4);
    a.cbz(8, "bad_task");
    a.cmpi(8, wire::BATCH_LIMIT as u64);
    a.cond(8, "bad_task");
    a.lsl(9, 8, 3);
    a.addi(9, 9, 24);
    a.cmp(9, 20);
    a.cond(8, "bad_task");
    a.mov(10, 0);
    a.mov(11, BATCH_ENTRIES);
    a.label("batch_copy");
    a.cmp(10, 8);
    a.cond(2, "batch_start");
    a.lsl(12, 10, 3);
    a.add(13, 21, 12);
    a.ldr(14, 13, 24, 8);
    a.add(13, 11, 12);
    a.str(14, 13, 0, 8);
    a.addi(10, 10, 1);
    a.b("batch_copy");
    a.label("batch_start");
    a.mov(9, STATE);
    a.str(8, 9, BATCH_COUNT, 8);
    a.str(31, 9, BATCH_NEXT, 8);
    a.str(31, 9, BATCH_COPY, 8);
    a.str(31, 9, BATCH_RUN, 8);
    a.str(19, 9, BATCH_HEADER, 8);
    a.mov(10, 1);
    a.str(10, 9, BATCH_ACTIVE, 8);
    a.label("batch_next");
    a.mov(9, STATE);
    a.ldr(10, 9, BATCH_NEXT, 8);
    a.ldr(8, 9, BATCH_COUNT, 8);
    a.cmp(10, 8);
    a.cond(2, "batch_done");
    a.lsl(11, 10, 3);
    a.mov(12, BATCH_ENTRIES);
    a.add(12, 12, 11);
    a.ldr(13, 12, 0, 8);
    a.addi(10, 10, 1);
    a.str(10, 9, BATCH_NEXT, 8);
    a.mov(14, 0xffff_ffff);
    a.and(23, 13, 14);
    a.lsr(13, 13, 32);
    a.mov(14, 0xffff);
    a.and(13, 13, 14);
    a.mov(21, INPUT);
    a.cbz(13, "bad_task");
    a.b("cached_slot");
    a.label("batch_done");
    a.str(31, 9, BATCH_ACTIVE, 8);
    a.ldr(10, 9, BATCH_COPY, 8);
    a.str(10, 9, 0xc0, 8);
    a.ldr(10, 9, BATCH_RUN, 8);
    a.str(10, 9, 0xc8, 8);
    a.ldr(19, 9, BATCH_HEADER, 8);
    a.mov(22, u64::from(wire::RUN_BATCH));
    a.mov(23, 0);
    a.mov(0, 0);
    a.b("reply");

    // The PE DMA queue accepts a local descriptor and reports a modulo32 tail.
    a.label("copy_program");
    a.mov(8, 255);
    a.and(3, 2, 8);
    a.sub(4, 2, 3);
    a.cbz(4, "copy_tail");
    a.mov(8, STATE + 0x200);
    a.mov(9, 0);
    a.mov(10, 256);
    a.label("copy_descriptor_clear");
    a.add(11, 8, 9);
    a.str(31, 11, 0, 8);
    a.addi(9, 9, 8);
    a.cmp(9, 10);
    a.cond(3, "copy_descriptor_clear");
    a.str(1, 8, 0x10, 8);
    a.str(0, 8, 0x18, 8);
    a.mov(9, 0x0001_0001_0001_0001);
    for offset in [0x20, 0x28, 0x50, 0x58] {
        a.str(9, 8, offset, 8);
    }
    a.lsr(9, 4, 8);
    a.str(9, 8, 0x20, 2);
    a.str(9, 8, 0x50, 2);
    a.mov(9, 256);
    a.str(9, 8, 0x30, 4);
    a.str(9, 8, 0x60, 4);
    a.mov(10, 0x00c0_0000);
    a.ldr(11, 10, 0x48, 4);
    a.addi(12, 11, 1);
    a.mov(13, 31);
    a.and(12, 12, 13);
    a.lsl(11, 11, 3);
    a.add(11, 10, 11);
    a.dsb();
    a.str(8, 11, 0x100, 8);
    a.str(12, 10, 0x48, 4);
    a.word(0xd53b_e02e); // CNTPCT_EL0 into X14
    a.mov(15, 25_000_000);
    a.add(14, 14, 15);
    a.label("copy_dma_wait");
    a.ldr(11, 10, 0x58, 4);
    a.cmp(11, 12);
    a.cond(0, "copy_dma_done");
    a.word(0xd53b_e02f);
    a.cmp(15, 14);
    a.cond(3, "copy_dma_wait");
    a.mov(0, (-110i64) as u64);
    a.ret();
    a.label("copy_dma_done");
    a.dsb();
    a.str(12, 10, 0x50, 4);
    a.add(0, 0, 4);
    a.add(1, 1, 4);
    a.copy(2, 3);
    a.label("copy_tail");
    // HBM uses Device memory attributes; each scalar access follows its width.
    a.or(8, 0, 1);
    a.mov(9, 7);
    a.and(8, 8, 9);
    a.cbnz(8, "copy_tail_bytes");
    a.cmpi(2, 8);
    a.cond(3, "copy_tail_bytes");
    a.ldr(8, 1, 0, 8);
    a.str(8, 0, 0, 8);
    a.addi(0, 0, 8);
    a.addi(1, 1, 8);
    a.subi(2, 2, 8);
    a.b("copy_tail");
    a.label("copy_tail_bytes");
    a.cbz(2, "copy_done");
    a.label("copy_loop");
    a.ldr(8, 1, 0, 1);
    a.str(8, 0, 0, 1);
    a.addi(0, 0, 1);
    a.addi(1, 1, 1);
    a.subi(2, 2, 1);
    a.cbnz(2, "copy_loop");
    a.label("copy_done");
    a.mov(0, 0);
    a.ret();

    // One SQ request is retained in INPUT until its corresponding CQ reply.
    a.label("receive");
    a.mov(8, STATE);
    a.ldr(9, 8, 0x80, 8);
    a.ldr(10, 8, 0x88, 8);
    a.ldr(11, 9, 0, 4);
    a.ldr(12, 10, 0, 4);
    a.cmp(11, 12);
    a.cond(0, "empty_sq");
    a.ldr(13, 8, 0x90, 8);
    a.lsl(14, 12, 3);
    a.add(14, 13, 14);
    a.ldr(0, 14, 0, 8);
    a.lsr(1, 0, 48);
    a.mov(15, 255);
    a.and(1, 1, 15);
    a.sub(14, 11, 12);
    a.cmp(11, 12);
    a.cond(2, "sq_available");
    a.addi(14, 14, 127);
    a.label("sq_available");
    a.addi(15, 1, 1);
    a.cmp(14, 15);
    a.cond(3, "empty_sq");
    a.cmpi(1, 125);
    a.cond(8, "empty_sq");
    a.mov(16, INPUT);
    a.copy(17, 1);
    a.label("sq_copy");
    a.cbz(17, "sq_publish_head");
    a.addi(12, 12, 1);
    a.cmpi(12, 127);
    a.cond(3, "sq_word");
    a.mov(12, 0);
    a.label("sq_word");
    a.lsl(14, 12, 3);
    a.add(14, 13, 14);
    a.ldr(15, 14, 0, 8);
    a.str(15, 16, 0, 8);
    a.addi(16, 16, 8);
    a.subi(17, 17, 1);
    a.b("sq_copy");
    a.label("sq_publish_head");
    a.addi(12, 12, 1);
    a.cmpi(12, 127);
    a.cond(3, "sq_head");
    a.mov(12, 0);
    a.label("sq_head");
    a.dsb();
    a.str(12, 10, 0, 4);
    a.lsl(1, 1, 3);
    a.ret();
    a.label("empty_sq");
    a.mov(0, 0);
    a.mov(1, 0);
    a.ret();

    // CQ backing is the registered host IOVA's PE outbound window.
    a.label("publish");
    a.mov(8, CQ);
    a.label("cq_space");
    a.ldr(9, 8, 0, 4);
    a.ldr(10, 8, 4, 4);
    a.sub(11, 10, 9);
    a.subi(11, 11, 1);
    a.cmp(10, 9);
    a.cond(8, "cq_free");
    a.addi(11, 11, 255);
    a.label("cq_free");
    a.addi(12, 2, 1);
    a.cmp(11, 12);
    a.cond(3, "cq_space");
    a.addi(13, 8, 8);
    a.lsl(14, 9, 3);
    a.add(14, 13, 14);
    a.str(0, 14, 0, 8);
    a.label("cq_copy");
    a.addi(9, 9, 1);
    a.cmpi(9, 255);
    a.cond(3, "cq_slot");
    a.mov(9, 0);
    a.label("cq_slot");
    a.cbz(2, "cq_tail");
    a.ldr(15, 1, 0, 8);
    a.lsl(14, 9, 3);
    a.add(14, 13, 14);
    a.str(15, 14, 0, 8);
    a.addi(1, 1, 8);
    a.subi(2, 2, 1);
    a.b("cq_copy");
    a.label("cq_tail");
    a.dsb();
    a.str(9, 8, 0, 4);
    a.dsb();
    a.ret();

    a.label("install_callbacks");
    a.mov(8, 0xfff88);
    a.addr(9, "clock_ready");
    a.str(9, 8, 0, 8);
    a.addr(9, "peer_dma");
    a.str(9, 8, 8, 8);
    a.addr(9, "profile_event");
    a.str(9, 8, 0x10, 8);
    a.addr(9, "task_panic");
    a.str(9, 8, 0x30, 8);
    a.addr(9, "yield_task");
    a.str(9, 8, 0x38, 8);
    a.str(31, 8, 0x18, 8);
    a.addr(9, "profile_begin");
    a.str(9, 8, 0x40, 8);
    a.addr(9, "profile_event");
    a.str(9, 8, 0x48, 8);
    a.str(31, 8, 0x70, 8);
    a.mov(9, BASE + CONFIG as u64);
    a.ldr(10, 9, 0, 4);
    a.str(10, 8, 0x50, 8);
    a.ldr(10, 9, 4, 4);
    a.str(10, 8, 0x60, 8);
    a.ldr(10, 9, 16, 4);
    a.str(10, 8, 0x58, 8);
    a.mov(8, 0xfff80);
    a.ldr(10, 9, 20, 4);
    a.str(10, 8, 0, 8);
    a.ret();
    a.label("clock_ready");
    a.dsb();
    a.ret();
    a.label("profile_begin");
    a.mov(9, TUC + 0x90);
    a.ldr(9, 9, 0, 8);
    a.pair(false, 0, 1, 8, 0);
    a.str(9, 8, 16, 8);
    a.ret();
    a.label("profile_event");
    a.ret(); // Profile level zero retains the tuple boundary.
    a.label("task_panic");
    a.mov(0, (-5i64) as u64);
    a.b("task_exit");

    // Task exit restores the runtime's stack and AAPCS callee state.
    a.label("enter_task");
    a.subi(31, 31, 112);
    for pair in 0..6 {
        a.pair(
            false,
            19 + pair * 2,
            20 + pair * 2,
            31,
            u32::from(pair) * 16,
        );
    }
    a.mov(8, STATE);
    a.word(0x9100_03e9);
    a.str(9, 8, 0, 8);
    a.mov(9, 1);
    a.str(9, 8, 8, 8);
    a.word(0xd51b_441f);
    a.word(0xd51b_443f);
    a.mov(8, TASK_STACK);
    a.word(0x9100_011f);
    // The task runs with DAIF.F set: every task polls the TUC head for its
    // completions and yields through the firmware cell.
    a.blr(16);
    a.b("task_exit");
    a.label("yield_task");
    a.cmpi(0, 0x200);
    a.cond(0, "yield_tuc");
    a.lsr(8, 0, 8);
    a.cmpi(8, 3);
    a.cond(0, "yield_peer");
    a.b("task_exit");
    a.label("yield_tuc");
    a.subi(31, 31, 32);
    a.pair(false, 19, 20, 31, 0);
    a.pair(false, 29, 30, 31, 16);
    a.bl("tuc_events");
    a.pair(true, 29, 30, 31, 16);
    a.pair(true, 19, 20, 31, 0);
    a.addi(31, 31, 32);
    a.ret();
    a.label("task_exit");
    a.word(0xd503_41df); // DAIFSet F
    a.mov(8, STATE);
    a.ldr(9, 8, 0, 8);
    a.str(31, 8, 8, 8);
    a.word(0x9100_013f);
    for pair in 0..6 {
        a.pair(true, 19 + pair * 2, 20 + pair * 2, 31, u32::from(pair) * 16);
    }
    a.addi(31, 31, 112);
    a.ret();

    // The TUC task interrupt counters occupy a sixteen-entry circular stream.
    a.label("tuc_events");
    a.subi(31, 31, 48);
    a.pair(false, 19, 20, 31, 0);
    a.pair(false, 21, 22, 31, 16);
    a.pair(false, 29, 30, 31, 32);
    a.word(0xd53b_4236);
    a.word(0xd503_41df); // Saved DAIF, completion owner
    a.mov(19, EVENTS);
    a.label("tuc_event");
    a.ldr(8, 19, 0, 4);
    a.ldr(20, 19, 8, 4);
    a.cmp(20, 8);
    a.cond(0, "tuc_event_done");
    a.sub(21, 20, 8);
    a.mov(8, 15);
    a.and(21, 21, 8);
    a.label("tuc_hook");
    a.cbz(21, "tuc_event_ack");
    a.mov(8, 0xffff8);
    a.ldr(8, 8, 0, 8);
    a.cbz(8, "tuc_hook_next");
    a.mov(0, 0);
    a.blr(8);
    a.label("tuc_hook_next");
    a.subi(21, 21, 1);
    a.b("tuc_hook");
    a.label("tuc_event_ack");
    a.dsb();
    a.str(20, 19, 0, 4);
    a.b("tuc_event");
    a.label("tuc_event_done");
    a.word(0xd51b_4236); // Restore DAIF
    a.pair(true, 29, 30, 31, 32);
    a.pair(true, 21, 22, 31, 16);
    a.pair(true, 19, 20, 31, 0);
    a.addi(31, 31, 48);
    a.ret();

    // A running task waits for a completion in place, with the host loop
    // left to run.
    a.label("tuc_interrupt");
    a.subi(31, 31, 800);
    for pair in 0..16 {
        a.pair(false, pair * 2, pair * 2 + 1, 31, u32::from(pair) * 16);
    }
    for (opcode, offset) in [
        (0xd538_4020, 256),
        (0xd538_4000, 264),
        (0xd53b_4400, 272),
        (0xd53b_4420, 280),
    ] {
        a.word(opcode);
        a.str(0, 31, offset, 8);
    }
    for pair in 0u8..16 {
        let offset = 288 + u32::from(pair) * 32;
        a.word(
            0xad00_0000
                | ((offset / 16) << 15)
                | (u32::from(pair * 2 + 1) << 10)
                | (31 << 5)
                | u32::from(pair * 2),
        );
    }
    a.bl("tuc_events");
    for pair in 0u8..16 {
        let offset = 288 + u32::from(pair) * 32;
        a.word(
            0xad40_0000
                | ((offset / 16) << 15)
                | (u32::from(pair * 2 + 1) << 10)
                | (31 << 5)
                | u32::from(pair * 2),
        );
    }
    for (opcode, offset) in [
        (0xd518_4020, 256),
        (0xd518_4000, 264),
        (0xd51b_4400, 272),
        (0xd51b_4420, 280),
    ] {
        a.ldr(0, 31, offset, 8);
        a.word(opcode);
    }
    for pair in 0..16 {
        a.pair(true, pair * 2, pair * 2 + 1, 31, u32::from(pair) * 16);
    }
    a.addi(31, 31, 800);
    a.word(0xd69f_03e0);

    // PE-originated PCIe transfer uses the own kernel's opcode 0x80 inbox.
    a.label("peer_dma");
    a.subi(31, 31, 64);
    a.pair(false, 19, 20, 31, 0);
    a.pair(false, 29, 30, 31, 16);
    a.pair(false, 0, 1, 31, 32);
    a.str(2, 31, 48, 8);
    a.mov(8, STATE);
    a.ldr(19, 8, 0xa0, 8);
    a.addi(9, 19, 1);
    a.cmpi(9, 255);
    a.cond(3, "peer_id");
    a.mov(9, 1);
    a.label("peer_id");
    a.str(9, 8, 0xa0, 8);
    a.mov(9, STATE + 0x1000);
    a.lsl(10, 19, 3);
    a.add(9, 9, 10);
    a.mov(10, 0x7fff_ffff_ffff_ffff);
    a.str(10, 9, 0, 8);
    a.mov(0, 0x8003_0000_0000_0000);
    a.or(0, 0, 19);
    a.addi(1, 31, 32);
    a.mov(2, 3);
    a.bl("publish");
    a.copy(0, 19);
    a.pair(true, 29, 30, 31, 16);
    a.pair(true, 19, 20, 31, 0);
    a.addi(31, 31, 64);
    a.ret();
    a.label("yield_peer");
    a.subi(31, 31, 48);
    a.pair(false, 19, 20, 31, 0);
    a.pair(false, 29, 30, 31, 16);
    a.mov(8, 255);
    a.and(19, 0, 8);
    a.mov(20, STATE + 0x1000);
    a.lsl(8, 19, 3);
    a.add(20, 20, 8);
    a.label("peer_wait");
    a.ldr(0, 20, 0, 8);
    a.mov(8, 0x7fff_ffff_ffff_ffff);
    a.cmp(0, 8);
    a.cond(1, "peer_done");
    a.bl("tuc_events");
    a.bl("receive");
    a.cbz(0, "peer_wait");
    a.lsr(8, 0, 56);
    a.cmpi(8, 0x80);
    a.cond(1, "peer_wait");
    a.mov(8, 255);
    a.and(8, 0, 8);
    a.mov(9, STATE + 0x1000);
    a.lsl(8, 8, 3);
    a.add(9, 9, 8);
    a.mov(8, INPUT);
    a.ldr(8, 8, 0, 8);
    a.str(8, 9, 0, 8);
    a.b("peer_wait");
    a.label("peer_done");
    a.pair(true, 29, 30, 31, 16);
    a.pair(true, 19, 20, 31, 0);
    a.addi(31, 31, 48);
    a.ret();

    a.label("exception");
    a.mov(8, STATE);
    a.word(0xd538_5209);
    a.str(9, 8, 0xb0, 8); // ESR_EL1
    a.mov(10, BOOT_REPORT);
    a.str(9, 10, 0, 8);
    a.word(0xd538_6009);
    a.str(9, 8, 0xb8, 8); // FAR_EL1
    a.str(9, 10, 8, 8);
    a.word(0xd538_4029);
    a.str(9, 10, 24, 8);
    a.dsb(); // ELR_EL1
    a.ldr(9, 8, 8, 8);
    a.cbz(9, "exception_idle");
    a.mov(0, (-5i64) as u64);
    a.b("task_exit");
    a.label("exception_idle");
    a.word(0xd503_205f);
    a.b("exception_idle");
    publish_controls(&mut a);

    a.label("image_end");
    a.finish()
}

/// Fused-group words a PE publishes into its own slice, TUC and tensor-DMA
/// resources at EL3, before any other code runs.
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct PeControls {
    /// Physical slice the board reserves as the spare.
    pub(crate) reserved_slice: u32,
    /// Slice-control `+8`.
    pub(crate) control_word: u64,
    /// TUC and tensor-DMA `+8`.
    pub(crate) fusion_word: u64,
    /// PE address of the tensor-DMA endpoint resource.
    pub(crate) dma_base: u64,
    /// Mode-one tensor DMA: tensor-DMA `+16 = 1`.
    pub(crate) dma_enable: bool,
}

pub(crate) fn bind_image(
    image: &[u8],
    chip: u32,
    pe: u8,
    peer: u32,
    peers: u32,
    mask: u8,
    controls: &PeControls,
) -> Result<Vec<u8>, String> {
    if image.len() < CONFIG + 64
        || chip >= 8
        || pe >= 8
        || peer >= peers
        || peers > 8
        || mask == 0
        || mask & (1 << pe) == 0
    {
        return Err("PE bootstrap image and topology geometry".to_owned());
    }
    let mut result = image.to_vec();
    let fields = [
        chip,
        u32::from(pe),
        peer,
        peer * 8 + u32::from(pe),
        peer,
        peers,
        u32::from(mask),
    ];
    for (index, value) in fields.into_iter().enumerate() {
        let offset = CONFIG + index * 4;
        result[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    if controls.reserved_slice > 64 {
        return Err("PE spare slice index".to_owned());
    }
    result[CONFIG + 28..CONFIG + 32]
        .copy_from_slice(&controls.reserved_slice.to_le_bytes());
    for (offset, value) in [
        (32, controls.control_word),
        (40, controls.fusion_word),
        (48, controls.dma_base),
    ] {
        result[CONFIG + offset..CONFIG + offset + 8]
            .copy_from_slice(&value.to_le_bytes());
    }
    result[CONFIG + 56..CONFIG + 60]
        .copy_from_slice(&u32::from(controls.dma_enable).to_le_bytes());
    Ok(result)
}

/// Linux AArch64 program that configures the selected PE ATUs through tee0.
pub(crate) fn emit_management_atu(
    mask: u8,
    virtual_id: u32,
    fusion_mask: u32,
) -> Result<Vec<u8>, String> {
    if mask == 0 || virtual_id >= 16 {
        return Err("management ATU geometry".to_owned());
    }
    emit_management_tee(
        mask,
        8,
        [
            (1, 0),
            (1, u64::from(fusion_mask)),
            (1, u64::from(virtual_id)),
            (1, u64::from(mask.count_ones() > 1)),
        ],
        b"PTATU 0 00000000\n",
    )
}

/// Linux AArch64 program that publishes the selected PE's secure run state.
pub(crate) fn emit_management_run(
    mask: u8,
    enabled: bool,
) -> Result<Vec<u8>, String> {
    if mask == 0 {
        return Err("management PE run mask".to_owned());
    }
    emit_management_tee(
        mask,
        10,
        [(1, 0), (1, u64::from(enabled)), (1, 0), (0, 0)],
        b"PTRUN 0 00000000\n",
    )
}

fn emit_management_tee(
    mask: u8,
    command: u32,
    values: [(u64, u64); 4],
    message: &[u8],
) -> Result<Vec<u8>, String> {
    let mut a = Image::default();
    a.pad(128)?;
    a.mov(25, 1);
    a.mov(0, (-100i64) as u64);
    a.addr(1, "device");
    a.mov(2, 2);
    a.mov(3, 0);
    a.mov(8, 56);
    a.word(0xd400_0001);
    a.cmpi(0, 0);
    a.cond(11, "result");
    a.copy(19, 0);
    a.mov(25, 2);
    a.addr(20, "descriptor");
    a.addr(21, "session");
    a.addr(22, "invoke");
    a.str(21, 20, 0, 8);
    a.mov(9, 56);
    a.str(9, 20, 8, 8);
    a.copy(0, 19);
    a.mov(1, 0x8010_a402);
    a.copy(2, 20);
    a.mov(8, 29);
    a.word(0xd400_0001);
    a.cbnz(0, "result");
    a.ldr(0, 21, 44, 4);
    a.cbnz(0, "result");
    a.ldr(9, 21, 40, 4);
    a.str(9, 22, 4, 4);
    a.str(22, 20, 0, 8);
    a.mov(9, 152);
    a.str(9, 20, 8, 8);
    a.mov(23, 0);
    a.mov(24, u64::from(mask));
    a.mov(25, 3);
    a.label("pe_loop");
    a.cbz(24, "close");
    a.mov(9, 1);
    a.and(9, 24, 9);
    a.cbz(9, "next");
    a.str(23, 22, 32, 8);
    a.str(31, 22, 12, 4);
    a.copy(0, 19);
    a.mov(1, 0x8010_a403);
    a.copy(2, 20);
    a.mov(8, 29);
    a.word(0xd400_0001);
    a.cbnz(0, "result");
    a.ldr(0, 22, 12, 4);
    a.cbnz(0, "result");
    a.label("next");
    a.addi(23, 23, 1);
    a.lsr(24, 24, 1);
    a.b("pe_loop");
    a.label("close");
    a.copy(0, 19);
    a.mov(1, 0x8004_a405);
    a.addi(2, 21, 40);
    a.mov(8, 29);
    a.word(0xd400_0001);
    a.mov(25, 0);
    a.mov(0, 0);
    a.label("result");
    a.copy(26, 0);
    a.addr(1, "message");
    a.addi(9, 25, 48);
    a.str(9, 1, 6, 1);
    a.addi(10, 1, 15);
    a.mov(11, 8);
    a.mov(13, 15);
    a.label("hex");
    a.and(9, 0, 13);
    a.addi(12, 9, 48);
    a.cmpi(9, 10);
    a.cond(3, "digit");
    a.addi(12, 9, 87);
    a.label("digit");
    a.str(12, 10, 0, 1);
    a.subi(10, 10, 1);
    a.lsr(0, 0, 4);
    a.subi(11, 11, 1);
    a.cbnz(11, "hex");
    a.mov(0, 1);
    a.mov(2, 17);
    a.mov(8, 64);
    a.word(0xd400_0001);
    a.mov(0, 0);
    a.cbz(26, "exit");
    a.mov(0, 1);
    a.label("exit");
    a.mov(8, 93);
    a.word(0xd400_0001);
    a.pad((a.bytes.len() + 7) & !7)?;
    a.label("descriptor");
    a.bytes.extend_from_slice(&[0; 16]);
    a.label("session");
    a.bytes.extend_from_slice(&[
        0x1b, 0x29, 0x1e, 0xbe, 0x66, 0x84, 0x11, 0xed, 0x9b, 0xc1, 0xe7, 0x3b,
        0x06, 0x83, 0x13, 0x04,
    ]);
    a.bytes.extend_from_slice(&[0; 40]);
    a.label("invoke");
    for word in [command, 0, 0, 0, 0, 4] {
        a.word(word);
    }
    for (attribute, value) in values {
        for word in [attribute, value, 0, 0] {
            a.bytes.extend_from_slice(&word.to_le_bytes());
        }
    }
    a.label("device");
    a.bytes.extend_from_slice(b"/dev/tee0\0");
    a.label("message");
    a.bytes.extend_from_slice(message);
    management_elf(a)
}

/// Publish the group words from `CONFIG` at EL3 in the management firmware's
/// order: slice-control, mode-one tensor DMA, slice remap, slice enables, TUC
/// and tensor-DMA fusion. Own resources use PE-local addresses.
fn publish_controls(a: &mut Image) {
    a.label("publish_controls");
    a.mov(19, BASE + CONFIG as u64);
    a.ldr(9, 19, 32, 8);
    a.mov(8, SLICE_CONTROL);
    a.str(9, 8, 8, 8);
    a.ldr(10, 19, 56, 4);
    a.cbz(10, "controls_remap");
    a.ldr(8, 19, 48, 8);
    a.mov(9, 1);
    a.str(9, 8, 16, 8);
    a.label("controls_remap");
    a.ldr(11, 19, 28, 4);
    a.mov(8, SLICES);
    a.mov(12, 0);
    a.mov(13, 0);
    a.mov(14, 0x1_0000);
    a.label("controls_slice");
    a.cmp(12, 11);
    a.cond(0, "controls_spare");
    a.str(13, 8, 0, 8);
    a.addi(13, 13, 1);
    a.b("controls_slice_next");
    a.label("controls_spare");
    a.mov(9, 64);
    a.str(9, 8, 0, 8);
    a.label("controls_slice_next");
    a.add(8, 8, 14);
    a.addi(12, 12, 1);
    a.cmpi(12, 65);
    a.cond(3, "controls_slice");
    a.mov(8, SLICES);
    a.mov(12, 0);
    a.mov(9, 3);
    a.mov(10, 0xffff);
    a.label("controls_enable");
    a.cmp(12, 11);
    a.cond(0, "controls_enable_next");
    a.str(9, 8, 0x308, 8);
    a.str(31, 8, 0x308, 8);
    a.str(10, 8, 0x300, 8);
    a.label("controls_enable_next");
    a.add(8, 8, 14);
    a.addi(12, 12, 1);
    a.cmpi(12, 65);
    a.cond(3, "controls_enable");
    a.ldr(9, 19, 40, 8);
    a.mov(8, TUC);
    a.str(9, 8, 8, 8);
    a.ldr(8, 19, 48, 8);
    a.str(9, 8, 8, 8);
    a.dsb();
    a.ret();
}

/// Identity tables at `TABLES`, written by the PE with the MMU off; x0..x2,
/// x9..x12 are scratch. L0 page: two L1 pointers. L1 pages: 1 GiB device
/// blocks, the write-back HBM alias and the L2 pointer. L2 page: 2 MiB device
/// blocks and two L3 pointers. L3 pages: local 4 KiB pages, Normal write-back
/// for task storage and non-cacheable for the runtime.
fn build_tables(a: &mut Image) {
    let fill = |a: &mut Image,
                label: &str,
                entry: u64,
                first: u64,
                end: u64,
                shift: u32,
                attributes: u64| {
        a.mov(0, entry);
        a.mov(1, first);
        a.mov(2, end);
        a.mov(10, attributes);
        a.label(label);
        a.lsl(9, 1, shift);
        a.or(9, 9, 10);
        a.str(9, 0, 0, 8);
        a.addi(0, 0, 8);
        a.addi(1, 1, 1);
        a.cmp(1, 2);
        a.cond(3, label);
    };
    a.mov(0, TABLES);
    a.mov(1, 512);
    a.label("tables_l0");
    a.str(31, 0, 0, 8);
    a.addi(0, 0, 8);
    a.subi(1, 1, 1);
    a.cbnz(1, "tables_l0");
    fill(a, "tables_l1", TABLES + 0x1000, 0, 1024, 30, 0x409);
    let hbm_gib = super::driver::HBM_BASE >> 30;
    fill(
        a,
        "tables_alias",
        TABLES + 0x1000 + 8 * (hbm_gib + (HBM_WRITE_BACK_ALIAS >> 30)),
        hbm_gib,
        hbm_gib + HBM_GIB,
        30,
        0x405,
    );
    fill(a, "tables_l2", TABLES + 0x3000, 0, 512, 21, 0x409);
    fill(a, "tables_l3", TABLES + 0x4000, 0, 1024, 12, 0x403);
    for (label, first, end) in [
        ("tables_task_low", 0u64, 0xe8u64),
        ("tables_task_high", 0xeb, 0x200),
        ("tables_task_extra", 0x300, 0x380),
    ] {
        fill(a, label, TABLES + 0x4000 + 8 * first, first, end, 12, 0x407);
    }
    a.mov(0, TABLES);
    for (offset, next) in [(0u32, 0x1000u64), (8, 0x2000)] {
        a.mov(9, (TABLES + next) | 3);
        a.str(9, 0, offset, 8);
    }
    a.mov(0, TABLES + 0x1000);
    a.mov(9, (TABLES + 0x3000) | 3);
    a.str(9, 0, 0, 8);
    a.mov(0, TABLES + 0x3000);
    for (offset, next) in [(0u32, 0x4000u64), (8, 0x5000)] {
        a.mov(9, (TABLES + next) | 3);
        a.str(9, 0, offset, 8);
    }
    a.dsb();
}

/// Publish boot stage `stage` at `BOOT_REPORT+16`; x8 and x9 are scratch.
fn boot_stage(a: &mut Image, stage: u64) {
    a.mov(8, BOOT_REPORT + 16);
    a.mov(9, stage);
    a.str(9, 8, 0, 8);
    a.dsb();
}

fn management_elf(a: Image) -> Result<Vec<u8>, String> {
    let mut bytes = a.finish()?;
    let size = bytes.len() as u64;
    bytes[..16].copy_from_slice(&[
        0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    for (at, value) in [(16, 2u16), (18, 183), (52, 64), (54, 56), (56, 1)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [(20, 1u32), (64, 1), (68, 7)] {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [
        (24, BASE + 128),
        (32, 64),
        (80, BASE),
        (88, BASE),
        (96, size),
        (104, size),
        (112, 4096),
    ] {
        bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    Ok(bytes)
}

#[derive(Copy, Clone)]
enum Branch {
    Direct,
    Link,
    Condition(u8),
    Zero(u8, bool),
    Address(u8),
}

#[derive(Default)]
struct Image {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    branches: Vec<(usize, String, Branch)>,
}

impl Image {
    fn word(&mut self, word: u32) {
        self.bytes.extend_from_slice(&word.to_le_bytes());
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_owned(), self.bytes.len());
    }

    fn pad(&mut self, extent: usize) -> Result<(), String> {
        if self.bytes.len() > extent {
            return Err(format!(
                "PE emitter section extent {} > {extent}",
                self.bytes.len()
            ));
        }
        self.bytes.resize(extent, 0);
        Ok(())
    }

    fn branch(&mut self, name: &str, kind: Branch) {
        self.branches
            .push((self.bytes.len(), name.to_owned(), kind));
        self.word(0);
    }

    fn b(&mut self, name: &str) {
        self.branch(name, Branch::Direct);
    }

    fn bl(&mut self, name: &str) {
        self.branch(name, Branch::Link);
    }

    fn cond(&mut self, condition: u8, name: &str) {
        self.branch(name, Branch::Condition(condition));
    }

    fn cbz(&mut self, reg: u8, name: &str) {
        self.branch(name, Branch::Zero(reg, false));
    }

    fn cbnz(&mut self, reg: u8, name: &str) {
        self.branch(name, Branch::Zero(reg, true));
    }

    fn addr(&mut self, reg: u8, name: &str) {
        self.branch(name, Branch::Address(reg));
    }

    fn mov(&mut self, reg: u8, value: u64) {
        self.word(
            0xd280_0000 | (((value & 65535) as u32) << 5) | u32::from(reg),
        );
        for shift in 1..4 {
            let part = ((value >> (16 * shift)) & 65535) as u32;
            if part != 0 {
                self.word(
                    0xf280_0000 | (shift << 21) | (part << 5) | u32::from(reg),
                );
            }
        }
    }

    fn copy(&mut self, dst: u8, src: u8) {
        self.word(0xaa00_03e0 | (u32::from(src) << 16) | u32::from(dst));
    }

    fn addi(&mut self, dst: u8, src: u8, value: u32) {
        self.word(
            0x9100_0000
                | (value << 10)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    fn subi(&mut self, dst: u8, src: u8, value: u32) {
        self.word(
            0xd100_0000
                | (value << 10)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    fn add(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0x8b00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    fn sub(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0xcb00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    fn and(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0x8a00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    fn or(&mut self, dst: u8, left: u8, right: u8) {
        self.word(
            0xaa00_0000
                | (u32::from(right) << 16)
                | (u32::from(left) << 5)
                | u32::from(dst),
        );
    }

    fn cmp(&mut self, left: u8, right: u8) {
        self.word(
            0xeb00_001f | (u32::from(right) << 16) | (u32::from(left) << 5),
        );
    }

    fn cmpi(&mut self, left: u8, value: u64) {
        self.word(
            0xf100_001f | ((value as u32) << 10) | (u32::from(left) << 5),
        );
    }

    fn lsl(&mut self, dst: u8, src: u8, shift: u32) {
        self.word(
            0xd340_0000
                | (((64 - shift) % 64) << 16)
                | ((63 - shift) << 10)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    fn lsr(&mut self, dst: u8, src: u8, shift: u32) {
        self.word(
            0xd340_fc00
                | (shift << 16)
                | (u32::from(src) << 5)
                | u32::from(dst),
        );
    }

    fn ldr(&mut self, reg: u8, base: u8, offset: u32, width: u32) {
        let op = match width {
            1 => 0x3940_0000,
            2 => 0x7940_0000,
            4 => 0xb940_0000,
            _ => 0xf940_0000,
        };
        self.word(
            op | ((offset / width) << 10)
                | (u32::from(base) << 5)
                | u32::from(reg),
        );
    }

    fn str(&mut self, reg: u8, base: u8, offset: u32, width: u32) {
        let op = match width {
            1 => 0x3900_0000,
            2 => 0x7900_0000,
            4 => 0xb900_0000,
            _ => 0xf900_0000,
        };
        self.word(
            op | ((offset / width) << 10)
                | (u32::from(base) << 5)
                | u32::from(reg),
        );
    }

    fn pair(&mut self, load: bool, left: u8, right: u8, base: u8, offset: u32) {
        self.word(
            (if load { 0xa940_0000 } else { 0xa900_0000 })
                | ((offset / 8) << 15)
                | (u32::from(right) << 10)
                | (u32::from(base) << 5)
                | u32::from(left),
        );
    }

    fn br(&mut self, reg: u8) {
        self.word(0xd61f_0000 | (u32::from(reg) << 5));
    }

    fn blr(&mut self, reg: u8) {
        self.word(0xd63f_0000 | (u32::from(reg) << 5));
    }

    fn ret(&mut self) {
        self.word(0xd65f_03c0);
    }

    fn dsb(&mut self) {
        self.word(0xd503_3f9f);
    }

    fn isb(&mut self) {
        self.word(0xd503_3fdf);
    }

    fn finish(mut self) -> Result<Vec<u8>, String> {
        for (offset, label, kind) in self.branches {
            let target = *self
                .labels
                .get(&label)
                .ok_or_else(|| format!("PE emitter label {label}"))?;
            let delta = target as i64 - offset as i64;
            let word = match kind {
                Branch::Direct => {
                    0x1400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
                }
                Branch::Link => {
                    0x9400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
                }
                Branch::Condition(code) => {
                    0x5400_0000
                        | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                        | u32::from(code)
                }
                Branch::Zero(reg, nonzero) => {
                    (if nonzero { 0xb500_0000 } else { 0xb400_0000 })
                        | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                        | u32::from(reg)
                }
                Branch::Address(reg) => {
                    0x1000_0000
                        | (((delta as u32) & 3) << 29)
                        | ((((delta >> 2) as u32) & 0x7ffff) << 5)
                        | u32::from(reg)
                }
            };
            self.bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        Ok(self.bytes)
    }
}
