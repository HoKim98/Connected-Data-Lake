//! `loom` model-check of the SPSC cross-address-space handoff publish/observe
//! protocol used by `cxlfilesrc` -> `cxlsrc` (epipe_cxl.rs).
//!
//! The transport's correctness reduces to one cross-fabric coherence/ordering
//! invariant (the paper's C3): a producer publishes, in order, the slot
//! payload, the `prod` cursor, the checksum, and `done`; a consumer that
//! observes the cursor/`done` must observe the prior payload/checksum. `loom`
//! exhaustively explores all C11 interleavings, so these tests *mechanically*
//! verify (not merely argue) that:
//!   * the Release/Acquire + publish-after-format discipline is SUFFICIENT, and
//!   * a Relaxed variant is INSUFFICIENT (the negative control `loom` must flag),
//! which is exactly what makes the ordering claim a defended result rather than
//! a prose argument.

use loom::sync::Arc;
use loom::sync::atomic::AtomicU64;
use loom::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use loom::thread;

const MAGIC: u64 = 0x00C0_FFEE;
const PAYLOAD: u64 = 0xDEAD_BEEF;
const CSUM: u64 = 0x1234_5678_9abc_def0;

struct Shared {
    magic: AtomicU64, // published last (Release) once the pool+ring are formatted
    prod: AtomicU64,  // write cursor, bumped (Release) after the slot is written
    slot: AtomicU64,  // the payload slot (read in place by the consumer)
    csum: AtomicU64,  // end-to-end checksum
    done: AtomicU64,  // set (Release) after the checksum is written
}

impl Shared {
    fn new() -> Self {
        Self {
            magic: AtomicU64::new(0),
            prod: AtomicU64::new(0),
            slot: AtomicU64::new(0),
            csum: AtomicU64::new(0),
            done: AtomicU64::new(0),
        }
    }
}

/// The real protocol (Release/Acquire + magic-after-format + done-after-csum).
/// `loom` must find NO interleaving that violates the invariants.
#[test]
fn spsc_acqrel_is_sufficient() {
    loom::model(|| {
        let s = Arc::new(Shared::new());

        let p = s.clone();
        let producer = thread::spawn(move || {
            // format the pool/slot, THEN publish MAGIC last (Release)
            p.slot.store(0, Relaxed);
            p.magic.store(MAGIC, Release);
            // write the payload INTO the slot, THEN bump the cursor (Release)
            p.slot.store(PAYLOAD, Relaxed);
            p.prod.store(1, Release);
            // write the checksum, THEN publish `done` last (Release)
            p.csum.store(CSUM, Relaxed);
            p.done.store(1, Release);
        });

        let c = s.clone();
        let consumer = thread::spawn(move || {
            // attach only once MAGIC is visible (Acquire)
            if c.magic.load(Acquire) == MAGIC {
                // cursor published (Acquire) => the payload store happens-before it
                if c.prod.load(Acquire) == 1 {
                    assert_eq!(
                        c.slot.load(Relaxed),
                        PAYLOAD,
                        "payload not visible despite an Acquire-observed cursor",
                    );
                }
                // done observed (Acquire) => the checksum store is visible
                if c.done.load(Acquire) == 1 {
                    assert_eq!(
                        c.csum.load(Relaxed),
                        CSUM,
                        "checksum stale despite an Acquire-observed `done`",
                    );
                }
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
    });
}

/// Negative control: the SAME program order but the cursor is published / read
/// with Relaxed (no Release/Acquire). `loom` MUST find an interleaving where the
/// consumer observes `prod == 1` while the payload slot still reads 0 — proving
/// the Release/Acquire discipline is necessary, not incidental. The test passes
/// iff `loom` flags the violation (hence `#[should_panic]`).
#[test]
#[should_panic(expected = "STALE-PAYLOAD")]
fn spsc_relaxed_is_insufficient_negative_control() {
    loom::model(|| {
        let s = Arc::new(Shared::new());

        let p = s.clone();
        let producer = thread::spawn(move || {
            p.slot.store(PAYLOAD, Relaxed);
            p.prod.store(1, Relaxed); // BROKEN: no Release
        });

        let c = s.clone();
        let consumer = thread::spawn(move || {
            if c.prod.load(Relaxed) == 1 {
                // BROKEN: no Acquire
                if c.slot.load(Relaxed) != PAYLOAD {
                    panic!("STALE-PAYLOAD: cursor seen but payload not visible");
                }
            }
        });

        producer.join().unwrap();
        consumer.join().unwrap();
    });
}
