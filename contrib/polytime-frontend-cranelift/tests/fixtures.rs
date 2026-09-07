//! The source units the emission tests translate.
//!
//! These are fixtures of this test binary, not of the crate: a frontend ships a
//! translator, not a table of bodies to translate. Each one is named for the
//! shape it exercises (a copy of one word, a copy inside a loop, a host call
//! whose result is returned, two chained host calls), because what this suite
//! checks is that the translator handles that shape, and a name borrowed from
//! whatever a separate harness happens to measure would tie this crate to
//! something it must be free to ignore.

/// One named source unit.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    /// The shape this body exercises.
    pub name: &'static str,
    /// The record inside the unit the body is entered at.
    pub record: &'static str,
    /// The unit's source.
    pub source: &'static str,
}

/// Answers the fixture one name reaches.
pub fn find(name: &str) -> Option<&'static Scenario> {
    SCENARIOS.iter().find(|scenario| scenario.name == name)
}

/// Answers the fixture one name reaches, or refuses naming what it looked
/// for.
///
/// A caller wanting one particular shape goes through this rather than
/// through a position, so a fixture renamed or removed fails where it is
/// named instead of silently handing over whichever entry now sits at that
/// position.
///
/// # Panics
///
/// Panics when no fixture carries `name`, which is the whole of what it
/// answers: every caller here names a fixture this file defines.
pub fn expect(name: &str) -> &'static Scenario {
    find(name).unwrap_or_else(|| panic!("no fixture is named `{name}`"))
}

/// A guest body that reads one cell twice, so a test may insist on one read.
///
/// Unlike the entries of [`SCENARIOS`], this body mirrors no guest export: it
/// exists only to name one mid-end optimization. Both loads address the same
/// cell with nothing in between that could store to it, so Cranelift is free
/// to forward the first result to the second use, and a test can assert that
/// exactly one load reaches the emitted code.
pub const REDUNDANT_LOAD: &str = "\
; The second read of one cell should never be emitted.
record redundant-load
  load first base 0
  load second base 0
  add total first second
  ret total
end
";

/// The `allocate-zero-bytes-uninitialized` guest body: an allocation of zero
/// bytes.
///
/// A zero-byte request is the degenerate one: nothing is
/// returned to write to, so what it isolates is the allocator's bookkeeping
/// and the call around it, with no cost from the block itself.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_0_UNINIT: &str = "\
host host-allocate

record allocate-zero-bytes-uninitialized
  const bytes 0
  call block host-allocate bytes
  ret block
end
";

/// The `allocate-zero-bytes-uninitialized-in-loop` guest body: an allocation of
/// zero bytes.
///
/// A zero-byte request is the degenerate one: nothing is
/// returned to write to, so what it isolates is the allocator's bookkeeping
/// and the call around it, with no cost from the block itself.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_0_UNINIT_1000X: &str = "\
host host-allocate

record allocate-zero-bytes-uninitialized-in-loop
  const bytes 0
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

/// The `allocate-zero-bytes-zeroed` guest body: an allocation of zero bytes.
///
/// A zero-byte request is the degenerate one: nothing is
/// returned to write to, so what it isolates is the allocator's bookkeeping
/// and the call around it, with no cost from the block itself.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_0_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-zero-bytes-zeroed
  const bytes 0
  call block host-allocate-zeroed bytes
  ret block
end
";

/// The `allocate-zero-bytes-zeroed-in-loop` guest body: an allocation of zero
/// bytes.
///
/// A zero-byte request is the degenerate one: nothing is
/// returned to write to, so what it isolates is the allocator's bookkeeping
/// and the call around it, with no cost from the block itself.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_0_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-zero-bytes-zeroed-in-loop
  const bytes 0
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

/// The `allocate-one-word-uninitialized` guest body: an allocation of eight
/// bytes.
///
/// Eight bytes is one word, the smallest request that still
/// carries a value, so the cost is almost entirely the allocator's fixed
/// path rather than work on the block.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_8_UNINIT: &str = "\
host host-allocate

record allocate-one-word-uninitialized
  const bytes 8
  call block host-allocate bytes
  ret block
end
";

/// The `allocate-one-word-uninitialized-in-loop` guest body: an allocation of
/// eight bytes.
///
/// Eight bytes is one word, the smallest request that still
/// carries a value, so the cost is almost entirely the allocator's fixed
/// path rather than work on the block.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_8_UNINIT_1000X: &str = "\
host host-allocate

record allocate-one-word-uninitialized-in-loop
  const bytes 8
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

/// The `allocate-one-word-zeroed` guest body: an allocation of eight bytes.
///
/// Eight bytes is one word, the smallest request that still
/// carries a value, so the cost is almost entirely the allocator's fixed
/// path rather than work on the block.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_8_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-one-word-zeroed
  const bytes 8
  call block host-allocate-zeroed bytes
  ret block
end
";

/// The `allocate-one-word-zeroed-in-loop` guest body: an allocation of eight
/// bytes.
///
/// Eight bytes is one word, the smallest request that still
/// carries a value, so the cost is almost entirely the allocator's fixed
/// path rather than work on the block.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_8_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-one-word-zeroed-in-loop
  const bytes 8
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

/// The `allocate-one-cache-line-uninitialized` guest body: an allocation of
/// sixty-four bytes.
///
/// Sixty-four bytes is one cache line, the point at
/// which a request first costs a whole line to bring in.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_64_UNINIT: &str = "\
host host-allocate

record allocate-one-cache-line-uninitialized
  const bytes 64
  call block host-allocate bytes
  ret block
end
";

/// The `allocate-one-cache-line-uninitialized-in-loop` guest body: an
/// allocation of sixty-four bytes.
///
/// Sixty-four bytes is one cache line, the point at
/// which a request first costs a whole line to bring in.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_64_UNINIT_1000X: &str = "\
host host-allocate

record allocate-one-cache-line-uninitialized-in-loop
  const bytes 64
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

/// The `allocate-one-cache-line-zeroed` guest body: an allocation of sixty-four
/// bytes.
///
/// Sixty-four bytes is one cache line, the point at
/// which a request first costs a whole line to bring in.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_64_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-one-cache-line-zeroed
  const bytes 64
  call block host-allocate-zeroed bytes
  ret block
end
";

/// The `allocate-one-cache-line-zeroed-in-loop` guest body: an allocation of
/// sixty-four bytes.
///
/// Sixty-four bytes is one cache line, the point at
/// which a request first costs a whole line to bring in.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_64_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-one-cache-line-zeroed-in-loop
  const bytes 64
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

/// The `allocate-one-page-uninitialized` guest body: an allocation of four
/// kibibytes.
///
/// Four kibibytes is one page, the point at which a
/// request is large enough that the allocator may go to the host for it.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_4KIB_UNINIT: &str = "\
host host-allocate

record allocate-one-page-uninitialized
  const bytes 4096
  call block host-allocate bytes
  ret block
end
";

/// The `allocate-one-page-uninitialized-in-loop` guest body: an allocation of
/// four kibibytes.
///
/// Four kibibytes is one page, the point at which a
/// request is large enough that the allocator may go to the host for it.
/// It asks `host-allocate`, so the block comes back with whatever is in it.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_4KIB_UNINIT_1000X: &str = "\
host host-allocate

record allocate-one-page-uninitialized-in-loop
  const bytes 4096
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
";

/// The `allocate-one-page-zeroed` guest body: an allocation of four kibibytes.
///
/// Four kibibytes is one page, the point at which a
/// request is large enough that the allocator may go to the host for it.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_4KIB_ZEROED: &str = "\
host host-allocate-zeroed

record allocate-one-page-zeroed
  const bytes 4096
  call block host-allocate-zeroed bytes
  ret block
end
";

/// The `allocate-one-page-zeroed-in-loop` guest body: an allocation of four
/// kibibytes.
///
/// Four kibibytes is one page, the point at which a
/// request is large enough that the allocator may go to the host for it.
/// It asks `host-allocate-zeroed`, so the allocator owes the block a write
/// before it answers; paired against the `uninit` body of the same size, the
/// difference is what zeroing costs.
///
/// The body repeats the request a thousand times, so the measurement divides
/// out the fixed cost of entering the record and leaves the per-call cost.
/// It is held as source text so a test can read the body it asserts on.
const MALLOC_4KIB_ZEROED_1000X: &str = "\
host host-allocate-zeroed

record allocate-one-page-zeroed-in-loop
  const bytes 4096
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
";

/// Every source unit these tests translate.
///
/// Each entry names a shape a frontend has to lower, and every entry is
/// reached by its own name through [`find`]. A position in this slice names
/// nothing: it carries no record number, no guest export and no ordering any
/// caller may rely on, so an entry added anywhere in it changes no other
/// entry's meaning.
///
/// The shapes carry names of their own, and a guest export name stays the
/// guest's. What `contrib/polyasm-bench-guest` declares is a workload set of
/// its own (`copy-8`, `malloc-64-uninit-1000x`, `regex-stage-1`), which this
/// slice shares no name with, so nothing here may claim to mirror a guest
/// record. `every_fixture_names_a_record_its_own_source_defines` is what holds
/// each entry to its own source instead.
pub const SCENARIOS: &[Scenario] = &[
    Scenario {
        name: "constant-return",
        record: "constant-return",
        source: "\
record constant-return
  const status 0
  ret status
end
",
    },
    Scenario {
        name: "host-call-zero-immediate",
        record: "host-call-zero-immediate",
        source: "\
host host-op

record host-call-zero-immediate
  const zero 0
  call status host-op zero
  ret status
end
",
    },
    Scenario {
        name: "host-call-nonzero-immediate",
        record: "host-call-nonzero-immediate",
        source: "\
host host-timed-op

record host-call-nonzero-immediate
  const nanoseconds 1
  call status host-timed-op nanoseconds
  ret status
end
",
    },
    Scenario {
        name: "copy-one-word",
        record: "copy-one-word",
        source: "\
record copy-one-word
  copy base 4096 base 0 8
  const status 0
  ret status
end
",
    },
    Scenario {
        name: "copy-one-word-in-loop",
        record: "copy-one-word-in-loop",
        source: "\
record copy-one-word-in-loop
  repeat 1000
    copy base 4096 base 0 8
  end
  const status 0
  ret status
end
",
    },
    Scenario {
        name: "copy-one-cache-line",
        record: "copy-one-cache-line",
        source: "\
record copy-one-cache-line
  copy base 4096 base 0 64
  const status 0
  ret status
end
",
    },
    Scenario {
        name: "copy-one-cache-line-in-loop",
        record: "copy-one-cache-line-in-loop",
        source: "\
record copy-one-cache-line-in-loop
  repeat 1000
    copy base 4096 base 0 64
  end
  const status 0
  ret status
end
",
    },
    Scenario {
        name: "copy-one-page",
        record: "copy-one-page",
        source: "\
record copy-one-page
  copy base 8192 base 0 4096
  const status 0
  ret status
end
",
    },
    Scenario {
        name: "copy-one-page-in-loop",
        record: "copy-one-page-in-loop",
        source: "\
record copy-one-page-in-loop
  repeat 1000
    copy base 8192 base 0 4096
  end
  const status 0
  ret status
end
",
    },
    Scenario {
        name: "allocate-zero-bytes-uninitialized",
        record: "allocate-zero-bytes-uninitialized",
        source: MALLOC_0_UNINIT,
    },
    Scenario {
        name: "allocate-zero-bytes-uninitialized-in-loop",
        record: "allocate-zero-bytes-uninitialized-in-loop",
        source: MALLOC_0_UNINIT_1000X,
    },
    Scenario {
        name: "allocate-zero-bytes-zeroed",
        record: "allocate-zero-bytes-zeroed",
        source: MALLOC_0_ZEROED,
    },
    Scenario {
        name: "allocate-zero-bytes-zeroed-in-loop",
        record: "allocate-zero-bytes-zeroed-in-loop",
        source: MALLOC_0_ZEROED_1000X,
    },
    Scenario {
        name: "allocate-one-word-uninitialized",
        record: "allocate-one-word-uninitialized",
        source: MALLOC_8_UNINIT,
    },
    Scenario {
        name: "allocate-one-word-uninitialized-in-loop",
        record: "allocate-one-word-uninitialized-in-loop",
        source: MALLOC_8_UNINIT_1000X,
    },
    Scenario {
        name: "allocate-one-word-zeroed",
        record: "allocate-one-word-zeroed",
        source: MALLOC_8_ZEROED,
    },
    Scenario {
        name: "allocate-one-word-zeroed-in-loop",
        record: "allocate-one-word-zeroed-in-loop",
        source: MALLOC_8_ZEROED_1000X,
    },
    Scenario {
        name: "allocate-one-cache-line-uninitialized",
        record: "allocate-one-cache-line-uninitialized",
        source: MALLOC_64_UNINIT,
    },
    Scenario {
        name: "allocate-one-cache-line-uninitialized-in-loop",
        record: "allocate-one-cache-line-uninitialized-in-loop",
        source: MALLOC_64_UNINIT_1000X,
    },
    Scenario {
        name: "allocate-one-cache-line-zeroed",
        record: "allocate-one-cache-line-zeroed",
        source: MALLOC_64_ZEROED,
    },
    Scenario {
        name: "allocate-one-cache-line-zeroed-in-loop",
        record: "allocate-one-cache-line-zeroed-in-loop",
        source: MALLOC_64_ZEROED_1000X,
    },
    Scenario {
        name: "allocate-one-page-uninitialized",
        record: "allocate-one-page-uninitialized",
        source: MALLOC_4KIB_UNINIT,
    },
    Scenario {
        name: "allocate-one-page-uninitialized-in-loop",
        record: "allocate-one-page-uninitialized-in-loop",
        source: MALLOC_4KIB_UNINIT_1000X,
    },
    Scenario {
        name: "allocate-one-page-zeroed",
        record: "allocate-one-page-zeroed",
        source: MALLOC_4KIB_ZEROED,
    },
    Scenario {
        name: "allocate-one-page-zeroed-in-loop",
        record: "allocate-one-page-zeroed-in-loop",
        source: MALLOC_4KIB_ZEROED_1000X,
    },
    Scenario {
        name: "host-call-result-returned",
        record: "host-call-result-returned",
        source: "\
host host-producer

record host-call-result-returned
  const pattern 0
  call program host-producer pattern
  ret program
end
",
    },
    Scenario {
        name: "host-call-then-scan",
        record: "host-call-then-scan",
        source: "\
host host-producer

record host-call-then-scan
  const pattern 0
  call program host-producer pattern
  scan hits base 0 4096 112
  ret hits
end
",
    },
    Scenario {
        name: "host-call-handle-returned",
        record: "host-call-handle-returned",
        source: "\
host host-open

record host-call-handle-returned
  const zero 0
  call command host-open zero
  ret command
end
",
    },
    Scenario {
        name: "chained-host-calls",
        record: "chained-host-calls",
        source: "\
host host-consume
host host-open

record chained-host-calls
  const zero 0
  call command host-open zero
  call status host-consume command
  ret status
end
",
    },
    Scenario {
        name: "forwarded-load",
        record: "forwarded-load",
        source: "\
; A store the load beneath it reaches: the load should never be emitted.
record forwarded-load
  const written 42
  store base 0 written
  load read base 0
  ret read
end
",
    },
    Scenario {
        name: "invariant-load",
        record: "invariant-load",
        source: "\
; A read that never changes inside a repeat: it should leave the loop.
record invariant-load
  repeat 1000
    load word base 0
    store base 4096 word
  end
  const status 0
  ret status
end
",
    },
];
