//! Every choice the shape passes let a caller make.
//!
//! The crate that owns a pass owns its flag, so these are spelled once here
//! rather than once per backend. Two backends linked into one binary then name
//! the same option instead of colliding over two spellings of it, and a backend
//! flattens this struct into its own and adds only the choices that are its
//! alone, when it reaches a body, not what it does to one.

use crate::consts::{FORWARD_CELLS, SWEEPS, THREAD_LIMIT};

extern crate alloc;

/// The policy one shaping is asked for.
///
/// `Copy` because every field is a decision and none is a resource: a caller
/// that carries this policy from a command line down to two backends hands
/// the same decisions to both, and a clone there would read as though the two
/// could differ.
#[derive(Copy, Clone, Debug, ::clap::Args)]
pub struct ShapeOptions {
    /// Whether a leaf body's frame is dropped when nothing can reach it.
    ///
    /// A frame is reachable through the frame pointer and through the register
    /// the ABI names as the stack pointer, so a body that reads neither and
    /// never calls cannot observe the slack it reserved: the push, the
    /// reservation, the release and the pop are four steps whose only effect
    /// is on a stack nothing addresses. A body that names the stack pointer is
    /// addressing that slack by hand, and dropping its reservation leaves
    /// those addresses standing over whatever the pointer already held.
    #[arg(
        long = "polytime-shape-elide-frames",
        env = "POLYTIME_SHAPE_ELIDE_FRAMES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub elide_frames: bool,

    /// Whether a transfer is retargeted past the transfers it lands on.
    ///
    /// A jump whose destination is another jump costs a fetch and a taken
    /// branch to learn something the first jump names.
    #[arg(
        long = "polytime-shape-thread-jumps",
        env = "POLYTIME_SHAPE_THREAD_JUMPS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub thread_jumps: bool,

    /// How many transfers one retargeting may walk through.
    ///
    /// A chain can close on itself, and a bound is what makes walking one
    /// terminate without first proving it does not.
    #[arg(
        long = "polytime-shape-thread-limit",
        env = "POLYTIME_SHAPE_THREAD_LIMIT",
        default_value_t = THREAD_LIMIT
    )]
    pub thread_limit: usize,

    /// Whether a body's unreachable steps are dropped.
    #[arg(
        long = "polytime-shape-drop-unreachable",
        env = "POLYTIME_SHAPE_DROP_UNREACHABLE",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub drop_unreachable: bool,

    /// Whether a top-tested loop is rewritten to test at its bottom.
    ///
    /// A top-tested loop pays a taken branch and an unconditional jump on
    /// every turn; the same loop tested at its bottom pays one branch, and
    /// the test that guards the first turn moves out of the turn entirely.
    #[arg(
        long = "polytime-shape-rotate-loops",
        env = "POLYTIME_SHAPE_ROTATE_LOOPS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub rotate_loops: bool,

    /// Whether a reload is answered by the value the cell holds.
    #[arg(
        long = "polytime-shape-forward-loads",
        env = "POLYTIME_SHAPE_FORWARD_LOADS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub forward_loads: bool,

    /// Whether a store no load can observe is dropped.
    #[arg(
        long = "polytime-shape-drop-dead-stores",
        env = "POLYTIME_SHAPE_DROP_DEAD_STORES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub drop_dead_stores: bool,

    /// How many cells one straight run remembers the contents of.
    ///
    /// The table is walked on every access, so remembering more cells trades
    /// a longer walk for a longer reach.
    #[arg(
        long = "polytime-shape-forward-cells",
        env = "POLYTIME_SHAPE_FORWARD_CELLS",
        default_value_t = FORWARD_CELLS
    )]
    pub forward_cells: usize,

    /// Whether a move whose source is its destination is dropped.
    #[arg(
        long = "polytime-shape-drop-identity-moves",
        env = "POLYTIME_SHAPE_DROP_IDENTITY_MOVES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub drop_identity_moves: bool,

    /// Whether a turn that carries its value through a second register is
    /// rewritten to keep it in one.
    ///
    /// The register file is memory, so a copy at the bottom of a turn is a
    /// store and the read at the top of the next turn is a load that waits on
    /// it. A turn written that way waits twice — once for the value it
    /// computed and once for the copy of it — where a turn holding the value
    /// in one register waits once.
    #[arg(
        long = "polytime-shape-coalesce-carried-copies",
        env = "POLYTIME_SHAPE_COALESCE_CARRIED_COPIES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub coalesce_carried_copies: bool,

    /// Whether a value copied straight into a second register is computed
    /// into that register instead.
    ///
    /// The register file is memory, so a step that writes one register and a
    /// copy behind it are four memory operations with a store-to-load wait in
    /// the middle, where writing the second register directly is two and
    /// waits for nothing. It reaches the bodies
    /// [`super::passes::coalesce_carried_copies`] cannot, which are the ones
    /// that call.
    #[arg(
        long = "polytime-shape-coalesce-defined-copies",
        env = "POLYTIME_SHAPE_COALESCE_DEFINED_COPIES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub coalesce_defined_copies: bool,

    /// Whether a step whose value nothing reads is dropped.
    ///
    /// The register file is memory, so such a step is a store to an address
    /// nothing loads. No other pass here removes one: dropping the
    /// unreachable removes steps nothing arrives at, and a dead definition is
    /// arrived at every turn.
    #[arg(
        long = "polytime-shape-drop-dead-definitions",
        env = "POLYTIME_SHAPE_DROP_DEAD_DEFINITIONS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub drop_dead_definitions: bool,

    /// Whether a branch that leaps over an unconditional jump takes it over.
    ///
    /// Two transfers stand where one says the same thing: the branch is
    /// inverted, aimed where the jump aimed, and the jump goes. What was a
    /// taken transfer and a fetch on every turn becomes one branch that falls
    /// through when it ends.
    #[arg(
        long = "polytime-shape-fold-branch-over-jump",
        env = "POLYTIME_SHAPE_FOLD_BRANCH_OVER_JUMP",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub fold_branch_over_jump: bool,

    /// Whether a comparison read only by the branch behind it becomes that
    /// branch.
    ///
    /// A comparison answers into a register and the branch tests it, so the
    /// register file — which is memory — carries a value between two adjacent
    /// steps for no reason but that the two rows were emitted separately. The
    /// registry names the fused row for twelve comparisons, and where the
    /// answer has no other reader the pair is one row that compares and goes.
    #[arg(
        long = "polytime-shape-fuse-branched-comparisons",
        env = "POLYTIME_SHAPE_FUSE_BRANCHED_COMPARISONS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub fuse_branched_comparisons: bool,

    /// Whether the walk names, at each step, the register-file cell the step
    /// before it wrote and this one reads.
    ///
    /// The register file is memory. A step writes its answer into a cell and
    /// the next step loads the same address back, so a value that never left
    /// a host register is stored and reloaded between two adjacent
    /// instructions. Naming the cell is a permission for the machine to read
    /// the host register it already chose instead of the address it wrote.
    ///
    /// It is a permission and never an instruction: the store still happens,
    /// and a machine that reads every operand out of the file is correct
    /// whatever this says. Off, the walk names nothing at every step, which
    /// is what a machine standing where it stood before this existed is
    /// handed.
    ///
    /// # What the measurement said before landings were named
    ///
    /// The walk named 539,247 cells over `demo-guest-yield` and the machine
    /// took 198,607 of them: exactly that many reloads out of the register
    /// file became the self-move it writes instead, one `.poly` by md5
    /// lowered twice, with the file *stores* standing at 827,142 in both arms
    /// as the negative control. The image lost 282,624 bytes.
    ///
    /// And `malloc-0-uninit-1000-x` was **21% slower** with it on — 336.5 ns
    /// against 278.3 ns, three alternating rounds on one pin with the floor
    /// under six and the bands never crossing. Not one of those closures
    /// reached the body the profile puts 42.9% of the run in: that body was
    /// the same twenty-nine instructions in both arms, and all that differed
    /// was where it sat, because the image around it was a quarter of a
    /// megabyte shorter. The loop header of that body is a landing, and the
    /// walk would not name a cell across one.
    ///
    /// # What it said once the landing was named
    ///
    /// [`crate::walk`] now asks every edge into a landing whether it agrees
    /// about the cell, and the five-instruction loop that body spends its
    /// time in is one the edges agree about. On one `.poly` by md5 lowered
    /// twice, with the flag the only difference:
    ///
    /// | | off | on |
    /// |---|---|---|
    /// | file reloads | 1,132,850 | 933,667 |
    /// | self-moves | 20 | 199,203 |
    /// | file stores (negative control) | 829,665 | 829,665 |
    /// | `call` / `ret` / `jcc` | 31,124 / 5,359 / 63,718 | the same |
    /// | `.so` bytes | 19,947,600 | 19,660,880 |
    /// | the hot body's address | `0x1230500` | `0x11eb5c0` |
    /// | `malloc-0-uninit-1000-x` | 300.73 / 298.50 / 296.73 ns | 113.62 / 113.71 / 113.74 ns |
    ///
    /// **2.62 times faster**, three alternating rounds on one pin, floors
    /// under six, bands nowhere near crossing. The counters say the shape of
    /// the win: the two arms burn the same cycles for the whole run and the
    /// on arm retires 88.0 billion instructions to the off arm's 57.2, which
    /// is 2.21 instructions a cycle against 1.53. Per turn of the case that
    /// is 720 cycles against 289 while the instruction count per turn stands
    /// at 918 in both — the turns are the same work and the waiting is gone,
    /// which is what a store-to-load forward on a loop-carried chain costs
    /// and the only thing this permission removes.
    ///
    /// Two of the 199,203 closures are landings, and the census over the
    /// emitted bytes says both are ones every edge agrees about: no stretch
    /// without a store, no accumulator written inside one, no second way in,
    /// and no edge arriving from behind the landing. The silent arm reaches
    /// no such edge at all.
    ///
    /// # Every thousand-shot name of the guest
    ///
    /// Eleven names, one alternating pass each and three alternating rounds
    /// for the three that needed them. Not one of them is lost:
    ///
    /// | name | off | on |
    /// |---|---|---|
    /// | `malloc-0-uninit-1000-x` | 298.65 ns | **113.69 ns** |
    /// | `malloc-0-zeroed-1000-x` | 335.30 ns | **113.63 ns** |
    /// | `malloc-8-uninit-1000-x` | 195.53 µs | 168.04 µs |
    /// | `malloc-8-zeroed-1000-x` | 207.57 µs | 178.40 µs |
    /// | `malloc-64-uninit-1000-x` | 197.89 µs | 171.89 µs |
    /// | `malloc-64-zeroed-1000-x` | 209.52 µs | 181.99 µs |
    /// | `malloc-4-kib-uninit-1000-x` | 388.60 µs | 337.74 µs |
    /// | `malloc-4-kib-zeroed-1000-x` | 669.52 µs | 626.09 µs |
    /// | `copy-8-1000-x` | 5.1763 µs | 5.1193 µs |
    /// | `copy-64-1000-x` | 4.4392 µs | 4.4363 µs |
    /// | `copy-4-kib-1000-x` | 95.560 µs | 95.131 µs |
    ///
    /// `malloc-64-zeroed-1000-x` read 230.78 µs off against 363.22 µs on in
    /// the single pass — 57% lost — and its off arm held a band eight percent
    /// wide there where every other name in that pass held one under one
    /// percent. Three rounds against three put it at 209.52 µs off against
    /// 181.99 µs on with both arms inside a third of a percent of themselves.
    /// **The single pass was the reading that was wrong, and the width of its
    /// own arm said so before the arms were compared.**
    ///
    /// # Two is all there are
    ///
    /// The guest holds 2,877 landings whose step
    /// before writes a cell they read, and exactly two of those write that
    /// same cell themselves — which is what makes the landing the last writer
    /// on the way round and is the whole of the claim. The walk names both,
    /// so nothing it asks of an edge is refusing anything, and there is no
    /// widening of it left to do on this guest.
    ///
    /// The reload that is still standing in that loop is the compare's, and
    /// it is not this walk's to close: the receiving machine answers a
    /// register only where the row is a load, and a comparison that reads its
    /// operand straight out of the file is not one.
    #[arg(
        long = "polytime-shape-forward-register-cells",
        env = "POLYTIME_SHAPE_FORWARD_REGISTER_CELLS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub forward_register_cells: bool,

    /// Whether a named cell's permission may span more than one pair of
    /// steps.
    ///
    /// The permission [`Self::forward_register_cells`] names reaches the step
    /// directed next and ends there. A guest whose written cell is read two
    /// or three steps along pays the reload, and the value is still in the
    /// host register the whole way: what ends the window is the machine
    /// writing over the register it carried the value in, and that is a write
    /// the machine sees and the walk cannot name.
    ///
    /// So the lifetime is carried on the directive.
    /// [`::polytime_core::machine::Standing::UntilCarrierWritten`] says the
    /// permission reaches every step directed after it, and the walk owes,
    /// over every step of that run, what it owed of the one pair: one edge
    /// through, no landing among them, and nothing that hands the register
    /// file to somebody else.
    ///
    /// # What it is measured at
    ///
    /// On one `demo-guest-yield` image by md5 the walk claims **290,743**
    /// runs beside the 541,921 pairs the narrow arm names, and the machine
    /// takes **eleven** of them: 923,127 file reloads against 923,116, with
    /// the file stores, the calls, the returns and the transfers all standing
    /// still and the two images the same byte count. Three alternating rounds
    /// of `malloc-64-zeroed-1000-x` on one pin put the widened arm at 173.96
    /// / 174.32 / 173.44 µs against base's 173.42 / 173.49 / 173.54 — inside
    /// itself in both directions, which is a permission that costs nothing.
    ///
    /// **The runs are named and the machine is what has not widened yet.** It
    /// keeps one record of the cell it stored last, and 68% of this guest's
    /// directed steps store to the file, so a run of more than one step
    /// almost never finds its own carrier still written down. That record is
    /// the machine's, and this stays on because the walk's half of the
    /// contract costs nothing and is what the machine's half will read.
    ///
    /// Off, every permission is the narrow one, which costs the reload and is
    /// never wrong.
    #[arg(
        long = "polytime-shape-widen-forwarded-cells",
        env = "POLYTIME_SHAPE_WIDEN_FORWARDED_CELLS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub widen_forwarded_cells: bool,

    /// Whether a comparison whose forwarded source is its second one is
    /// directed as the row that reads that source first.
    ///
    /// The permission [`Self::forward_register_cells`] names reaches exactly
    /// one operand: a machine holds the host register the step before wrote
    /// the cell out of, and the first place the row reads the file is the
    /// only place that register is still the one it wrote. A comparison whose
    /// forwarded cell stands in its **second** source therefore pays the
    /// reload the permission was for, and the permission is spent saying so.
    ///
    /// [`::polyasm_format::compose::reversed_form`] states the row that
    /// performs the same test reading the other source first — forty rows, of
    /// which the eight equality spellings answer themselves. Directing that
    /// row with the two sources exchanged is the same comparison and the same
    /// landing, with the forwarded cell where the permission reaches.
    ///
    /// **It is a reversal and never a negation.** `BrIfXslt32` negates to
    /// `BrIfXsgteq32` and reverses to `BrIfXsgt32`, and a walk that reached
    /// for the negation would branch exactly where the guest does not.
    /// Nothing here derives either: the reversal is read off the registry's
    /// own statement of it.
    ///
    /// # Off, because it is measured and it loses
    ///
    /// It does what it claims. One `demo-guest-yield` image by md5, lowered
    /// three times with nothing but the two flags differing:
    ///
    /// | | base | widened only | turned |
    /// |---|---|---|---|
    /// | file reloads | 923,127 | 923,116 | **904,851** |
    /// | self-moves | 104,494 | 104,494 | 121,973 |
    /// | file stores (negative control) | 850,206 | 850,206 | 850,206 |
    /// | `call` / `ret` / `jcc` (negative controls) | 31,127 / 5,361 / 63,831 | the same | the same |
    /// | comparisons reading the file | 61,487 | 61,487 | 61,487 |
    /// | `.so` bytes | 19,497,224 | 19,497,224 | 19,468,552 |
    ///
    /// **18,276 reloads close and the image loses 28,672 bytes**, and the
    /// comparison count is unmoved because what goes is the *load in front of
    /// the comparison* rather than the comparison. The turned rows are the
    /// registry's own reversals row for row, which
    /// `a_comparison_reading_its_forwarded_cell_second_is_directed_the_other_way`
    /// holds by comparing the two arms directive against directive.
    ///
    /// And it is slower. Three alternating rounds on one pin, floors under
    /// six, bands nowhere near crossing:
    ///
    /// | name | base | turned |
    /// |---|---|---|
    /// | `malloc-64-zeroed-1000-x` | 173.42 / 173.49 / 173.54 µs | **182.85 / 182.90 / 182.79 µs** |
    /// | `malloc-8-uninit-1000-x` | 160.83 / 161.01 / 160.92 µs | **164.88 / 164.97 / 164.73 µs** |
    /// | `malloc-0-uninit-1000-x` | 248.62 / 249.27 / 248.63 ns | 249.02 / 248.80 / 248.33 ns |
    /// | `noop` (negative control) | 13.300 / 13.282 / 13.547 ns | 13.469 / 13.263 / 13.466 ns |
    ///
    /// The control says the image having moved 28,672 bytes is not what is
    /// being read, and the widened arm — a different image of the *same* byte
    /// count — sits on top of base at 173.96 / 174.32 / 173.44 µs, so the
    /// 5.4% belongs to the turn and to nothing beside it. Counted rather than
    /// timed, the turn retires 1.39 billion fewer instructions and 0.80
    /// billion fewer loads for 1.04 billion **more** cycles, with branch
    /// misses up 9.8% and L1 misses flat.
    ///
    /// Not one name of the guest wins. So this is off, the machinery stands,
    /// and what it is waiting on is a reading of why a run that fetches less
    /// and loads less takes longer.
    #[arg(
        long = "polytime-shape-turn-forwarded-comparisons",
        env = "POLYTIME_SHAPE_TURN_FORWARDED_COMPARISONS",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub turn_forwarded_comparisons: bool,

    /// Whether the row that ends a body is read as a reader of a folded cell.
    ///
    /// A step that reads the cell it writes is directed as one instruction
    /// against memory where nothing reads that cell again, and as the walked
    /// three where something does — because the narrow spelling chooses no
    /// host register and leaves the next reader nothing to be handed. The
    /// scan that asks *whether anything reads it again* used to count a
    /// return, a trap and a refusal as readers, along with every call.
    ///
    /// A call is one: the callee's instructions are not this emitter's and it
    /// keeps running afterwards. The bottom of the body is not: nothing after
    /// it belongs to the body, and the caller reads the file, which is where
    /// the narrow row wrote. On, both are counted, which is the arm every
    /// earlier measurement of the folded row was taken against and the one a
    /// change to this is measured against.
    #[arg(
        long = "polytime-shape-spread-at-an-ending",
        env = "POLYTIME_SHAPE_SPREAD_AT_AN_ENDING",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub spread_at_an_ending: bool,

    /// How many times every pass is run over one body.
    ///
    /// One pass opens work for another (a dropped frame leaves a body a leaf,
    /// a threaded jump leaves a step unreachable), so a single sweep
    /// leaves some of what it made findable unfound.
    #[arg(
        long = "polytime-shape-sweeps",
        env = "POLYTIME_SHAPE_SWEEPS",
        default_value_t = SWEEPS
    )]
    pub sweeps: usize,
}

impl ShapeOptions {
    /// The policy that decides nothing, for a caller measuring against one.
    pub const fn inert() -> Self {
        Self {
            coalesce_carried_copies: false,
            coalesce_defined_copies: false,
            drop_dead_definitions: false,
            drop_dead_stores: false,
            drop_identity_moves: false,
            drop_unreachable: false,
            elide_frames: false,
            fold_branch_over_jump: false,
            fuse_branched_comparisons: false,
            forward_register_cells: false,
            forward_cells: 0,
            forward_loads: false,
            rotate_loops: false,
            spread_at_an_ending: true,
            sweeps: 1,
            thread_jumps: false,
            thread_limit: 0,
            turn_forwarded_comparisons: false,
            widen_forwarded_cells: false,
        }
    }
}

impl Default for ShapeOptions {
    #[inline]
    fn default() -> Self {
        Self {
            coalesce_carried_copies: true,
            coalesce_defined_copies: true,
            drop_dead_definitions: true,
            drop_dead_stores: true,
            drop_identity_moves: true,
            drop_unreachable: true,
            elide_frames: true,
            fold_branch_over_jump: true,
            fuse_branched_comparisons: true,
            forward_register_cells: true,
            forward_cells: 16,
            forward_loads: true,
            rotate_loops: true,
            spread_at_an_ending: true,
            sweeps: 3,
            thread_jumps: true,
            thread_limit: 32,
            turn_forwarded_comparisons: false,
            widen_forwarded_cells: true,
        }
    }
}
