//! Every tuning decision this machine reads.
//!
//! One struct carries them so that a decision is named once, on a command
//! line, in an environment variable and by a default, rather than being a
//! literal somewhere in the machine.

use std::string::String;

use ::clap::Parser;

/// What the host machine is told about the geometry it runs under.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime host machine")]
pub struct HostMachineOptions {
    /// The number this machine answers when a guest asks which one it is.
    #[arg(
        long = "machine-host-identity",
        env = "POLYTIME_MACHINE_HOST_IDENTITY",
        default_value_t = 0
    )]
    pub identity: u32,

    /// How many bytes at the top of linear memory the guest stack may take.
    ///
    /// A record that asks for more than this is refused rather than served,
    /// so a guest cannot walk its own stack into the memory it addresses.
    #[arg(
        long = "machine-host-stack-bytes",
        env = "POLYTIME_MACHINE_HOST_STACK_BYTES",
        default_value_t = 8 * 1024 * 1024
    )]
    pub stack_bytes: u64,
}

impl Default for HostMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl HostMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "host_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}

/// What the compiling machine is told about how to emit.
///
/// Handed over from `contrib/polytime-backend-jit`, where these are that
/// backend's options before emission is ruled to be the machine's work.
/// They are emission decisions, so they belong to whoever emits.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Parser)]
#[command(next_help_heading = "Polytime native machine")]
pub struct NativeMachineOptions {
    /// Which slot of the guest register file carries the indirect dispatcher.
    ///
    /// A call the guest computed names a program counter of the guest's own
    /// image, and a body's address on this host is not that. The translation
    /// is a table the emitter writes beside the bodies, and the shim that
    /// searches it is fetched from the file because its address is not known
    /// when the body is emitted.
    ///
    /// It is the only such pointer. A host operation stood beside it once and
    /// was reached the same way, and it is entered by its own symbol now: the
    /// operation is decided when the body is written, so nothing about it has
    /// to be carried in a register the guest could reach.
    ///
    /// The default is read off [`crate::file::Region`], which is the one place
    /// the file's layout is written: the slot after every bank the guest
    /// writes. Thirty-two stood here once and is floating register zero, so a
    /// guest that wrote its first float overwrote the address its next
    /// computed call is to be reached through; sixty-four stood here after
    /// that and is vector register zero. Reading the map instead of naming a
    /// number is what stops the third of those.
    #[arg(
        long = "machine-native-indirect-dispatch-slot",
        env = "POLYTIME_MACHINE_NATIVE_INDIRECT_DISPATCH_SLOT",
        default_value_t = crate::file::Region::IndirectDispatch.slot(),
    )]
    pub indirect_dispatch_slot: u32,

    /// The status a body answers when it ran to its end.
    #[arg(
        long = "machine-native-status-returned",
        env = "POLYTIME_MACHINE_NATIVE_STATUS_RETURNED",
        default_value_t = 0
    )]
    pub status_returned: u32,

    /// The status a body answers when it reached a trap.
    #[arg(
        long = "machine-native-status-trapped",
        env = "POLYTIME_MACHINE_NATIVE_STATUS_TRAPPED",
        default_value_t = 1
    )]
    pub status_trapped: u32,

    /// Whether a held guest register survives the branch it is written back
    /// at.
    ///
    /// A conditional transfer leaves on one edge and falls through on the
    /// other. The register file is what the leaving edge reads, so every held
    /// register is written back before the transfer either way. What this
    /// decides is the edge that falls through: reachable from that one
    /// transfer alone, so a host register still stands for the guest register
    /// it held, and the run that follows reads it instead of loading the cell
    /// the write-back just filled.
    ///
    /// Turning it off empties the cache at the branch, which is what a landing
    /// does, and every read after one costs a load. The two answers differ in
    /// the emitted body and in nothing else, so one build measures both.
    ///
    /// The default is on and it is on by measurement, taken for the first time
    /// with the emitter named: the binary was certified against a tree that
    /// did not move while it was being linked, md5
    /// `82cd5b2956a3d37ebf81399997674a48` over the 2,252 sources the compiler
    /// calls its own, and both arms were lowered from one source by it, at
    /// 8,527,152 bytes on and 8,609,072 off. On `regex-stage-2` of
    /// `polyasm-bench-guest`, across two passes on the sibling pair 20 and 44
    /// pinned together, it is 305,182 ns on against 311,822 ns off, which is
    /// **2.18% added to the turn** by taking it off. All eight rows survived
    /// the band rule, the widest band is 0.71% of its own median, and the
    /// 6,640 ns between the arms is more than twice the 3,160 ns either arm
    /// spans against itself, so the difference is larger than the floor it
    /// was taken on. It is the widest of the four on-by-default handles on
    /// this body by a factor of two and a half.
    #[arg(
        long = "machine-native-hold-across-branch",
        env = "POLYTIME_MACHINE_NATIVE_HOLD_ACROSS_BRANCH",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub hold_across_branch: bool,

    /// Whether an addition whose answer is neither operand is spelled as
    /// address arithmetic.
    ///
    /// The guest's addition names three registers. This host's `add` names
    /// two and overwrites one, so an answer that is neither operand costs a
    /// copy ahead of the add, and an answer that is the right operand costs a
    /// second copy to hold that operand out of the way. Its address
    /// arithmetic reads two registers and writes a third in one instruction,
    /// which is the form the guest asked for.
    ///
    /// The one difference is the flags, which address arithmetic leaves alone
    /// and `add` writes. Every directive this machine emits that reads a flag
    /// writes the comparison that sets it first, so no addition's flags are
    /// read, and the measurement says so: with this on, all twenty-nine works
    /// of `polyasm-bench-guest` answer three, the sink is 262,144 bytes, `run`
    /// and `bench --oneshot` answer zero, and the whole answer file is
    /// byte-identical to the one this off produces.
    ///
    /// It takes out more than it was asked to. 2,365 bodies shrink and
    /// **none grows**, for 220,528 fewer bytes, and the register-to-register
    /// moves in the image fall from 176,185 to 83,546, which is 92,639 gone
    /// and 52.6% of them: the copy ahead of the add and the second copy that
    /// held the right operand out of the way both go.
    ///
    /// It stood off, because fewer instructions is not less time here and the
    /// measurement said which way each family went.
    /// `copy-8-1000-x` was 3.2451, 3.2114 and 3.2218 µs with it off against
    /// 2.9674, 3.0357 and 3.0614 µs with it on, which is 6.0% off the turn.
    /// `malloc-64-uninit-1000-x` was 88.431, 86.699 and 86.837 µs off against
    /// 92.886, 93.131 and 91.894 µs on, which is 6.5% *added* to the turn.
    /// Every one of those twelve confidence bands is inside 1.6% of its own
    /// median and the load average fell across the run, so neither direction
    /// is noise.
    ///
    /// What separates them is the one thing this instruction is not: the
    /// three-operand form of it is not the two-operand form with the copy
    /// removed. The copy it removes is the kind this host's renamer answers
    /// without executing, while the form that replaces the pair is longer in
    /// latency and narrower in the ports it issues on. A body whose turn is a
    /// dependency chain therefore pays for it and a body whose turn is a
    /// stream of independent work is paid by it, which is exactly the two
    /// families measured. Turning it on everywhere is the wrong shape; the
    /// answer it is waiting for is which additions sit on a chain.
    ///
    /// That answer now exists and this reads it. A walk names, one step at a
    /// time, whether the step sits on a chain a loop carries around its own
    /// back edge, and an addition named as carried keeps the copy and the
    /// two-operand sum whatever this says. So this no longer means *every*
    /// addition whose answer is neither operand; it means every such addition
    /// nothing waits a turn of a loop for.
    ///
    /// The gate is a third of them. On the same image, with every other flag
    /// held: 2,354 bodies shrink and **none grows**, for 142,465 fewer bytes
    /// against the 220,528 the ungated form takes, and the
    /// register-to-register moves fall from 176,185 to 116,257, which is
    /// 59,928 gone where the ungated form takes 92,639. All twenty-nine works
    /// answer three, the sink is 262,144 bytes, `run` and `bench --oneshot`
    /// answer zero and the whole answer file is byte-identical to the one
    /// this off produces.
    ///
    /// The gate is what turned the default on. The readings that turned it on
    /// were these: `malloc-64-uninit-1000-x` at 86.581, 88.083 and 86.510 µs
    /// with it off against 87.098, 86.963 and 86.625 µs with it on, read as
    /// the 6.5% gone and 0.4% left in its place, on a load average that fell
    /// from 4.05 to 3.20 across the run; and `copy-8-1000-x` at 3.2450, 3.2680
    /// and 4.1475 µs off against 2.9164, 3.7301 and 3.0794 µs on, read as 8.8%
    /// off the turn by the mean of the three pairs and 10.1% by their median.
    ///
    /// **Both of those signs are now known to be wrong.** All seven bodies
    /// were read again in one alternating pair of passes on one certified
    /// binary, on a settled load of 3.52 and 3.94 with the sibling pair 20 and
    /// 44 pinned whole. `copy-8-1000-x` is 2,978.1 ns on against 2,900.6 ns
    /// off, which is 2.67% *against* this rather than 8.8% for it, with 77.5
    /// ns between the arms against the 3.9 ns either arm spans against itself
    /// — nineteen times its own floor, and the tightest reading in that table.
    /// `malloc-64-uninit-1000-x` inverts the other way, 0.23% for this instead
    /// of 0.4% against it. The reason the older pair pointed the other way is
    /// named in the next paragraph and was already written on this page:
    /// `copy-8-1000-x` ran in two modes there, one round of each answer
    /// sitting about 28% above the other two. This page recorded that its
    /// number rested on a body running in two modes and then quoted the number
    /// anyway. On a floor where that mode did not appear — a round to round
    /// spread of 3.9 ns, which is 0.13% — the sign is the other one.
    ///
    /// What survives that is the shape and not the family assignment. The sign
    /// does still differ from body to body: four bodies read for this and one
    /// against it, and two cannot be told apart at all. So there is no one
    /// right default here either, and this one is kept by the four rather than
    /// by the account. Which bodies sit in which family is not settled,
    /// because the two the account named are the two that inverted.
    ///
    /// What that second measurement also shows, and what is *not* named, is
    /// that `copy-8-1000-x` runs in two modes here. Every one of its six
    /// confidence bands is inside 1.5% of its own median except one, so no
    /// round is noisy inside itself, and yet one round of each answer sits
    /// about 28% above the other two rounds of that same answer. One slow
    /// round fell to each side, which is what says the mode belongs to the
    /// process and not to the emission: each round is a fresh one with its own
    /// environment, and this host places a body differently for it. Naming
    /// that mode is what would turn the 8.8% into a number with one reading.
    ///
    /// A third family is now read, and it is the one that says nothing. On
    /// `regex-stage-2`, taken with the emitter certified against a still tree
    /// — binary md5 `82cd5b2956a3d37ebf81399997674a48`, both arms lowered
    /// from one source by it at 8,527,152 bytes on and 8,674,608 off — it is
    /// 305,283 ns on against 306,883 ns off across two passes on the sibling
    /// pair 20 and 44. That is 0.52%, and the 1,600 ns between the arms is
    /// the same size as the 1,590 ns either arm spans against itself, so this
    /// body cannot tell them apart at all. Which is what the chain reading
    /// above predicts: `regex-stage-2` is neither the family that pays nor
    /// the family that is paid, and a handle whose whole account is which
    /// family a body belongs to has to answer nothing on a body that belongs
    /// to neither. The three other on-by-default handles all separate on this
    /// same body in the same two passes, so the silence is this handle's and
    /// not the body's.
    ///
    /// The two answers differ in the emitted body and in nothing else, so one
    /// build measures both.
    #[arg(
        long = "machine-native-indexed-add",
        env = "POLYTIME_MACHINE_NATIVE_INDEXED_ADD",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub indexed_add: bool,

    /// Whether a zero extension of a register a zero extension already wrote
    /// emits nothing.
    ///
    /// A thirty-two-bit step of this host writes the low half of a register
    /// and clears the high half, so the value a zero extension leaves in a
    /// guest register is already the value the *next* zero extension of that
    /// same register would answer. The guest states the extension again at
    /// every access of an index it has already narrowed, and every one of
    /// those after the first is a truncation of a half that is zero.
    ///
    /// The set is filled from three places and emptied from one. It is filled
    /// wherever a zero extension writes a register; wherever any step this
    /// machine spells in its *narrow* operand size writes one, because that
    /// size writes the low half of the destination and clears the high half;
    /// and wherever an unsigned load of four bytes or fewer writes one,
    /// because such a load widens with zeroes. Each fact is read off the same
    /// answer the encoder chose the instruction by, `wide` for the first and
    /// `Width` for the second, so a row that changes size changes both at once
    /// and there is no list beside them to drift. It is emptied wherever
    /// anything else writes the register, and wherever the file stops being
    /// this run's to know. A register the set cannot speak about is never in
    /// it, so a file wider than the set pays the truncation rather than losing
    /// the half.
    ///
    /// The elision is only where the cache places the answer and the operand
    /// in one host register, which is where the emitted instruction would be
    /// a truncation and nothing else. Where they land in two, the move is
    /// still the whole of what the step means and is still emitted.
    ///
    /// Measured on `polyasm-bench-guest`, it is worth **63,806 emitted bytes**:
    /// 7,123,400 off against 7,059,594 on, across the same 5,582 records, and
    /// the images differ in the body and nowhere else (`6e768fe79a0f86f6`
    /// against `e3712177d8df0fa6`, 8,400,528 linked bytes against 8,339,088),
    /// with all twenty-nine works answering three either way. The arithmetic
    /// carries 58,069 of those bytes and the loads the remaining 5,737. The
    /// guest carries 35,784 truncations whose operand and answer are one host
    /// register, 2.8% of its 1,284,179 instructions and 30% of its 119,794
    /// narrow moves.
    ///
    /// It was worth exactly zero before, and what was wrong was the filling
    /// and not the emptying. With only the zero extensions in it, *not one* of
    /// the 35,784 named a register the run had already counted: the guest
    /// re-states the extension at every access and never twice inside one run,
    /// so a set that only zero extensions fill is empty at every one of them.
    /// The register the guest truncates was last written by the arithmetic
    /// above it, and this machine had already spelled that arithmetic in the
    /// size that leaves the upper half zero without ever saying so.
    ///
    /// Which is not the question the run boundary asks, and that one is
    /// answered separately and answers zero. A walk now names the registers
    /// every edge into a landing agrees are counted, so the set survives a
    /// landing by exactly as much as the edges agree on. On this guest that
    /// agreement is worth **exactly zero bytes** on its own: the images with
    /// and without the walk's answer are byte-identical. The guest's
    /// truncations sit after the landing and the write that makes them
    /// redundant sits after it too, so nothing about them crosses one.
    ///
    /// The default is off, and a measurement that stood is what holds it
    /// there. Fewer bytes is not less time on this host: the same guest's
    /// over-promotion is 33% smaller and slower, because what it costs is
    /// instruction delivery and not work.
    /// `benchmarks/progressing/agent-count-ab.sh` is the A/B, and its
    /// fifth run is the one that passed every gate.
    ///
    /// On `regex-stage-2`, at loads of 2.2 to 3.3 through all five rounds:
    /// **294.39 µs and 292.71 µs off, against 293.18 µs and 293.07 µs on**.
    /// Every round's confidence width is under 0.36% of its own median, and
    /// the two rounds of each arm differ by 0.57% off and 0.04% on. The arms
    /// differ by 0.14% in the mean of their medians, and the arm this turns
    /// *off* moves further than that between its own two rounds: its faster
    /// round, 292.71 µs, beats both rounds of the arm this turns on.
    ///
    /// So the answer is **the same time**. Sixty-three thousand eight hundred
    /// and six fewer bytes of emitted body, 0.9% of the image, buys nothing
    /// measurable here and costs nothing measurable either. The default stays
    /// where it is because a change wants a reason and there is none, and not
    /// because anything answered against it.
    ///
    /// Four runs before it were void and are kept because what voided them is
    /// the discipline working. The first fails all three gates -- a load
    /// average of 18.9 rising to 43.8, a confidence width of 25% on one arm,
    /// and 159% between two rounds of the other. The second and third fail the
    /// load gate alone, at 17.4 rising to 32.9 and at 22.7. The fourth was
    /// *started* at a load of 5.9 and failed anyway: the machine was back at
    /// 13.9 by the time its arms were emitted and rose to 19.9 during the
    /// first pair, and the arm this turns off answered at widths of 16.8% and
    /// 12.8%. Every one of those four would have been read as a win for one
    /// side or the other, and the fifth says there is no side.
    ///
    /// What made the fifth possible: the script emits both arms itself and
    /// then waits five minutes, so its own build and emission are outside the
    /// window, and it is started only when the one- and five-minute load
    /// averages are both under six, so it begins on a floor rather than on a
    /// dip. Every round prints the load average it was taken under, and a
    /// round above ten is not read.
    ///
    /// The two answers differ in the emitted body and in nothing else, so one
    /// build measures both.
    #[arg(
        long = "machine-native-counted-extension",
        env = "POLYTIME_MACHINE_NATIVE_COUNTED_EXTENSION",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub counted_extension: bool,

    /// Whether a landing one edge reaches keeps what the cache holds.
    ///
    /// A landing is where control can arrive from somewhere else, so the
    /// register file is written and the cache emptied at every one of them.
    /// The emptying is what costs: every read after a landing is a load, and
    /// on the bodies this machine is measured against most of the loads sit
    /// within ten instructions of one.
    ///
    /// A landing only one edge reaches has nobody to agree with. The walk
    /// answers how many edges arrive; where the answer is one, the edge is
    /// either the one that falls into the landing, and then what the cache
    /// holds is exactly what arrives, or a transfer, and then nothing falls
    /// in and the step before it left the cache empty. Neither needs a
    /// write-back and neither needs an emptying.
    ///
    /// A walk that says nothing leaves every landing joined, which makes the
    /// two answers identical rather than one of them wrong.
    ///
    /// Measured on `polyasm-bench-guest`, it is worth **exactly zero bytes**:
    /// the image this on emits is byte-identical to the one this off emits,
    /// fingerprint and all, across 5,582 records. Counting the edge that
    /// *falls into* a landing is what makes it so. A landing is written
    /// because a transfer names it, and almost every one of those also has
    /// the step above it falling in, which is a second edge; a landing with
    /// only the transfer edge is one the step above it jumped away from, and
    /// that jump already emptied the cache, so keeping it is keeping nothing.
    ///
    /// What the same build says is that the landings themselves are not
    /// cheap: emptying the cache at *no* landing at all takes the emitted
    /// bytes from 7,401,802 to 7,299,628, which is 102,174 bytes of
    /// write-back that a landing is where control arrives from elsewhere. So
    /// the write-back is real and it wants agreement between the edges, and
    /// not the absence of one.
    ///
    /// So this is the one handle here whose *selection* cannot stand, and it
    /// is left standing anyway, named rather than measured. The boilerplate
    /// the other handles carry — two answers, one build, two bodies — is what
    /// is false about this one: on this guest the two answers are one body.
    /// Re-taken on a binary certified against a still tree, md5
    /// `82cd5b2956a3d37ebf81399997674a48` over the 2,252 sources the compiler
    /// names as its own, both answers emit 8,527,152 bytes reading
    /// `40bc9425ef2505af15f4847a8f60b08c`, and the relocatable they were each
    /// linked from reads the same as well, so the sameness is the machine's
    /// and not the linker's. In the same fourteen lowerings the control moves
    /// — [`Self::counted_extension`] emits 8,457,520 against 8,527,152 — and
    /// the other five handles each emit two images, so the one image here is
    /// this handle's and not the environment's.
    ///
    /// It is not an artifact of one machine either. Repeated on a second
    /// binary certified the same way, md5
    /// `21b4227d4cce5a22a5787df95dac8008`, whose emitter had moved enough
    /// that every one of the fourteen objects came out a different size —
    /// both answers here emit 8,510,768 bytes rather than 8,527,152 — the
    /// reading is the same reading: one image for this handle, two for each
    /// of the other five, and the control still moving.
    ///
    /// A timing arm cut from two identical images is one image measured twice
    /// under two names, and it will answer with a difference, because two
    /// processes of one program differ. That is the whole reason this is
    /// written down: not that the handle is worth zero, but that no reading
    /// of it on this guest can be worth anything, and a reading taken anyway
    /// would be a number about the floor wearing this handle's name.
    ///
    /// What would make it decidable is a guest carrying a landing that one
    /// edge reaches and that survives to emission. This one does not, for the
    /// reason above: the step that falls in is the second edge almost
    /// everywhere.
    ///
    /// `benchmarks/progressing/agent-alias-handle-image-judge.sh` is what
    /// keeps this honest. It lowers all seven handles both ways from one
    /// source with one certified binary and reads red when any of them emits
    /// one image, so a change that gives this handle a body to time turns the
    /// judge green and a change that quietly flattens another handle turns it
    /// red where it now reads green.
    #[arg(
        long = "machine-native-hold-across-landing",
        env = "POLYTIME_MACHINE_NATIVE_HOLD_ACROSS_LANDING",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub hold_across_landing: bool,

    /// Whether the machine reads back the bytes it already wrote to decide
    /// that a held value still stands, rather than requiring nothing at all
    /// between the write and the read.
    ///
    /// A forwarding permission names a cell a host register already holds.
    /// What the machine owes before it answers an address out of that
    /// register is that nothing since has written it, and the cheapest proof
    /// of that is position: the store ended at the very byte this instruction
    /// begins at, so there is no *since*. That is the proof this machine has
    /// always used and it closes only the reload that stands immediately
    /// after the store.
    ///
    /// On, the machine walks the emission from the store to the instruction
    /// it is spelling, reads each instruction back out of its own bytes, and
    /// asks what each writes. A spelling it cannot take apart, a transfer, a
    /// return, a landing, a write of the carrier or a write of the cell each
    /// end the window and are named where they are found; anything else is
    /// walked past. It is strictly wider than position and never wrong for a
    /// different reason: the refusal is the fall.
    ///
    /// # What it is worth on its own, which is almost nothing
    ///
    /// One image, one binary, the walk's two handles off on both arms: the
    /// whole disassembly holds 4,009,920 instructions with this off and
    /// 4,009,984 with it on, the reads of the register file 1,140,663 against
    /// 1,140,250, and the seats a wider window reaches 156,422 against
    /// 156,009. **Four hundred and thirteen seats**, and it is worth stating
    /// as the small number it is: what the reading-back opens is a *window*,
    /// and almost nothing walks through the window until
    /// [`Self::seat_beyond_first_read`] is on as well. The two are a pair and
    /// one of them alone is not half of it.
    ///
    /// So it is timed as a pair and never quoted alone. Three alternating
    /// rounds on one pinned core, `noop` beside every arm, both settled loads
    /// under six: `malloc-0-uninit-1000-x` reads 106.92, 99.285 and 99.070
    /// nanoseconds with this on by itself against 100.24, 101.71 and 99.234
    /// with it off, bands crossing their own neighbours in both directions.
    /// `malloc-64-uninit-1000-x` reads 169.40 µs against 168.51 and
    /// `copy-4-kib-1000-x` 47.749 against 47.753. By itself it moves nothing.
    ///
    /// # Why it is on all the same
    ///
    /// Because it is the proof the seating handle rests on, and the pair is
    /// what this machine is now lowered with. Turning this one off while the
    /// seating handle stood would leave that handle nothing to seat, since no
    /// address past a row's first is ever adjacent to the store: the two
    /// arrive together and they leave together, and the numbers for the pair
    /// stand at [`Self::seat_beyond_first_read`].
    ///
    /// # What the walking costs where it does nothing
    ///
    /// It walks the emission at every step directed, bounded by one step's
    /// emission because the permission is taken once per step, and the arm
    /// carrying it alone is sixty-four instructions larger than the arm
    /// without it. That is the whole of the cost, and the seating the pair
    /// opens buys it back a hundred and twenty-seven thousand times over.
    #[arg(
        long = "machine-native-vouch-by-reading-back",
        env = "POLYTIME_MACHINE_NATIVE_VOUCH_BY_READING_BACK",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub vouch_by_reading_back: bool,

    /// Whether a forwarding permission reaches past the first address of the
    /// row it was given for.
    ///
    /// The permission names a cell a host register already holds. While the
    /// machine's only proof was that the store ended exactly where this
    /// instruction began, the first address of a row was the only one such a
    /// proof could ever cover, so the permission was *spent* there: a row
    /// whose forwarded operand is its second read paid the reload and the
    /// permission was spent saying so.
    ///
    /// [`Self::vouch_by_reading_back`] is the second proof, and it is what
    /// makes a later address answerable at all: with the bytes between read
    /// back, an address that comes second in a row reaches the cell exactly
    /// when the reads before it left the carrier alone. On, the permission is
    /// read at every address and vouched for there; off, it is spent at the
    /// first, which is what every number this machine recorded before the
    /// reading below was taken with. Off is also what this is with the
    /// reading-back handle off, since no address past a row's first is ever
    /// adjacent to the store.
    ///
    /// # What the pair is worth
    ///
    /// One image, one binary, the walk's two handles off throughout, three
    /// arms: every handle off, the reading-back alone, and both. The whole
    /// disassembly falls from 4,009,920 instructions to 3,882,239, the reads
    /// of the register file from 1,140,663 to 1,016,784, the seats a wider
    /// window reaches from **156,422 to 55,204 — 101,218 of them closed,
    /// 64.7% of the whole** — and the image itself from 19,308,624 bytes to
    /// 18,759,760. With the walk's own widening on as well the seats fall
    /// again to 35,724, which is **120,698 closed, 77.2%**.
    ///
    /// `malloc-64-uninit-1000-x` reads 154.67 µs with both on against 168.51
    /// with them off — **8.2% off the second case** — and the two bands do
    /// not touch: 154.64 to 154.70 against 168.49 to 168.54. `noop` beside
    /// each arm reads 13.313 nanoseconds against 13.293, so what moved was
    /// the case and not the machine under it.
    ///
    /// # Why it is on
    ///
    /// `malloc-0-uninit-1000-x` reads 101.59, 99.128 and 100.99 nanoseconds
    /// with both on against 100.24, 101.71 and 99.234 with them off, three
    /// alternating rounds on one pinned core with both settled loads under
    /// six. The bands cross in both directions, which is the first case
    /// saying it pays nothing for this. `copy-4-kib-1000-x` reads 47.714 µs
    /// against 47.753, the same number.
    ///
    /// So the second case gains a twelfth, the first case and the third pay
    /// nothing, and the image is 548,864 bytes smaller. There is nothing left
    /// for an off arm to be for.
    ///
    /// `benchmarks/progressing/agent-host-window-bare-bench.sh` is the run
    /// that decided both handles, and
    /// `benchmarks/progressing/agent-host-window-on-verify.sh` is what holds
    /// the default to it: the image this tree lowers with nothing handed in
    /// at all has to be the arm that was timed, byte for byte, or the default
    /// and the reading have parted.
    #[arg(
        long = "machine-native-seat-beyond-first-read",
        env = "POLYTIME_MACHINE_NATIVE_SEAT_BEYOND_FIRST_READ",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub seat_beyond_first_read: bool,

    /// Whether a cell read into a host register and written straight back out
    /// of it is spelled, where the cell comes out holding what it held.
    ///
    /// A guest cell is a machine word and a thirty-two bit value fills half
    /// of it, so every row that widens such a value reads the low half — the
    /// read that clears the half above it in the host register — and writes
    /// the whole word back. Where the cell's upper half already stood at
    /// zero, the pair leaves it at zero, which is what it already held: two
    /// instructions, thirteen bytes, one read of the register file and one
    /// write of it, and nothing a reader of the cell can see.
    ///
    /// The image this handle was written against carries **28,265** such
    /// pairs with nothing at all standing between the two rows, out of
    /// 3,871,068 instructions — **28,146** of them a narrow read put back at
    /// the whole width and **119** a whole-width read put straight back,
    /// which is a copy of a register onto itself through memory.
    ///
    /// # What decides each one
    ///
    /// [`::polytime_core::machine::kept`], over the three statements a fold
    /// has to weigh, and never a comparison of the two encodings: the whole
    /// difference between a pair that says nothing and a pair that clears
    /// half a cell is what stood in that half *before*, which no reading of
    /// the two rows can see. This machine answers it out of a seat kept for
    /// every cell of the bank, dropped at every landing, record boundary and
    /// call, and answering *kept* — which refuses the fold — for every cell
    /// it cannot vouch for.
    ///
    /// The 119 whole-width pairs need no such answer and are wound back
    /// wherever they stand, because a whole word put back where it was taken
    /// from leaves every bit of the cell as it found it.
    #[arg(
        long = "machine-native-withdraw-settled-round-trips",
        env = "POLYTIME_MACHINE_NATIVE_WITHDRAW_SETTLED_ROUND_TRIPS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub withdraw_settled_round_trips: bool,

    /// Whether a round trip whose cell comes out cleared is spelled as one
    /// write of nothing into the half above the value.
    ///
    /// # What it is for
    ///
    /// The narrow read put straight back at the whole width, which this tree
    /// plants eleven thousand two hundred and seventy-four of. Winding the
    /// pair back to *nothing* asks what stood above the value before it, and
    /// that is answerable at 8,853 of them while this machine reaches 2,238:
    /// a landing, a call and a record boundary each drop the whole bank to
    /// [`::polytime_core::machine::Seated::Kept`], and the first round trip
    /// of a cell after any of those is refused on an answer nobody has.
    ///
    /// A replacement row that clears the half itself needs no such answer.
    /// [`::polytime_core::machine::kept`] is asked twice over the same three
    /// statements and the second ask carries
    /// [`::polytime_core::machine::Seated::Cleared`] as the folded row, which
    /// is whole for every value of `before`. Two instructions and thirteen
    /// bytes become one and ten, and the load of the cell goes with them.
    #[arg(
        long = "machine-native-clear-upper-half-round-trips",
        env = "POLYTIME_MACHINE_NATIVE_CLEAR_UPPER_HALF_ROUND_TRIPS",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub clear_upper_half_round_trips: bool,

    /// Whether a load of a cell is written down beside a store of one.
    ///
    /// **A slot of its own, and that is the whole of the change.** This
    /// machine was told once to record a carrier at every load as well, and
    /// it was measured a loss: `Dlmalloc::free` gained a hundred and fourteen
    /// file reads, `malloc` four hundred and four, and the object grew five
    /// hundred and forty-eight thousand eight hundred and sixty-four bytes.
    /// The cause was not the idea but one `Option`, which every load
    /// overwrote a still-standing store's window in.
    ///
    /// [`::polytime_core::machine::Sharing`] now states that the two may not
    /// share a slot, and [`::polytime_core::machine::Standing`] says which of
    /// the two a permission was opened by: one resting on the cell alone was
    /// opened by a load and is answered out of the second slot, and every
    /// other permission is answered out of the first exactly as before.
    ///
    /// # What it is for
    ///
    /// A value that arrives in the file rather than being computed. The guest
    /// stack pointer is the whole of the case: `free` reads the cell at
    /// `0xf0` two hundred and sixty-five times more than it writes it and
    /// `malloc` nine hundred and forty-five, both bodies write it with
    /// `subq $imm,disp(%rdi)` — straight into memory, choosing no host
    /// register — and so the store slot stood empty at every one of those
    /// reads and this machine had nothing to offer. The count of windows
    /// closed over those twelve hundred cells was nought.
    #[arg(
        long = "machine-native-record-loaded-cells",
        env = "POLYTIME_MACHINE_NATIVE_RECORD_LOADED_CELLS",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub record_loaded_cells: bool,

    /// The window of instruction bytes a landing is seated at the head of.
    ///
    /// A landing is where a loop turns, so it is the address the front end
    /// fetches from on every turn. What it can hand the back end in the first
    /// cycle of that fetch is what one aligned window of instruction bytes
    /// holds from the landing to the window's end, so a landing that sits
    /// deep inside a window starts every turn with a fetch that carries
    /// almost nothing, and one that sits at a window head starts it with a
    /// fetch that carries the whole width.
    ///
    /// This is the width of that window, and the gap ahead of each landing is
    /// written to seat it. The gap is decoded only by the edge that falls in:
    /// the transfers that reach the landing aim past it, so a loop pays for
    /// it in image bytes and not in a turn.
    ///
    /// The default is [`crate::consts::UNSEATED_WINDOW`], at which every
    /// address is already a window head and no gap is written, so the machine
    /// emits exactly what it emitted before this handle existed. It is a
    /// width and never a switch, because the width the front end hands out is
    /// not the same on every part of this architecture and a handle that said
    /// only on or off would be naming one part's number without saying so.
    ///
    /// The width is refused unless it is a power of two, at the assembler,
    /// where the mask that finds a window head is taken.
    ///
    /// Two things outside this machine have to agree with it or the seating
    /// is a seating inside the code buffer alone: whoever lays the buffer
    /// down has to lay it at a multiple of this width, and whoever sizes the
    /// buffer has to leave room for the gaps.
    #[arg(
        long = "machine-native-landing-window",
        env = "POLYTIME_MACHINE_NATIVE_LANDING_WINDOW",
        default_value_t = crate::consts::UNSEATED_WINDOW,
    )]
    pub landing_window: usize,

    /// Whether the held bank reaches this host's callee-saved registers.
    ///
    /// Six host registers are caller-saved and a body owes nothing for them,
    /// which is why the bank was those six and no more. What that width
    /// cannot do is keep a record's hottest guest registers resident and
    /// still leave four free for the widest step: one resident slot is all
    /// six admit, and one slot pays a load at every entry for a store it does
    /// not save.
    ///
    /// Turning this on adds the callee-saved half, which a body pays for with
    /// a push at its opening and a pop at each of its exits, and which
    /// survives an entry into anything written to this host's own convention.
    /// A record buys it only where [`crate::native`]'s answer to
    /// `Emitter::pressure` says the record names more distinct guest
    /// registers than the volatile half already holds, so a record that could
    /// not fill the wider bank pays nothing at all for it.
    ///
    /// Measured on `polyasm-bench-guest`, with every other flag held: 1,283
    /// bodies grow and 534 shrink for **1,769 more bytes**, the file stores
    /// fall from 270,004 to 262,728 and the loads from 190,170 to 173,572,
    /// which is 23,874 fewer file round-trips. All twenty-nine works answer
    /// three, the sink is 262,144 bytes and the answer file is
    /// byte-identical. `copy-8-1000-x` is 5.1608, 5.1507 and 5.4568 µs with
    /// it off against 4.9513, 4.9586 and 4.9680 µs with it on, which is 3.9%
    /// off the turn.
    ///
    /// It stays off, and it now stays off by measurement rather than for want
    /// of one. Re-measured against the emission [`Self::indexed_add`] settled,
    /// with the eight `malloc` families and the three `copy` families
    /// alternating so no arm holds the machine while the other waits: 1,283
    /// bodies grow becomes 1,317 and 534 shrink becomes 492, for **22,607
    /// more bytes**, and the pushes go from 5,800 to 12,198. The image this
    /// off emits carries fingerprint `6e768fe79a0f86f6` and the one this on
    /// emits `ce35cd8ec36dc6db`; both answer three at all twenty-nine works,
    /// both leave a 262,144-byte sink, and the answer files are identical.
    ///
    /// The `malloc` family does not answer for the wider bank at all.
    /// `malloc-0-uninit-1000-x`, `malloc-0-zeroed-1000-x`,
    /// `malloc-64-zeroed-1000-x`, `malloc-4-kib-uninit-1000-x` and
    /// `malloc-4-kib-zeroed-1000-x` are a wash inside a percent;
    /// `malloc-8-uninit-1000-x` is 84.612, 83.960 and 84.046 µs off against
    /// 85.533, 85.235 and 85.848 µs on, and `malloc-8-zeroed-1000-x` is
    /// 78.650, 78.545 and 78.824 µs against 79.745, 80.196 and 79.920 µs,
    /// which is 1.6% and 1.5% *lost*. `malloc-64-uninit-1000-x`, the name that
    /// pointed both ways, still does: 89.888, 87.181 and 89.342 µs off
    /// against 87.118, 89.684 and 87.479 µs on, two arms whose rounds
    /// interleave. So the contradiction was never a disagreement between the
    /// families; it was one family carrying a mode of its own at a load
    /// average above ten, and it is gone at a load average of four.
    ///
    /// The family that answers is `copy`, and it is split by size.
    /// `copy-8-1000-x` is 3.0093, 2.9865 and 3.0741 µs off against 4.1766,
    /// 3.9516 and 3.9563 µs on, which is 31.5% lost with every round of one
    /// arm above every round of the other; `copy-64-1000-x` is 9.4398, 9.4037
    /// and 9.4541 µs against 10.117, 10.101 and 10.691 µs, 7.4% lost the same
    /// way. `copy-4-kib-1000-x` is the one that gains: 363.16, 434.17 and
    /// 367.53 µs off against 347.86, 348.14 and 354.72 µs on, where the off
    /// arm's own three rounds spread 19.6% and the on arm's spread 2.0%, so
    /// what that pair carries is the ordering, every on round below every off
    /// round, and not the size of the difference.
    ///
    /// What that reverses is this handle's own earlier 3.9%, and the reversal
    /// is the reading: that number was measured with [`Self::indexed_add`]
    /// off. Splitting the add outside the chain already took what the wider
    /// bank was buying `copy-8-1000-x`, and what the wider bank still charges
    /// is the push at the head of a record and the pop at each of its exits.
    /// A body entered a thousand times pays that a thousand times over, and a
    /// body that moves four kilobytes a turn does not notice it.
    ///
    /// That account is what the next reading tests, and it survives it. On
    /// `regex-stage-2`, with the emitter certified against a tree that did
    /// not move while it was being linked — binary md5
    /// `82cd5b2956a3d37ebf81399997674a48` over the 2,252 sources the compiler
    /// calls its own, both arms lowered from one source by it at 8,568,112
    /// bytes on and 8,527,152 off — it is 298,382 ns on against 303,887 ns
    /// off, which is **1.84% off the turn** for turning it on. That is four
    /// rounds of each arm across two passes started fifteen minutes apart on
    /// the sibling pair 20 and 44 pinned together, every one of the eight
    /// bands inside 0.08% of its own median, every on round below every off
    /// round, and 5,505 ns between the arms against 1,490 ns either arm spans
    /// against itself. It is the largest and the cleanest reading any handle
    /// of this machine has on this body.
    ///
    /// The pair of passes that account was waiting for has now been spent, on
    /// four bodies entered a thousand times a turn beside the three entered
    /// once, one alternating pair on one certified binary, on a settled load
    /// of 1.92 and 1.98 with the sibling pair 20 and 44 pinned whole. **The
    /// account does not survive it.** The sign is not a property of how often
    /// a body is entered, because it splits inside both classes. Among the
    /// bodies entered a thousand times, `copy-8-1000-x` reads 8.73% off the
    /// turn for turning this on while `copy-64-1000-x` reads 1.51% against
    /// it; among those entered once, `epipe-stage-1` at 1.83% and
    /// `regex-stage-2` at 1.77% favour it while `noop` reads against it by a
    /// margin its own round to round spread very nearly swallows. Two of the
    /// seven, `malloc-8-zeroed-1000-x` and `malloc-64-uninit-1000-x`, run in
    /// two modes wide enough that the floor cannot tell the arms apart at all.
    ///
    /// So the default stays off, and the reason is now the reading rather than
    /// the account: three bodies read one way and two the other, and a handle
    /// whose sign changes from body to body has no right default at all. It
    /// belongs to whatever picks per body.
    ///
    /// What the body is choosing on has not been counted. The cleanest
    /// contrast is `copy-8-1000-x` against `copy-64-1000-x` — one body family,
    /// one entry count, opposite signs, each clearing its own round to round
    /// spread by more than three times — and neither entry count nor the count
    /// of file operands the emission spends explains it, since the first
    /// narrows none and wins while the second narrows four and loses. Naming
    /// the axis from these times alone would be a guess. The next reading
    /// counts where the push and the pop actually stand in the two emitted
    /// bodies instead of reasoning about where they ought to.
    ///
    /// The two answers differ in the emitted body and in nothing else, so one
    /// build measures both.
    #[arg(
        long = "machine-native-preserved-bank",
        env = "POLYTIME_MACHINE_NATIVE_PRESERVED_BANK",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub preserved_bank: bool,

    /// Whether a write-back is narrowed to the registers a reader exists for.
    ///
    /// A walk that reaches this machine answers, at every point control can
    /// leave, which guest registers a later step may still read. A held
    /// register outside that answer is written back for nobody, so turning
    /// this on drops the store and turning it off writes every held register
    /// back whatever the walk said.
    ///
    /// The two answers differ in the emitted body and in nothing else, so one
    /// build measures both. A walk that says nothing leaves every register
    /// named, which makes the two answers identical rather than one of them
    /// wrong.
    ///
    /// The default is on, and it is on by measurement and not by argument.
    /// It stood off because turning it on miscompiled: `epipe-stage-1` of
    /// `polyasm-bench-guest` answered zero under `run` and died of an illegal
    /// instruction under `bench`. That is gone. On the same image, with every
    /// other flag held, this on compiles 5,582 of 5,582 records, shrinks
    /// 1,371 bodies and grows 7 for **135,937 fewer bytes**, takes the file
    /// stores from 270,004 to 250,358 and leaves the loads at 190,170 against
    /// 190,207, and answers `run` and `bench --oneshot` with zero. All
    /// twenty-nine works answer three, the sink is 262,144 bytes, and the
    /// whole answer file is byte-identical to the one this off produces.
    ///
    /// It is faster by the same measurement: `copy-8-1000-x` is 5.0777,
    /// 5.1088 and 5.1363 µs with it off against 3.8431, 3.9667 and 3.8784 µs
    /// with it on across three alternating rounds of one binary, which is
    /// 24.0% off the turn; `malloc-64-uninit-1000-x` is 91.347 and 95.506 µs
    /// against 86.629 and 87.539 µs in the two rounds whose confidence band
    /// stayed inside one percent.
    ///
    /// What is *not* named is why the illegal instruction went away. The
    /// answer file being identical across all twenty-nine works says the set
    /// this reads is right on everything measured here, and says nothing
    /// about what made it right. The disappearance itself reproduces: with
    /// this at its default and [`Self::resident_bank`] off, all twenty-nine
    /// works answer zero and the sink is 262,144 bytes, and `epipe-stage-1` is
    /// among them. So what is missing is a name and not a repeat.
    ///
    /// Re-read on a body that is not `copy-8-1000-x` and on a binary
    /// certified against a still tree — md5
    /// `82cd5b2956a3d37ebf81399997674a48`, both arms lowered from one source
    /// by it at 8,527,152 bytes on and 8,592,688 off — `regex-stage-2` is
    /// 304,390 ns on against 306,957 ns off across two passes on the sibling
    /// pair 20 and 44, which is 0.84% and not the 24.0% `copy-8-1000-x`
    /// answered. Both readings point the same way and the sizes are what
    /// differ: the 2,567 ns between the arms is five times the 470 ns either
    /// arm spans against itself, so the direction here is settled while the
    /// magnitude is a fact about the body and not about the handle. A body
    /// that reads guest state a few times a turn cannot be charged much for
    /// stores it does not make.
    #[arg(
        long = "machine-native-live-write-back",
        env = "POLYTIME_MACHINE_NATIVE_LIVE_WRITE_BACK",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub live_write_back: bool,

    /// Whether one cell of a record's own frame is held in a host register
    /// for as long as the record lasts.
    ///
    /// A walk answers which cell, and answers nothing wherever it cannot show
    /// that the record is the cell's only reader: the frame is opened once,
    /// every address into it is the stack pointer and a number, and nothing
    /// formed that way leaves the body. With that shown, a host register
    /// stands for the cell and every read of it is a register read and every
    /// write a register write, so a counter a loop carries costs no memory at
    /// all between the points where control leaves the body.
    ///
    /// It is written back before every one of those points, an entry, a
    /// return and a trap, and read again after an entry, because the callee
    /// owns the register it stood in. It is *not* written back at a landing
    /// or a branch, which is what makes a loop carry it: the register stands
    /// for the cell on every path of the record, so an arriving edge finds it
    /// holding what the cell holds whichever way it came.
    ///
    /// The register comes out of the held bank, which is one fewer for guest
    /// registers while the record lasts. The two answers differ in the
    /// emitted body and in nothing else, so one build measures both.
    ///
    /// The default is on. `copy-8-1000-x` of `polyasm-bench-guest` measures
    /// 3.0923 µs with it off and 2.4770 µs with it on inside one run of one
    /// binary, and 3.2719 µs against 2.4827 µs in the next, every other flag
    /// held; the body it answers for grows from 171 instructions to 179 and
    /// from 825 bytes to 852, because the two instructions it takes out sit
    /// in the loop and the eight it puts in sit at the entry, the write-backs
    /// and the reads that follow them. All twenty-nine works answer what they
    /// answer with it off.
    ///
    /// On `regex-stage-2`, with the emitter certified against a still tree —
    /// md5 `82cd5b2956a3d37ebf81399997674a48`, both arms lowered from one
    /// source by it at 8,527,152 bytes on and 8,518,960 off — it is 304,653 ns
    /// on against 306,103 ns off across two passes on the sibling pair 20 and
    /// 44, which is 0.48%. The 1,450 ns between the arms is four times the
    /// 340 ns either arm spans against itself, so the direction holds here
    /// too, on the narrowest arm-to-arm spread of any handle this body
    /// separates. This is the handle whose account is a loop counter, and a
    /// body whose loop carries little pays little for one.
    #[arg(
        long = "machine-native-promote-frame-cell",
        env = "POLYTIME_MACHINE_NATIVE_PROMOTE_FRAME_CELL",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub promote_frame_cell: bool,

    /// Whether a record keeps its hottest guest registers in host ones
    /// throughout.
    ///
    /// A held register stands for a guest one at a *point*, so a landing has
    /// to write the file and empty the cache: an edge arriving from somewhere
    /// else finds the host register holding whatever its own path left. That
    /// write-back is the largest single thing this machine emits, and the
    /// loop behind every landing reads back out of memory once a turn
    /// everything it carries.
    ///
    /// A register held for the whole record has no such point. The placement
    /// is the record's, so every edge into every landing agrees about it
    /// without anything computing the agreement, and the landing owes the
    /// file nothing at all. What it still owes is a write-back wherever
    /// somebody else reads the file, which is a call, a computed call, a host
    /// operation, a return and a trap, and a read back after the ones control
    /// returns from.
    ///
    /// The bank comes out of the held registers, so the record has that many
    /// fewer to allocate from point to point, and it is bounded by the floor
    /// a three-operand step needs. The two answers differ in the emitted body
    /// and in nothing else, so one build measures both.
    ///
    /// It stays off, and it is not a collision with a wider bank: this handle
    /// alone miscompiled, and what miscompiled was not the placement but one
    /// bit of bookkeeping. Whether a slot is written since it was loaded is a
    /// fact about *one* path, and a landing is reached by paths the emitter
    /// did not walk to get there. The slots allocated from point to point
    /// survive that, because a landing empties them outright and nothing
    /// below believes anything about them; the bank is emptied by nothing at
    /// all, which is the whole of what it is, so the emitter carried its own
    /// path's flags straight across a transfer it was not the source of. A
    /// slot another edge left holding something the file had never been told
    /// about was believed clean, the handover before the next call wrote
    /// nothing for it, and the call read the stale cell. In
    /// `RegexBuilder::new` that cell held the length of a `&str`, which is
    /// what `capacity_overflow` was answering about. Every landing now marks
    /// every resident slot dirty, and the two regex names run.
    ///
    /// A second thing had to be named with it, and it is a hole this off had
    /// as well. A fixed-register step names the register file itself rather
    /// than this cache, because the host's encoding names the registers and
    /// the step does not get to choose them: a division wants the quotient
    /// pair, a variable shift its count register, a widening multiply and a
    /// doubled-width sum the same pair, an indivisible access three of its
    /// own, and a lane shift reads its count out of the integer file. Each of
    /// them spills first, and a spill leaves the bank holding, so each read a
    /// stale cell for an operand the bank stood for and wrote its answer into
    /// a cell no reader below looks at. Those steps now publish what they are
    /// about to read and take back what they wrote.
    ///
    /// The default is on, and it is on by measurement. On `polyasm-bench-guest`
    /// with every other flag held and one `.poly` serving both answers,
    /// 5,008 of 5,008 records compile and 0 are refused either way; the
    /// emission goes from 7,083,961 bytes to 7,209,036 and the object from
    /// 8,222,632 to 8,345,512. Twenty-nine of twenty-nine names run under
    /// `bench` on both arms, the two name sets are equal, both exit zero and
    /// the sink is 262,144 bytes.
    ///
    /// It is faster on eight of the nine names it is measured on, in the
    /// round where both arms held every confidence band inside half a
    /// percent: `epipe-stage-1` 2.4709 against 2.1383 µs,
    /// `malloc-0-uninit-1000-x` 13.342 against 12.142 µs,
    /// `malloc-0-zeroed-1000-x` 13.016 against 12.288 µs, `regex-stage-1`
    /// 145.98 against 137.98 µs, `regex-stage-2` 348.17 against 341.02 µs,
    /// `noop` 19.022 against 18.485 ns, `malloc-0-uninit` 44.870 against
    /// 43.771 ns and `malloc-0-zeroed` 45.457 against 45.393 ns. The ninth,
    /// `epipe-stage-2`, is 5.3841 against 5.3945 ms, which is a tie. The next
    /// round repeats the two largest: `epipe-stage-1` 2.5214 against 2.1387
    /// µs and `regex-stage-1` 147.45 against 138.04 µs.
    ///
    /// What the whole-image count said is still true and is no longer the
    /// ceiling it was read as. This guest holds far more landings than call
    /// sites, so a residency does trade stores at the landings for loads
    /// after the calls, and the average over the image moves the wrong way.
    /// What the names say is that the average is not the shape of any loop in
    /// the image: a loop with no call in its body pays none of the loads and
    /// keeps all of the stores it saved.
    /// # What the six names answered
    ///
    /// It stood at nothing until the six names it was written for read
    /// faster with it than without, and until this the sixth and third of
    /// them could not read at all: `malloc-4-kib-uninit-1000-x` and
    /// `malloc-4-kib-zeroed-1000-x` stopped on an invalid opcode six times
    /// out of six, because the frame `Dlmalloc::malloc` opens writes the
    /// seated cell and the read-back stood at the next reader rather than at
    /// the write, so the request-size test three instructions later carried
    /// the elder stack pointer down the large-request road. That is
    /// [`crate::arch::x86_64::Assembler::freshen`]'s and it is closed.
    ///
    /// Measured after it, three alternations a name, one `.poly` and one
    /// host serving both arms, `noop` carried as the control at 13.2 ns on
    /// both: `malloc-4-kib-uninit-1000-x` 143.26 against 141.59 µs,
    /// `malloc-64-uninit-1000-x` 145.58 against 144.45, `malloc-8-uninit-
    /// 1000-x` 143.08 against 142.06 and `malloc-4-kib-zeroed-1000-x` 310.92
    /// against 310.12, no band of an arm crossing a band of the other in any
    /// of the four. `malloc-64-zeroed-1000-x` is 154.39 against 154.44,
    /// which is a tie inside every band, and `malloc-8-zeroed-1000-x` is
    /// 153.55 against 153.87, which is the one name it does not win and the
    /// bands cross there.
    ///
    /// Both hot bodies take the seat once the offer is ordered by
    /// [`::polytime_core::machine::Seat::unwritten`] before touches:
    /// `Dlmalloc::malloc` goes from 9,017 instructions and 4,448 file
    /// touches to 9,020 and 3,505, and `Dlmalloc::free` from 2,799 and 1,334
    /// to 2,804 and 1,073 — eight instructions bought one thousand two
    /// hundred and four reads of the file, and guest register thirty is
    /// reached 949 and 269 times against 6 and 8.
    ///
    /// So it is on. Three alternations a name, one `.poly` and one host
    /// serving both arms, `noop` carried as the control and flat at 13.26 ns
    /// on both: `malloc-64-uninit-1000-x` 145.62 against 141.02 µs,
    /// `malloc-8-uninit-1000-x` 143.36 against 138.12, `malloc-4-kib-uninit-
    /// 1000-x` 143.33 against 138.37, `malloc-64-zeroed-1000-x` 155.42
    /// against 151.35, `malloc-8-zeroed-1000-x` 153.42 against 148.88 and
    /// `malloc-4-kib-zeroed-1000-x` 311.03 against 306.79. Six of six
    /// faster, and no band of either arm crosses a band of the other in any
    /// of the eighteen rounds.
    ///
    /// Instructions per iteration go the other way by a tenth to nine tenths
    /// of a percent, which is what the arrangement is: the two bodies spell
    /// the same count and read the file a quarter less, and the time is the
    /// reads.
    #[arg(
        long = "machine-native-resident-bank",
        env = "POLYTIME_MACHINE_NATIVE_RESIDENT_BANK",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub resident_bank: bool,

    /// Whether a call site names how far into the guest file the body it
    /// enters reaches, so a seat holding a cell past that owes it nothing.
    ///
    /// # What is paid without it
    ///
    /// A seated cell the record writes is written back at every leaving and
    /// read back at every return, and both counts are per seat and not per
    /// reader. That is [`::polytime_core::machine::housed`]'s answer and it
    /// is the widest one there is: it holds a call to be a body that reads
    /// the whole register file, so a seat holding guest register five is
    /// written out and read back around a call of two arguments that names
    /// register zero and register one and nothing above them.
    ///
    /// The bound is not guessed here. Every direct entry this machine writes
    /// moves the caller's arguments into the file itself, one row a register,
    /// so the number of registers the callee reads is the number of arguments
    /// the row carries and the rows spelled beside the call say it. An
    /// indirect entry and an entry into the host name nothing and are
    /// answered [`::polytime_core::machine::Reader::Whole`], which is what
    /// [`::polytime_core::machine::owed`] answers
    /// [`::polytime_core::machine::housed`] arm for arm.
    ///
    /// # The two holes a narrowing falls into
    ///
    /// The first is paying narrowly and reading back widely. A cell left
    /// unwritten because the callee could not name it is a cell holding the
    /// elder value, and a return that read it back would load that elder
    /// value over the register holding the true one —
    /// `malloc-4-kib-uninit-1000-x` and `malloc-4-kib-zeroed-1000-x` both
    /// answered 139 that way. It is closed by the shape and not by care:
    /// [`crate::arch::x86_64::Assembler::settling`] carries the reader from
    /// the leaving to the return, and no site names it twice.
    ///
    /// The second is forgiving a debt over a register the leaving destroys.
    /// A forgiven debt leaves the true value in the register alone, which is
    /// only a place where the platform makes the body entered give the
    /// register back. [`crate::arch::x86_64::RESIDENCE`] holds five such and
    /// one that is not, and the one that is not keeps paying whatever the
    /// reader reads — [`crate::arch::x86_64::narrowable`].
    ///
    /// # The two cells no bound may forgive
    ///
    /// A bound counts the registers the callee's *arguments* occupy, and two
    /// kinds of cell stand above that count and are read by every body there
    /// is: [`::polyasm_format::executable::STACK_POINTER`], which a body reads
    /// to open its own frame and which is the cell both hot bodies of this
    /// image read most, and the bank
    /// [`::polyasm_format::saved::naming`] carves out of the file's upper
    /// half, where a callee that promises to preserve a register reads the
    /// cell to save it. Both keep paying —
    /// [`crate::arch::x86_64::forgiving`] — and what a bound reaches is the
    /// working half below the bank and above the arguments, which is where
    /// the five write-backs a call of this image spells actually stand.
    ///
    /// # What it answered, and why it stands at nothing
    ///
    /// It works, and the image it builds does not run. One host and one
    /// `.poly` serving both arms, the arm with this off building bit for bit
    /// the image the default builds: the object goes 18,898,928 to
    /// **18,145,264** bytes, instructions 4,565,437 to **4,370,615**, file
    /// touches 965,307 to **773,483** — a fifth of every one the image has —
    /// and the six seats are written back 215,425 against **126,868** times
    /// and read back 202,460 against **113,903**. The two counts fall by
    /// **exactly** 88,557 each, which is
    /// [`crate::arch::x86_64::Assembler::settling`] holding: a payment
    /// forgiven is a reading forgiven, one for one, with no site able to name
    /// the reader twice.
    ///
    /// And **every** name answers 139 with it on — `noop` included, which
    /// enters nothing of its own — where every one of them answers with it
    /// off what it answers today. So the two guards above are not the whole
    /// of what a bound may not forgive.
    ///
    /// The third is one they were the wrong shape to catch. A bound counts
    /// what the callee **reads**, and a call is two crossings: the arguments
    /// going in and the answer coming back. The answer comes back in the
    /// file's lowest registers, `R0` first, which are below the bank, are not
    /// the stack pointer, and stand *above* the argument count of every call
    /// taking fewer arguments than it answers values. A seat holding `R0`
    /// across a call of no arguments is therefore forgiven its write-back and
    /// its read-back both, and what the record reads after the call is the
    /// value it held *before* it rather than the one the callee answered.
    ///
    /// [`::polyasm_format::answer::answered`] is the count of that, and it is
    /// the one [`::polytime_core::machine::Reader`] is documented against for
    /// the return direction and that this never asked for. A narrowing that
    /// does not ask it hands every caller in the image its own elder answer,
    /// which is what the sixteen names read.
    ///
    /// So this stands at nothing, and what it needs is named rather than
    /// guessed: the reader a call site hands
    /// [`crate::arch::x86_64::Assembler::leaves`] has to be the wider of what
    /// the callee's arguments occupy and what its answer occupies, and never
    /// the first alone.
    ///
    /// # Why the widening cannot be written here
    ///
    /// [`::polyasm_format::answer::answered`] is asked over the *callee's*
    /// returns, and this machine is never handed them. It holds bytes, a
    /// linear memory and a register file; the entry directive
    /// [`::polytime_core::machine::Called`] carries a record number and where
    /// the placement put it and nothing about what that record answers, and
    /// the rows themselves carry the arguments alone. A machine that invented
    /// a ceiling for the answer would be spelling a fourth statement of a
    /// width the format already answers, which is the guess this tree keeps
    /// refusing.
    ///
    /// The bound therefore has to arrive from the walk, which holds the image
    /// and can ask [`::polyasm_format::answer::answered`] of the callee — one
    /// more field beside [`::polytime_core::machine::Called::record`], or a
    /// [`::polytime_core::machine::Reader`] handed down whole. Until it
    /// arrives every call site here answers
    /// [`::polytime_core::machine::Reader::Whole`], which is what
    /// [`::polytime_core::machine::owed`] answers
    /// [`::polytime_core::machine::housed`] arm for arm, and the three guards
    /// that are already right — the caller-saved seat, the stack pointer and
    /// the saved bank — stand ready for it.
    #[arg(
        long = "machine-native-narrow-call-readers",
        env = "POLYTIME_MACHINE_NATIVE_NARROW_CALL_READERS",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub narrow_call_readers: bool,

    /// Whether a call site pays what its seats owe the file once, at the
    /// transfer, rather than once before it forms the callee's arguments and
    /// once again there.
    ///
    /// # What the second payment is
    ///
    /// A row that enters another record with arguments is two leavings in
    /// this emitter: one written where the row opens and one written at the
    /// transfer. Only the second is a leaving. What stands between them is a
    /// load and a store a register, both written by this machine, both into
    /// the file both sides read, and no road out of them reaches a body that
    /// could read a cell.
    ///
    /// [`crate::arch::x86_64::Assembler::settles`] is not asked whether it
    /// has already paid, so both write out every seat holding a value its
    /// cell does not. Counted over the standing image, the six registers of
    /// [`crate::arch::x86_64::RESIDENCE`] are written back two hundred and
    /// thirty-five thousand nine hundred and ninety-four times against
    /// thirty-one thousand and sixty-nine calls — seven and a half a call,
    /// where six is the whole bank and one call is one leaving.
    ///
    /// # What the first payment bought
    ///
    /// Staleness, and staleness is a cost here rather than a gain. The
    /// leaving marks every seat stale, so the argument rows behind it read
    /// the file instead of the register they could have been served from.
    /// With it gone [`crate::arch::x86_64::Assembler::residing`] answers the
    /// argument rows the same way it answers every other row: a seat holding
    /// a value the cell does not is named in the operand byte and paid once
    /// at the transfer, and a seat that mirrors its cell is dropped at a
    /// write and the store goes to the file, which is where the callee reads
    /// its argument from.
    ///
    /// # What the two arms answered
    ///
    /// One host and one `.poly` serving both, the arm that pays twice built
    /// bit for bit the image the default builds today. The image goes from
    /// 19,005,424 bytes to 18,898,928 and from 4,582,276 instructions to
    /// 4,565,437; the six registers of [`crate::arch::x86_64::RESIDENCE`] are
    /// written back 235,994 times against 215,425, and read back 202,460
    /// times on **both** — the payment falls and nothing is read in its
    /// place. One thousand and thirty-three bodies of five thousand five
    /// hundred and eight change, and `Dlmalloc::malloc` and `Dlmalloc::free`
    /// are byte for byte the same size on the two arms, because one calls
    /// nothing and the other calls once.
    ///
    /// Every name answers the same on both arms: `noop`,
    /// `yield-now-by-host`, `yield-now-by-guest`, `copy-8`, `copy-64`,
    /// `copy-4-kib`, `epipe-stage-1`, `malloc-0-uninit` and the six
    /// `malloc-*-1000-x` all answer nothing, and `regex-stage-1` and
    /// `regex-stage-2` answer 139 on both, which is what they answer with
    /// this off. `epipe-stage-2` does not come back on either arm.
    ///
    /// # Why the six say nothing about it
    ///
    /// Because none of them has anything for it to win. `Dlmalloc::malloc`
    /// calls nothing at all and `Dlmalloc::free` calls once, so the two
    /// bodies the six names spend their time in are byte for byte the same
    /// on both arms and all the six can read is where the image put them.
    /// Three alternations of `malloc-64-uninit-1000-x` read 108.90, 109.00
    /// and 108.98 µs paying twice against 109.05, 109.17 and 109.06 paying
    /// once, and `malloc-8-uninit-1000-x` reads 109.26, 109.34 and 109.32
    /// against 107.11, 106.78 and 106.75. A name cannot be two and a third
    /// per cent faster and a tenth slower for the same bytes, so both
    /// figures are the placement and neither is this option's.
    ///
    /// # What the name that calls answered
    ///
    /// `epipe-stage-1`, three alternations, one host and one `.poly` serving
    /// both, the arm that pays twice building bit for bit the image the
    /// default builds today:
    ///
    /// | | twice | once |
    /// |---|---|---|
    /// | 1 | 629.93 ns | 623.03 ns |
    /// | 2 | 637.30 ns | 622.92 ns |
    /// | 3 | 629.56 ns | 622.71 ns |
    ///
    /// The lowest bound any arm of the first reached is 629.48 and the
    /// highest any arm of the second reached is 623.07, so no band of either
    /// crosses a band of the other in any of the three, and the means are
    /// 632.26 against 622.89 — one and a half per cent. The arm that pays
    /// once is also the steadier of the two by a factor of twenty: it spans
    /// 622.71 to 623.03 where the other spans 629.56 to 637.30.
    ///
    /// The `noop` control moved with it and has to be said: 12.603 against
    /// 12.447 ns, one and two tenths per cent the same way. That is a tenth
    /// of a nanosecond on a body that makes no call at all, so it is the
    /// placement moving, and what it says is that of the one and a half per
    /// cent here some part is placement and the rest is the payment. What is
    /// not placement is that every reading of one arm stands below every
    /// reading of the other over three alternations, which is the judgement
    /// this tree makes, and that the removed instructions are stores no
    /// reader of the file could ever have read.
    #[arg(
        long = "machine-native-settle-once-a-call",
        env = "POLYTIME_MACHINE_NATIVE_SETTLE_ONCE_A_CALL",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub settle_once_a_call: bool,

    /// Whether a record leaves the last seat of an odd bank empty, so the
    /// registers it pushes leave the host stack on the boundary without a
    /// word spent to put it there.
    ///
    /// # What the last seat of an odd bank costs
    ///
    /// Three instructions become five. A seat of
    /// [`crate::arch::x86_64::RESIDENCE`] the platform makes the callee give
    /// back costs a load at the record's head, a push where it opens and a
    /// pop where it returns; and a record that pushed an odd number of them
    /// stands eight bytes off the boundary the platform requires at a call,
    /// so [`crate::arch::x86_64::Assembler::aligns`] pushes a word carrying
    /// nothing and [`crate::arch::x86_64::Assembler::restores`] pops it back.
    ///
    /// Both hot bodies of this image are that record, and they are entered
    /// two thousand times by every one of the six names. Each opens with one
    /// load into the caller-saved seat, then five pushes and five loads into
    /// the bank, then `push %r11` — eighteen instructions of residence at
    /// every entry and exit, of which five are the last seat's.
    ///
    /// # Why the last one and not some other
    ///
    /// Because the walk already ranked them. The offer arrives worth first,
    /// [`::polytime_core::machine::Seat::unwritten`] before
    /// [`::polytime_core::machine::Seat::touches`], so the seat left empty
    /// here is the cheapest one the record offered. Nothing is weighed and no
    /// threshold is invented: what is asked is the parity of the bank, which
    /// [`crate::arch::x86_64::owing`] answers off the pool itself.
    ///
    /// # What it answered, and why it stands at nothing
    ///
    /// It spends what it was written to spend and buys the wrong thing. One
    /// host and one `.poly` serving both arms, the arm with this off building
    /// bit for bit the image the default builds: the object goes 18,898,928
    /// to 18,620,400 bytes, `Dlmalloc::malloc` 9,227 to **9,165**
    /// instructions and `Dlmalloc::free` 2,937 to **2,914**, the push and pop
    /// count of each falls by four and the padding word disappears from both.
    /// Every name answers on the even arm exactly what it answers on the odd
    /// one.
    ///
    /// And the file traffic of the two bodies goes **up**: `Dlmalloc::malloc`
    /// from 978 touches to **1,397** and `Dlmalloc::free` from 225 to
    /// **350** — three sevenths and five ninths more. The seat left empty was
    /// carrying four hundred and nineteen reads of the file in `malloc`
    /// alone, and the six names enter it a thousand times each, so what the
    /// parity saves in five instructions an entry it spends four hundred
    /// times over in accesses. Both bodies also grow rather than shrink —
    /// `malloc` by a hundred and thirteen bytes and `free` by four hundred
    /// and seven — because a row against memory is longer than the same row
    /// against a register.
    ///
    /// It is the arrangement's own rule read backwards. **Fewer instructions
    /// with more loads is slower**, and the last seat of six is last only in
    /// the walk's ordering: last of six is still worth far more than the five
    /// instructions the parity charges it. It was not timed, because a
    /// counted loss of that size in both hot bodies is the answer.
    #[arg(
        long = "machine-native-even-resident-bank",
        env = "POLYTIME_MACHINE_NATIVE_EVEN_RESIDENT_BANK",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub even_resident_bank: bool,

    /// Whether an access through the guest's linear memory names the memory's
    /// base and the guest's own address together in one operand byte, rather
    /// than adding the first into the second and then reaching through it.
    ///
    /// # What is spelled without it
    ///
    /// A guest's address is an offset into the memory this host lent it, so
    /// every access is that offset plus the base the memory stands at, and
    /// this machine spells the plus:
    ///
    /// ```text
    /// mov <base cell>(%rdi),%eax   ; the guest's address, narrow
    /// add %rsi,%rax                ; plus the base of the linear memory
    /// mov ...(%rax),%eax           ; the access
    /// ```
    ///
    /// The processor forms that address in one operand byte — a base, an
    /// index and a displacement — and
    /// [`crate::arch::x86_64::Assembler::indexed_address`] already spells it,
    /// which is what the frame rows use.
    ///
    /// # What the fold takes away, and why nothing needs it
    ///
    /// The addition leaves two things behind: the sum, in the register that
    /// held the offset, and the flags. Neither is read — the register is
    /// overwritten by the access one instruction later where the row loads,
    /// and dead at the row's end where it stores. So this asks nothing of the
    /// walk and vouches for nothing; the offset is loaded narrow into a whole
    /// register either way, and an index the processor reads whole is the
    /// same number the addition added. It is the half of the indexed spelling
    /// that needs no fact — the other half, dropping the narrowing move as
    /// well, needs the guest's own width for the cell and that is the walk's
    /// to state.
    ///
    /// Counted over the standing image, `add %rsi,%rax` and `add %rsi,%r11`
    /// stand 1,354 times in `Dlmalloc::malloc` and 402 in `Dlmalloc::free`,
    /// which is 14.7% and 13.7% of the two bodies. Of `malloc`'s, 764 are
    /// followed by the four-byte load and 580 by the four-byte store this
    /// reaches from today.
    ///
    /// **Not the general fold.** Folding every load and store into a
    /// base-index pair was measured at three and an eighth times the burden
    /// and is a defeated arm. This is two rows of a hundred and forty-five,
    /// picked because the standing image spells them and not because the
    /// shape is general.
    ///
    /// # What it answered
    ///
    /// One host and one `.poly` serving both arms, the arm with this off
    /// building bit for bit the image the default built before it. The two
    /// hot bodies lose instructions and pay nothing for them:
    ///
    /// | | added | indexed |
    /// |---|---|---|
    /// | `Dlmalloc::malloc` | 9,227 | **7,885** |
    /// | `Dlmalloc::free` | 2,937 | **2,536** |
    /// | `malloc` file touches | 978 | 979 |
    /// | `free` file touches | 225 | 225 |
    /// | `malloc` bytes | 35,326 | **32,644** |
    /// | `free` bytes | 11,053 | **10,251** |
    /// | object | 18,898,928 | **18,178,032** |
    ///
    /// Fourteen and a half per cent of one body and thirteen and seven tenths
    /// of the other, with the file read exactly as often as before — one
    /// touch more in `malloc` and none in `free`. Every arrangement before
    /// this one traded the two against each other; this one does not, because
    /// what it removes is an addition that reached no memory at all.
    ///
    /// And the time follows the count. `malloc-64-uninit-1000-x`, three
    /// alternations:
    ///
    /// | | added | indexed |
    /// |---|---|---|
    /// | 1 | 109.06 µs | 95.074 µs |
    /// | 2 | 109.63 µs | 95.072 µs |
    /// | 3 | 109.17 µs | 95.118 µs |
    ///
    /// The lowest bound any arm of the first reached is 109.03 and the
    /// highest any arm of the second reached is 95.308, so no band of either
    /// crosses a band of the other in any of the three, and the means are
    /// 109.29 against 95.088 — **thirteen per cent**.
    ///
    /// `malloc-8-uninit-1000-x` answers the same, three alternations: 106.79,
    /// 106.70 and 106.72 µs against 94.583, 94.982 and 95.228, lowest bound
    /// 106.65 against highest 95.499, no band crossing — **eleven per cent**.
    ///
    /// The `noop` control moved the **other** way, 12.434 against 12.692 ns,
    /// two and a tenth per cent against this arm. A control that moves
    /// against the change is what says the change is not the placement: the
    /// placement favours the arm that pays the addition, and the arm that
    /// folds it wins by thirteen per cent regardless.
    ///
    /// Every name answers on both arms what it answers today, `regex-stage-1`
    /// and `regex-stage-2` at 139 on both and the other fourteen at nothing.
    ///
    /// # The arm this reopens, and the reading that settled it
    ///
    /// This fold had been emitted and measured before, and it lost: the
    /// canary that held the addition carried
    /// `malloc-0-uninit-1000-x` at 348 ns folded against 224 added, and the
    /// reason given was that a load whose address comes out of another load
    /// is reached one cycle sooner when the address is one register and a
    /// displacement.
    ///
    /// That reason is about a **dependent load**, and it was true of a
    /// machine with no residence, where the index folded was a register
    /// loaded out of the file one instruction earlier. The index folded here
    /// is a seat: [`crate::arch::x86_64::RESIDENCE`] holds the guest's hot
    /// cells in host registers from the record's opening, so there is no load
    /// for the fold to depend on. A dependent load and a live register are
    /// not the same address.
    ///
    /// So the name that judged it was read again on **this** machine, one
    /// host and one `.so` a side with no re-bake between arms:
    /// `malloc-0-uninit-1000-x` answers **105.16 and 105.14 ns adding against
    /// 105.10 and 105.13 folding**, bands overlapping — a tie, and 348
    /// against 224 does not reproduce. `noop` is flat, 12.435 against 12.441.
    /// The earlier figure was that machine's fact and does not stand on this
    /// one; the canary now holds the fold and carries this reading.
    #[arg(
        long = "machine-native-index-linear-accesses",
        env = "POLYTIME_MACHINE_NATIVE_INDEX_LINEAR_ACCESSES",
        default_value_t = true,
        action = ::clap::ArgAction::Set
    )]
    pub index_linear_accesses: bool,
}

impl Default for NativeMachineOptions {
    /// Answers what the environment says, which is what the command line
    /// would have answered had it been given nothing.
    #[inline]
    fn default() -> Self {
        Self::from_env()
    }
}

impl NativeMachineOptions {
    /// Reads every option from the environment alone.
    #[inline]
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "native_machine_from_env",
        level = tracing::Level::INFO,
        skip(),
    ))]
    pub fn from_env() -> Self {
        Self::parse_from([env!("CARGO_PKG_NAME")])
    }
}
