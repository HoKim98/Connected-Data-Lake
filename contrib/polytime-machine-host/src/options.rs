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
    /// of `demo-guest-yield` answer three, the sink is 262,144 bytes, `run`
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
    /// The gate is what turned the default on, and it is on by measurement.
    /// The family that paid stops paying: `malloc-64-uninit-1000-x` is 86.581,
    /// 88.083 and 86.510 µs with it off against 87.098, 86.963 and 86.625 µs
    /// with it on, which is the 6.5% gone and 0.4% left in its place, on a
    /// load average that fell from 4.05 to 3.20 across the run. The family
    /// that was paid keeps being paid: `copy-8-1000-x` is 3.2450, 3.2680 and
    /// 4.1475 µs off against 2.9164, 3.7301 and 3.0794 µs on, which is 8.8%
    /// off the turn by the mean of the three pairs and 10.1% by the median of
    /// the three differences.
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
    /// Measured on `demo-guest-yield`, it is worth **63,806 emitted bytes**:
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
    /// instruction delivery and not work. `benchmarks/progressing/agent-count-ab.sh`
    /// is the A/B, and its fifth run is the one that passed every gate.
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
    /// Measured on `demo-guest-yield`, it is worth **exactly zero bytes**:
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
    /// The two differ in the emitted body and in nothing else, so one build
    /// measures both.
    #[arg(
        long = "machine-native-hold-across-landing",
        env = "POLYTIME_MACHINE_NATIVE_HOLD_ACROSS_LANDING",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub hold_across_landing: bool,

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
    /// Measured on `demo-guest-yield`, with every other flag held: 1,283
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
    /// `demo-guest-yield` answered zero under `run` and died of an illegal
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
    /// The default is on. `copy-8-1000-x` of `demo-guest-yield` measures
    /// 3.0923 µs with it off and 2.4770 µs with it on inside one run of one
    /// binary, and 3.2719 µs against 2.4827 µs in the next, every other flag
    /// held; the body it answers for grows from 171 instructions to 179 and
    /// from 825 bytes to 852, because the two instructions it takes out sit
    /// in the loop and the eight it puts in sit at the entry, the write-backs
    /// and the reads that follow them. All twenty-nine works answer what they
    /// answer with it off.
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
    /// alone miscompiles. On `demo-guest-yield` with every other flag held,
    /// twenty-nine of twenty-nine works answer zero with this off, and with it
    /// on `regex-stage-1` and `regex-stage-2` die of an illegal instruction
    /// while the other twenty-seven still answer zero. Turning
    /// [`Self::promote_frame_cell`] off as well does not save them; it changes
    /// only how they die, from the illegal instruction to a segmentation
    /// fault, which is a body reaching an address rather than a body reaching
    /// the trap. Two features sharing the held bank would not behave that way.
    ///
    /// It loses on the emitted body too, which says the ceiling is the
    /// guest's own shape and not the miscompilation. Emitted bytes go from
    /// 7,265,865 to 7,327,887 and the instructions from 1,344,110 to
    /// 1,345,928; the file stores fall from 250,358 to 232,382, which is
    /// 17,976 saved at the landings, and the loads rise from 190,207 to
    /// 210,004, which is 19,797 read back after a call. The round trips
    /// therefore go *up*, 440,565 to 442,386. This guest holds 59,018
    /// landings against 23,608 call sites, and at that density what a
    /// residency saves at a landing is taken back at a call. That ratio is
    /// the ceiling of this handle.
    #[arg(
        long = "machine-native-resident-bank",
        env = "POLYTIME_MACHINE_NATIVE_RESIDENT_BANK",
        default_value_t = false,
        action = ::clap::ArgAction::Set
    )]
    pub resident_bank: bool,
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
