//! The management surface: occupancy, device state and the holder table.
//!
//! The vendor driver publishes its management attributes under
//! `/sys/class/rngd_mgmt/rngd!npu{N}mgmt`. Two of them decide what
//! `furiosa-smi ps` and `furiosa-smi status` print. `pe_occupancy` carries one
//! line per processing element, each exactly `0` or `1`, rendered from an
//! in-memory bitmap the exclusive open of a PE node sets and the release
//! handler clears. `device_state` carries `0` for a healthy device.
//!
//! The bitmap names which element is held and never names its holder. The
//! holder is discoverable because the holding process keeps an open file
//! descriptor on that element's character device, so `ps` resolves the pair by
//! walking `/proc/<pid>/fd`. This module keeps the same pairing inside the
//! driver, which is what makes a release on abnormal process exit exact: a
//! holder is recorded as a process, so freeing everything one process holds is
//! one walk of that function's slots. No release handler calls that walk in
//! this tree. `reap` in `kmod/manage.rs` performs it instead, running first on
//! every read of `pe_occupancy`, every read and every write of `pe_holders`,
//! every claim and every open of a processing-element node, and freeing each
//! element whose recorded holder `alive` in the same file no longer finds
//! running and whose character device no process still holds open. That
//! second test is what keeps this record and the node stream's own bitmap
//! answering one thing: a descriptor a child inherited outlives the process
//! that opened the node, and the element stands held until the last of those
//! descriptors closes.
//!
//! The table lives here rather than in the kernel half because the claim is
//! arithmetic over a fixed number of slots, which is the half of the driver
//! `wasm-direct-core` builds. It uses no allocation and no kernel lock, and no
//! path in it waits without an end: a path that meets an area another path
//! owns looks a bounded number of times and then answers.
//!
//! One slot carries a state word, the fields that describe its holder, and
//! the writer that owns those fields. The state word carries the holder and a
//! generation together in one sixty-four-bit value, so one load reads the pair
//! and one exchange moves it. The generation counts every claim and every
//! release, which makes an element that was released and claimed again a
//! different state from the one a caller read earlier: a release that was
//! overtaken exchanges nothing.
//!
//! A claimant takes the field area before it writes a field, and publishes
//! itself in the state word after the last field is written. Every field a
//! reader reaches through that word was therefore written before the word
//! named it, and two claimants never mix one command name, because the area
//! admits one writer. A release writes no field at all: it finds the slot,
//! compares the holder in the state word and exchanges that word. It answers
//! one of three things: that the table carries no such function or element,
//! which it answers before any state word is read; that the caller is not the
//! holder; or the exchange it made.
//!
//! A reader reads the state word, reads the fields, and reads the state word
//! again with an acquire fence between, so it answers a holder together with
//! the name and the identity written for that holder. A state word naming no
//! holder answers that the element is free before a field is read, a slot the
//! table does not carry answers that it is absent before a word is read, and
//! a reader whose two reads disagree [`RETRIES`] times over reports that the
//! pair moved under it. That last report is a reader's answer: no claim and
//! no release carries it.
//!
//! A holder is a process and the incarnation of that process. The kernel gives
//! a thread-group number back to a new task once the old group is reaped, so
//! the number alone names a holder only until it is recycled. A claim
//! therefore carries a token beside the number, and the caller takes both from
//! one task: the thread group leader of the task that claims, which `caller`
//! in `kmod/manage.rs` reads as `task_struct::group_leader`. The number is
//! that leader's `tgid` and the token is that leader's `start_boottime`, a
//! moment the kernel gives no second task, so the two name one holder for as
//! long as that holder exists.
//!
//! The leader and no other task, because the liveness test reads the leader.
//! `alive` in `kmod/manage.rs` takes the recorded number to `find_get_pid` and
//! then `pid_task` with `PIDTYPE_PID`, which answer the task whose own pid is
//! that number, and that task is the leader; the recorded token is compared
//! against that leader's `start_boottime`. A claim that took its token from
//! the running task would give every claim made by a thread that is not the
//! leader a moment the leader never had, the comparison would fail for as long
//! as the holder lived, and the next sweep would free the element of a process
//! that is still running. The claim and the liveness test name the same task
//! because they read the same task. The kernel leaves a thread group leader
//! unreaped while any thread of its group runs, so the record the claim reads
//! is live for the length of that call, which runs on one of that group's
//! threads.
//!
//! The table answers the pair, and a caller that frees an element it read
//! earlier names the pair, so a number that came back on another task frees
//! nothing. A caller with no leader to read is recorded by its number alone
//! with [`UNIDENTIFIED`] as its token, and the table answers that holder to
//! every token. A caller with no running task at all names process zero, and
//! the claim it makes is refused, because process zero is the idle task and
//! holds nothing.
//!
//! The health record of each function follows the same protocol with the same
//! fence. `device_state` answers from that record and from nothing else: the
//! one door a reading enters by is [`establish`], a function no reading
//! reached answers `1`, which is the value that is not ready, and [`source`]
//! names what is missing rather than leaving the number to speak for itself.
//!
//! # What this driver publishes, beside what the card publishes
//!
//! The card's own listing was taken on furiosa-npu-sandbox on 2026-09-23 and
//! recorded in `/mnt/build/polytime-npu-work/receipt-facts/RECEIPT_FACTS.md`.
//! It names thirty-six distinct entries under
//! `/sys/class/rngd_mgmt/rngd!npu0mgmt/`, and the sentence beside that list
//! gives thirty-six as well, so the list and the count agree and this file
//! compares against both:
//!
//!   board_revision, busname, coldboot_required, cur_pe_ids, dev,
//!   device_pn, device_sn, device_state, device_type, device_uuid,
//!   fw_version, heartbeat, hw_error, indicator_led, new_pe_ids,
//!   npu_clocks, npu_governor, npu_governor_list, npu_id, npu_timezone,
//!   pe_ipc_timeout_ms, pe_occupancy, pe_timer_onoff, pe_timer_period_ms,
//!   pert_version, platform_type, power, reboot_reason, remove_pe_ids,
//!   soc_id, subsystem, throttle_reason, throttle_reason_list, uevent,
//!   version, vf_num
//!
//! Four of those are the kernel's own doing for any device — `dev`, `power`,
//! `subsystem` and `uevent` — so thirty-two of them are the vendor driver's.
//!
//! This driver's kernel half declares eight attributes, which are the eight
//! non-null entries of `ATTRIBUTES` in `kmod/manage.rs`: `busname`,
//! `device_state`, `device_type`, `npu_id`, `pe_holders`, `pe_occupancy`,
//! `platform_type` and `version`. The kernel adds `power`, `subsystem` and
//! `uevent` to any device, so a listing of this driver's directory answers
//! those eight and those three, which is eleven names. The driver's own count
//! and the listing's count are different statements, and both are made here.
//!
//! Seven of the eight carry a vendor name and answer in the vendor's format.
//! `pe_holders` is the eighth, and it is the one name in this listing that
//! the card does not carry: this driver adds it, and no reading of the card
//! answers for it.
//!
//! Of the four entries the kernel adds for the card, `dev` is the one this
//! listing lacks. The kernel writes `dev` for a device that carries a device
//! number, and `attach` in `kmod/manage.rs` passes zero as the device number
//! to `device_create_with_groups`: the character device at
//! `/dev/rngd/npu{N}mgmt` belongs to the node stream. Twenty-six of the card's
//! thirty-six names are absent from this listing altogether: `dev`, and
//! twenty-five of the vendor driver's own, for none of which the kernel half
//! declares an attribute. [`unserved`] is the answer this half gives for them.
//!
//! ## Why `pe_holders` stands, as an addition
//!
//! It is kept and named an addition rather than removed. Three things here
//! read it: it is the administrative surface a writer claims and releases an
//! element through, which is the only way a holder enters this table in a
//! guest that carries no RNGD function and therefore no processing-element
//! node to open; it is the row a reader of the driver's own record reads; and
//! checks 72, 74 and 80 of
//! `hack/polytime/furiosa-npu/validate-rngd-driver-vm.py` read it by name. A
//! driver that removed it would publish a narrower surface than the vendor's
//! in exchange for matching a listing, and would answer nothing at all to the
//! three uses above.
//!
//! What the addition costs is stated instead of hidden: a reader that
//! discovers management attributes by listing this directory finds one name
//! here that no card answers, so a reader that means to speak to the vendor
//! driver as well must ask for `pe_holders` by name and accept its absence.
//!
//! ## Where `furiosa-smi ps` finds its identifiers
//!
//! Not from a management attribute, and not from this driver. The vendor
//! userspace staged at `/mnt/build/polytime-npu-work/vendor-userspace`
//! answers where it does find them. `nm -D --defined-only` on
//! `lib/libfuriosa_smi.so.0.1.0` lists twenty-nine `furiosa_smi_*` entry
//! points and not one of them names a process. Grepping `strings` of that
//! library for each of the card's thirty-six attribute names answers fourteen
//! of them — `busname`, `dev`, `device_sn`, `device_state`, `device_uuid`,
//! `fw_version`, `npu_clocks`, `npu_governor`, `pe_occupancy`, `power`,
//! `soc_id`, `subsystem`, `throttle_reason` and `version` — and the library
//! stores them run together in one blob, so a match is a substring and not a
//! whole string. None of the fourteen carries an identifier of a process.
//!
//! `strings` on `bin/furiosa-smi` carries `src/ps.rs`, the column headers
//! `PID` and `CMD`, the words `pid` and `cmdline`, the path `/proc`, and two
//! expressions that name a device node, one after the other inside a single
//! run of concatenated strings. The first is eighty-five characters and
//! anchors on the path; it is folded here at the boundary between the device
//! and the element, with no character added or dropped:
//!
//! ```text
//! ^/dev/(rngd/)?npu(?P<device_id>\d+)
//!     ((?:pe)(?P<start_core>\d+)(-(?P<end_core>\d+))?)?$
//! ```
//!
//! The second is seventy-two characters and is the same expression without
//! `^/dev/(rngd/)?`, so it matches the bare node name rather than the path:
//!
//! ```text
//! ^npu(?P<device_id>\d+)
//!     ((?:pe)(?P<start_core>\d+)(-(?P<end_core>\d+))?)?$
//! ```
//!
//! So the tool walks `/proc`, matches those expressions against the device
//! nodes each process has open, and reads `/proc/<pid>/cmdline` for the name
//! it prints. The descriptor is what pairs a process with an element, which
//! is why the vendor driver needs no attribute for it: a holder holds the
//! node. The one step not read off a literal string is the `fd` directory
//! itself, which that binary builds rather than spells, so the walk is named
//! here from those expressions and the headers around them rather than from a
//! path the binary carries whole.
//!
//! A holder that entered this driver's table by writing `pe_holders` holds no
//! descriptor, so `furiosa-smi ps` prints nothing for it. The row this driver
//! publishes is this driver's record and never that tool's answer.
//!
//! # `device_state`, and the ground this driver stands on
//!
//! The physical card answers `0` when its firmware is live. The 2026-09-24
//! VFIO VM run established the same answer from a bound function: its mapped
//! doorbell reported hardware error `0` and heartbeat `175676 -> 175678`.
//!
//! `device_state_show:541` answers from two readings of the function's
//! doorbell window: the hardware-error word at `0x3fc`, and a device-alive
//! admin command. This driver currently uses two heartbeat samples at
//! `0x270` as its liveness observation. The identity stream maps the window
//! and calls `rngd_manage_establish_doorbell` after PCI probe. The synthetic
//! management device in a VM without a passed-through RNGD function retains
//! [`Reading::Unestablished`] and answers state `1`.
//!
//! `contrib/polytime-machine-npu/src/arch/furiosa/device.rs:47-58` accepts
//! state `0` when opening an inference session. Each bound function earns
//! that value from its own mapped doorbell samples. A synthetic function
//! continues to answer state `1`, preserving the readiness check.
//!
//! # `pe_occupancy` is eight fields, and every reader here takes eight
//!
//! `od -c` on an idle card answers `0  \n` eight times, sixteen bytes, which
//! is what [`occupancy`] renders and what [`OCCUPANCY_BYTES`] names. A reader
//! that takes one line takes one eighth of the attribute, and reads an idle
//! function out of a function holding seven elements.
//!
//! [`occupancy_fields`] is the reader this driver's own halves go through. It
//! answers the eight flags in element order for a text that is exactly
//! [`ELEMENTS`] fields, and answers nothing at all for a text one field
//! short, one field long, separated some other way, or carrying a digit that
//! is neither flag. The kernel half's boundary is
//! [`rngd_manage_occupancy_fields`], which answers the count it took and
//! never a shorter one, so a reader is told it took part rather than handed
//! what it managed to take.
//!
//! Every function this module publishes answers with a value. No published
//! path panics and none allocates. The tests below are the one exception on
//! both counts, and they are compiled only under `cfg(test)`: they link
//! `std`, they allocate through it, and they keep their assertions, which is
//! how a contract is checked rather than described.

use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering, fence};

use crate::{Answer, Unserved, place};

/// The number of processing elements one RNGD function carries.
///
/// The vendor source index records `NPU_PE_NUM = 8` in `npu_fn_config.h:76`,
/// and `pe_occupancy_show:824` emits one line per element, which is the eight
/// whitespace fields `contrib/polytime-machine-npu/src/arch/furiosa/rngd/
/// runtime.rs` requires before it opens an inference session.
pub const ELEMENTS: usize = 8;

/// The number of functions one holder table covers.
///
/// Four functions were observed on the accelerator host, and
/// `MAX_NPU_IN_GROUP = 8` bounds a peer group, so the table carries eight.
pub const FUNCTIONS: usize = 8;

/// The number of bytes one command name occupies.
///
/// This is the kernel's `TASK_COMM_LEN`, the width of `task_struct::comm`.
pub const COMMAND: usize = 16;

/// The bytes one [`occupancy`] rendering occupies: one digit and one newline
/// per processing element.
pub const OCCUPANCY_BYTES: usize = ELEMENTS * 2;

/// The management class the vendor driver registers, `NPU_MGMT_CLASS_NAME`.
pub const CLASS: &str = "rngd_mgmt";

/// The management device name, before the chip number joins it.
///
/// The kernel replaces `/` with `!` in a kobject name, so the device named
/// `rngd/npu0mgmt` appears as `/sys/class/rngd_mgmt/rngd!npu0mgmt` and, when a
/// node stream gives it a device number, as `/dev/rngd/npu0mgmt`.
pub const DEVICE_PREFIX: &str = "rngd/npu";

/// The management device name, after the chip number.
pub const DEVICE_SUFFIX: &str = "mgmt";

/// The attribute that carries the occupancy bitmap.
pub const OCCUPANCY_ATTRIBUTE: &str = "pe_occupancy";

/// The attribute that carries device health, `HEALTH_ATTRIBUTE` in this tree.
pub const HEALTH_ATTRIBUTE: &str = "device_state";

/// The attribute that carries this driver's holder table.
///
/// It is this driver's own attribute and not a vendor attribute. It is the
/// one name in this driver's listing that the card's listing does not carry,
/// and the module documentation above names it as an addition, says what the
/// addition costs and says why it stands: the card publishes no process
/// identifier anywhere, and `furiosa-smi ps` resolves a holder by walking
/// `/proc` for the device nodes each process has open. This attribute answers
/// the same pairing from the driver's own record, so the pairing is readable
/// without the vendor tool and without a processing-element node to open.
pub const HOLDER_ATTRIBUTE: &str = "pe_holders";

/// The platform this driver serves, `NPU_PLATFORM_TYPE`.
pub const PLATFORM_TYPE: &str = "FuriosaAI\n";

/// The device type this driver serves, `NPU_DEVICE_TYPE`.
pub const DEVICE_TYPE: &str = "RNGD\n";

/// The `version` attribute this driver publishes.
///
/// `version_show:569` is `sysfs_emit(buf, "%s, %s\n", NPU_MOD_VERSION,
/// NPU_COMMIT_NUMBER)`, so the format is the vendor's and the two values are
/// this driver's own. This driver publishes no vendor version: answering
/// `2026.3.1, e28c5c0` would name a driver this is not.
pub const VERSION: &str = "0.1.0, wasm-direct\n";

/// The code an absent function or element answers, `-ENODEV`.
pub const ABSENT: i32 = -19;

/// The code an element another process holds answers, `-EBUSY`.
///
/// `npu_pe_ncdev_open:208` refuses a second opener of any covered element, so
/// a claim of a held element is a refusal rather than a shared tenancy.
pub const HELD: i32 = -16;

/// The code a release answers when the caller holds nothing, `-EINVAL`.
///
/// A claim answers it too when the caller names process zero, because the
/// kernel gives that number to the idle task, which opens nothing and can
/// hold nothing.
pub const NOT_HELD: i32 = -22;

/// The code a text that is not one whole `pe_occupancy` rendering answers,
/// `-EINVAL`.
///
/// [`occupancy_fields`] answers this to a text that is shorter than
/// [`ELEMENTS`] fields, longer than them, or spelled some other way, so a
/// reader that took part of the attribute is told it took part rather than
/// handed what it managed to take.
pub const MALFORMED: i32 = -22;

/// The code a read answers when the pair moved under it, `-EAGAIN`.
///
/// It is a reader's answer alone. A claim of an element this table carries
/// answers what `npu_pe_ncdev_open` answers, which is the reservation it made
/// or `-EBUSY` naming the holder, and a release of one answers the exchange it
/// made or `-EINVAL`. Both answer `-ENODEV` for a function or an element the
/// table does not carry, and a claim answers `-EINVAL` for process zero.
/// Neither carries this code: a claim's look at an owned field area ends in
/// `-EBUSY`, and a release's turn on a moved state word ends in whatever the
/// word it reads next says, so neither gives up with a code of its own.
pub const UNSETTLED: i32 = -11;

/// The identity of a holder whose incarnation nothing named.
///
/// A claim that carries this token records its holder by number alone, which
/// is what a caller with no thread group leader to read can name. A release
/// that carries it names the number alone as well, and frees whichever
/// incarnation holds the element.
pub const UNIDENTIFIED: u64 = 0;

/// Why a claim, a release or a read did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// No management device carries that function, or no element that index.
    Absent,
    /// Another process holds the element, or owns its field area on the way
    /// to holding it, and carries this identifier.
    Held(u32),
    /// The caller holds no such element.
    NotHeld,
    /// The holder moved while the answer was being read.
    Unsettled,
}

impl Refusal {
    /// The code the kernel boundary carries for this refusal.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::Absent => ABSENT,
            Self::Held(_) => HELD,
            Self::NotHeld => NOT_HELD,
            Self::Unsettled => UNSETTLED,
        }
    }
}

/// What rendering one attribute into a caller-supplied buffer answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fill {
    /// The attribute rendered, and this many bytes were written.
    Wrote(usize),
    /// The buffer holds fewer bytes than the attribute needs, which is this
    /// many.
    NoRoom(usize),
    /// No management device carries that function.
    Absent,
}

impl Fill {
    /// The value the kernel boundary carries for this rendering.
    ///
    /// A sysfs `show` answers a byte count or a negative error, which is the
    /// same shape.
    #[must_use]
    pub fn code(self) -> i32 {
        match self {
            Self::Wrote(written) => match i32::try_from(written) {
                Ok(written) => written,
                Err(_) => crate::NO_ROOM,
            },
            Self::NoRoom(_) => crate::NO_ROOM,
            Self::Absent => ABSENT,
        }
    }
}

/// What a liveness reading of one function answered.
///
/// `device_state_show:541` answers `1` when `npu_hw_is_err` reports a hardware
/// error, and otherwise the negated response of a device-alive admin command.
/// This driver serves no admin command, because the admin ABI — `cmd_id`, the
/// `sqe_t` and the `cqe_t` layouts — is unknown. It reads the heartbeat word
/// at doorbell `0x270` instead: a firmware that advances its heartbeat between
/// two samples is alive. The vendor mechanism and this one agree on a running
/// firmware and disagree on a firmware that stalls its heartbeat while still
/// answering admin commands, which is why this substitution is named here
/// rather than hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// Two heartbeat samples from doorbell `0x270`, in the order taken.
    Heartbeat {
        /// The earlier sample.
        first: u32,
        /// The later sample.
        second: u32,
    },
    /// No liveness reading is available, because no doorbell window is mapped.
    Unavailable,
}

impl Health {
    /// Whether this reading names a live firmware.
    #[must_use]
    pub const fn alive(self) -> bool {
        match self {
            Self::Heartbeat { first, second } => first != second,
            Self::Unavailable => false,
        }
    }
}

/// What established one function's health, and what it read.
///
/// The only thing that establishes health is a reading of the function's
/// doorbell window: the hardware-error word at `0x3fc`, which `npu_hw_is_err`
/// reads, and two samples of the heartbeat at `0x270`. A driver half that maps
/// no window reads neither, and a function nothing has read carries
/// [`Reading::Unestablished`] until a reader hands one in through
/// [`establish`]. Nothing else writes this record: no default, no module
/// parameter and no attribute a writer could set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Nothing has read this function's doorbell window.
    Unestablished,
    /// One reading of the doorbell window, as it was taken.
    Doorbell {
        /// The hardware-error word at `0x3fc`.
        hardware: u32,
        /// The earlier heartbeat sample at `0x270`.
        first: u32,
        /// The later heartbeat sample at `0x270`.
        second: u32,
    },
}

/// One element of the holder table: which process holds which element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder {
    /// The processing element, counting from zero.
    pub element: usize,
    /// The process that holds it.
    pub process: u32,
    /// The incarnation of that process, or [`UNIDENTIFIED`] when the claim
    /// named none.
    ///
    /// The number above is recycled and this is not, so the two together name
    /// one holder for as long as that holder exists.
    pub token: u64,
    /// The holder's command name, as the kernel spells it in `task_struct`.
    pub command: [u8; COMMAND],
}

impl Holder {
    /// The holder's command name, up to its terminator.
    #[must_use]
    pub fn command(&self) -> &[u8] {
        let mut length = 0;
        while length < COMMAND && self.command[length] != 0 {
            length += 1;
        }
        match self.command.get(..length) {
            Some(name) => name,
            None => &[],
        }
    }
}

/// One slot of the holder table.
///
/// `state` carries the holder in its low half and a generation in its high
/// half. The holder is zero while the element is free, because process zero is
/// the idle task and never opens a device, and the generation counts every
/// claim and every release this slot has seen. Both halves move in one
/// exchange, so a reader reads a holder and the generation it belongs to in
/// one load.
///
/// `writer` carries the process that owns the fields below while it writes
/// them, and zero while nothing does. A claimant takes it before it writes a
/// field and gives it back after it publishes itself in `state`, so the fields
/// under one state word were written by one claimant, and no field is written
/// while the element has a holder.
struct Slot {
    state: AtomicU64,
    writer: AtomicU32,
    token: AtomicU64,
    command: [AtomicU8; COMMAND],
}

impl Slot {
    /// A free slot.
    const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            writer: AtomicU32::new(0),
            token: AtomicU64::new(UNIDENTIFIED),
            command: [const { AtomicU8::new(0) }; COMMAND],
        }
    }
}

/// The holder table, one slot per element of every function.
static TABLE: [[Slot; ELEMENTS]; FUNCTIONS] =
    [const { [const { Slot::new() }; ELEMENTS] }; FUNCTIONS];

/// One function's health reading.
///
/// `established` is zero until a reading arrives, and the three words beside
/// it carry that reading. `generation` counts the readings this record has
/// taken and is zero while a writer is inside the words, so a reader that read
/// one nonzero generation before the words and the same generation after them
/// read one whole reading. `writer` owns the words exactly as a slot's owns
/// its fields, so two readings never mix.
struct Record {
    generation: AtomicU32,
    writer: AtomicU32,
    established: AtomicU32,
    hardware: AtomicU32,
    first: AtomicU32,
    second: AtomicU32,
}

impl Record {
    /// A function nothing has read.
    ///
    /// The generation starts at one: a record with no reading is itself a
    /// settled reading, the one that says nothing read this function.
    const fn new() -> Self {
        Self {
            generation: AtomicU32::new(1),
            writer: AtomicU32::new(0),
            established: AtomicU32::new(0),
            hardware: AtomicU32::new(0),
            first: AtomicU32::new(0),
            second: AtomicU32::new(0),
        }
    }
}

/// The health reading of every function.
static HEALTH: [Record; FUNCTIONS] = [const { Record::new() }; FUNCTIONS];

/// The health record of one function.
fn record(chip: u32) -> Option<&'static Record> {
    let chip = usize::try_from(chip).ok()?;
    HEALTH.get(chip)
}

/// How many times a reader reads a moving slot or record before it answers
/// [`Refusal::Unsettled`].
///
/// A reader of a slot turns again only when a writer finished a transition
/// between its two reads of the state word, so a reader that turns this many
/// times gave way to this many finished writers. A reader of a health record
/// turns for that reason and for one more: a generation of zero names a writer
/// inside the words, and a reader that meets one turns rather than read them.
/// A writer never turns on a reader, and no reader here holds anything a
/// writer waits for.
const RETRIES: usize = 64;

/// How many times a claimant looks at a field area another claimant owns
/// before it answers that the element is held.
///
/// The claimant that owns the area publishes itself as the holder after a
/// bounded run of stores, so the element is on its way to being held. This
/// bound is what keeps the look from becoming a wait without an end: a
/// claimant that looks this many times answers `-EBUSY` naming the claimant
/// that owns the area, which is the answer the element is about to deserve,
/// and never a code the vendor's open does not give.
///
/// [`establish`] bounds its own look at a health record's writer by the same
/// number and answers [`Refusal::Unsettled`] instead. A reading is a reader's
/// business and owes a reader's code, and no vendor open stands behind it to
/// be matched.
const ATTEMPTS: usize = 1024;

/// The holder one state word carries, zero while the element is free.
fn holding(state: u64) -> u32 {
    u32::try_from(state & u64::from(u32::MAX)).unwrap_or(0)
}

/// The generation one state word carries.
fn generation(state: u64) -> u32 {
    u32::try_from(state >> 32).unwrap_or(0)
}

/// One state word, from a generation and the holder under it.
fn state_word(generation: u32, process: u32) -> u64 {
    (u64::from(generation) << 32) | u64::from(process)
}

/// The state word that follows this one, carrying `process` as the holder.
///
/// The generation moves on every claim and every release, so an exchange
/// against a word a caller read earlier moves the state that caller read and
/// never a state that came back to the same holder under it.
fn advanced(state: u64, process: u32) -> u64 {
    state_word(generation(state).wrapping_add(1), process)
}

/// The generation after this one, which is never zero.
///
/// Zero names a record a writer is inside, so a record that counts past the
/// last generation counts on to one.
fn following(generation: u32) -> u32 {
    match generation.wrapping_add(1) {
        0 => 1,
        value => value,
    }
}

/// The slot one element of one function occupies.
fn slot(chip: u32, element: usize) -> Option<&'static Slot> {
    let chip = usize::try_from(chip).ok()?;
    TABLE.get(chip)?.get(element)
}

/// The number of processing elements one function carries.
pub fn elements() -> Answer<usize> {
    Ok(ELEMENTS)
}

/// The number of functions the holder table covers.
pub fn functions() -> Answer<usize> {
    Ok(FUNCTIONS)
}

/// Reserves one processing element for one process.
///
/// A second claim of a held element answers [`Refusal::Held`] naming the
/// process that holds it, which is the refusal `npu_pe_ncdev_open:208` answers
/// with `PE(%u) already in use`. A claim of a free element reserves it and
/// answers success, which is what that same open answers: the vendor takes
/// `pe_data_lock` at `:204`, tests every element the node covers at `:205`,
/// marks them and returns zero. Those two are the whole of what a claim
/// carries to a caller that names a function and an element this table holds
/// and a process that is not zero. A function or an element the table does
/// not carry answers [`Refusal::Absent`], and process zero answers
/// [`Refusal::NotHeld`], which `claim_identified` refuses at its first line
/// before it looks for a slot.
pub fn claim(chip: u32, element: usize, process: u32) -> Result<(), Refusal> {
    claim_named(chip, element, process, &[])
}

/// Reserves one processing element for one process and records its command.
///
/// The holder is recorded by its number alone, which is [`UNIDENTIFIED`] as an
/// incarnation. [`claim_identified`] records the pair.
pub fn claim_named(
    chip: u32,
    element: usize,
    process: u32,
    command: &[u8],
) -> Result<(), Refusal> {
    claim_identified(chip, element, process, UNIDENTIFIED, command)
}

/// Reserves one processing element for one incarnation of one process.
///
/// The claimant takes the slot's field area, writes the identity and the
/// command name into it, and publishes itself in the state word last, so the
/// pair a reader accepts is always whole: the row `pe_holders` renders carries
/// a process and the name that process runs under, never a process with an
/// empty name and never a name another process left.
///
/// The answers are the reservation, [`Refusal::Held`] naming the holder,
/// [`Refusal::Absent`] for an element no function carries, and
/// [`Refusal::NotHeld`] for a claim in the name of process zero, which is
/// refused before a slot is looked for because the idle task opens nothing.
/// A claimant that meets a free element whose field area another claimant owns
/// looks again for as long as [`ATTEMPTS`] permits and then answers that the
/// element is held by that claimant, because the claimant that owns the area
/// publishes itself as the holder after a bounded run of stores. No claim
/// waits without an end, and none answers [`Refusal::Unsettled`].
pub fn claim_identified(
    chip: u32,
    element: usize,
    process: u32,
    token: u64,
    command: &[u8],
) -> Result<(), Refusal> {
    if process == 0 {
        return Err(Refusal::NotHeld);
    }
    let slot = slot(chip, element).ok_or(Refusal::Absent)?;
    let mut look = 0;
    loop {
        let held = holding(slot.state.load(Ordering::Acquire));
        if held != 0 {
            return Err(Refusal::Held(held));
        }
        match slot.writer.compare_exchange(
            0,
            process,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(writing) => {
                // Another claimant owns the fields of this free element and
                // publishes itself as its holder after a bounded run of
                // stores. This looks again while the bound permits, and then
                // answers the element held by that claimant.
                look += 1;
                if look >= ATTEMPTS {
                    return Err(Refusal::Held(writing));
                }
                core::hint::spin_loop();
            }
        }
    }
    // The area is this claimant's from here. No other claimant writes a field
    // of this slot while it is held, and no holder can appear under it,
    // because publishing a holder is what the area is taken for. A release
    // needs a holder and this element has none, so nothing but this call
    // changes the state word until this call writes it.
    let seen = slot.state.load(Ordering::Acquire);
    let held = holding(seen);
    if held != 0 {
        slot.writer.store(0, Ordering::Release);
        return Err(Refusal::Held(held));
    }
    slot.token.store(token, Ordering::Relaxed);
    for index in 0..COMMAND {
        let byte = match command.get(index) {
            Some(byte) => *byte,
            None => 0,
        };
        slot.command[index].store(byte, Ordering::Relaxed);
    }
    slot.state.store(advanced(seen, process), Ordering::Release);
    slot.writer.store(0, Ordering::Release);
    Ok(())
}

/// Releases one processing element one process holds.
///
/// It writes no field and takes no field area. It has three answers, not two:
/// [`Refusal::NotHeld`] for a caller the state word does not name as the
/// holder, [`Refusal::Absent`] for a function or an element the table does not
/// carry, which [`slot`] gives before any state word is read, and the exchange
/// it made. Process zero holds nothing, because the kernel gives that number
/// to the idle task, so a release in its name is [`Refusal::NotHeld`] rather
/// than the release of a free element.
///
/// The exchange is a loop and not a single attempt. A turn whose exchange
/// finds the state word moved follows another writer's finished transition,
/// and the next turn reads the word that writer left and answers from it, so
/// every turn either answers or gives way to a transition that completed. The
/// loop never answers [`Refusal::Unsettled`]: turning is how this reaches an
/// answer, not a refusal it gives up with.
///
/// The fields the released holder left stand until the next claimant writes
/// its own, and no reader reaches them: a reader answers
/// [`Refusal::NotHeld`] from the state word before it reads a field.
pub fn release(chip: u32, element: usize, process: u32) -> Result<(), Refusal> {
    release_identified(chip, element, process, UNIDENTIFIED)
}

/// Releases one processing element one incarnation of one process holds.
///
/// [`UNIDENTIFIED`] as a token names the number alone, and frees whichever
/// incarnation holds the element. Any other token frees the element only while
/// the recorded incarnation is that one, so a thread-group number the kernel
/// gave to a new task frees nothing the old task held: the element stays with
/// the record that names it, and the caller is told it holds nothing.
///
/// A holder recorded with no incarnation answers to every token, because the
/// number is all the table was told.
pub fn release_identified(
    chip: u32,
    element: usize,
    process: u32,
    token: u64,
) -> Result<(), Refusal> {
    if process == 0 {
        return Err(Refusal::NotHeld);
    }
    let slot = slot(chip, element).ok_or(Refusal::Absent)?;
    loop {
        let seen = slot.state.load(Ordering::Acquire);
        if holding(seen) != process {
            return Err(Refusal::NotHeld);
        }
        if token != UNIDENTIFIED {
            let recorded = slot.token.load(Ordering::Relaxed);
            // The fence keeps the identity read above from being taken after
            // the state word is read again, which is what makes that second
            // read the proof that the identity belongs to this holder.
            fence(Ordering::Acquire);
            if slot.state.load(Ordering::Relaxed) != seen {
                continue;
            }
            if recorded != UNIDENTIFIED && recorded != token {
                return Err(Refusal::NotHeld);
            }
        }
        if slot
            .state
            .compare_exchange(
                seen,
                advanced(seen, 0),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            return Ok(());
        }
        // The state word moved between the load and the exchange, which is
        // another writer's finished transition. The next turn reads what that
        // writer left and answers from it.
    }
}

/// Releases every element one process holds and answers how many it held.
///
/// This is the walk a management node's release handler is to call, so that a
/// process which dies having opened one frees every element it holds across
/// every function with nobody calling anything: the kernel runs such a handler
/// from `__fput` when the last reference to the open file drops, and
/// `exit_files` drops every descriptor a dying task holds. No handler in this
/// tree calls it yet. `release_process` in `kmod/manage.rs` carries it across
/// the boundary, and the comment above that file's `#![allow(dead_code)]`
/// names that management node as the caller it waits for.
///
/// A processing-element node needs no such walk. Its own release handler frees
/// exactly the elements its node covers, through `release_node` and
/// `release_element` in `kmod/manage.rs`, which `node_release` there calls.
///
/// What frees a dead holder's elements today is `reap` in the same file, which
/// runs first on every read of `pe_occupancy`, every read and every write of
/// `pe_holders`, every claim and every open of a processing-element node, and
/// frees each element whose recorded pair `alive` no longer finds running and
/// whose character device no process still holds open. The two are different
/// mechanisms with the same effect: the handler frees as the last descriptor
/// closes, and the sweep frees at the next look.
pub fn release_process(chip: u32, process: u32) -> Result<usize, Refusal> {
    if process == 0 {
        return Err(Refusal::NotHeld);
    }
    let chip_index = usize::try_from(chip).map_err(|_| Refusal::Absent)?;
    let slots = TABLE.get(chip_index).ok_or(Refusal::Absent)?;
    let mut released = 0;
    for element in 0..slots.len() {
        if release(chip, element, process).is_ok() {
            released += 1;
        }
    }
    Ok(released)
}

/// Releases every element one process holds across every function.
pub fn release_process_everywhere(process: u32) -> Result<usize, Refusal> {
    if process == 0 {
        return Err(Refusal::NotHeld);
    }
    let mut released = 0;
    for chip in 0..FUNCTIONS {
        let chip = match u32::try_from(chip) {
            Ok(chip) => chip,
            Err(_) => continue,
        };
        released += release_process(chip, process).unwrap_or(0);
    }
    Ok(released)
}

/// The process holding one element, with the identity and the name beside it.
///
/// The reader takes the state word, reads the fields, and takes the state word
/// again with an acquire fence between. A slot whose state word did not move
/// carried one holder for the whole read, and the fields of a slot with a
/// holder are written by nobody, so the pair this answers is the pair one
/// claimant wrote.
///
/// The refusals are [`Refusal::Absent`] for a function or an element the table
/// does not carry, [`Refusal::NotHeld`] for a state word naming no holder,
/// which is a free element rather than a moving one, and
/// [`Refusal::Unsettled`] after [`RETRIES`] turns in which the two reads of
/// the state word disagreed.
pub fn holder(chip: u32, element: usize) -> Result<Holder, Refusal> {
    let slot = slot(chip, element).ok_or(Refusal::Absent)?;
    let mut attempt = 0;
    while attempt < RETRIES {
        attempt += 1;
        let seen = slot.state.load(Ordering::Acquire);
        let process = holding(seen);
        if process == 0 {
            return Err(Refusal::NotHeld);
        }
        let token = slot.token.load(Ordering::Relaxed);
        let mut command = [0u8; COMMAND];
        for (byte, recorded) in command.iter_mut().zip(slot.command.iter()) {
            *byte = recorded.load(Ordering::Relaxed);
        }
        // The fence keeps the field reads above from being taken after the
        // state word is read again, which is what makes that second read the
        // proof that the fields belong to the holder the first read named.
        fence(Ordering::Acquire);
        if slot.state.load(Ordering::Relaxed) != seen {
            continue;
        }
        return Ok(Holder {
            element,
            process,
            token,
            command,
        });
    }
    Err(Refusal::Unsettled)
}

/// Whether one element is held.
pub fn occupied(chip: u32, element: usize) -> Result<bool, Refusal> {
    let slot = slot(chip, element).ok_or(Refusal::Absent)?;
    Ok(holding(slot.state.load(Ordering::Acquire)) != 0)
}

/// The elements of one function this driver holds, one bit per element.
///
/// Bit `n` is set when element `n` has a holder and clear when it has none.
/// This is the driver's own bitmap: it is read from the same slots a claim
/// writes, so nothing stands between the record of a holder and the bit that
/// reports it.
pub fn bitmap(chip: u32) -> Result<u32, Refusal> {
    let chip_index = usize::try_from(chip).map_err(|_| Refusal::Absent)?;
    let slots = TABLE.get(chip_index).ok_or(Refusal::Absent)?;
    let mut held = 0;
    for (element, slot) in slots.iter().enumerate() {
        if holding(slot.state.load(Ordering::Acquire)) != 0 {
            held |= 1u32 << element;
        }
    }
    Ok(held)
}

/// Renders `pe_occupancy` into a caller-supplied buffer, from [`bitmap`].
///
/// The rendering is [`ELEMENTS`] lines, each one digit and one newline, which
/// is `sysfs_emit_at(buf, len, "%d\n", (bitmap >> pe_id) & 0x1)` per element.
/// Every digit comes from [`bitmap`], so the attribute publishes the driver's
/// own bitmap rather than a second reading of the table.
///
/// The reader this format is owed to is
/// `contrib/polytime-machine-npu/src/arch/furiosa/rngd/runtime.rs:297-298`:
///
/// ```text
/// if occupied.split_whitespace().count() != 8
///     || occupied.split_whitespace().any(|v| v != "0")
/// ```
///
/// One digit and one newline per element give that reader exactly eight
/// whitespace fields, one per processing element, each `0` or `1`: an idle
/// function renders `0\n` eight times, which counts eight fields none of which
/// differs from `0`, and a function holding element three renders a field `1`
/// in third place, which is the refusal that reader owes an occupied chip.
pub fn occupancy(chip: u32, buffer: &mut [u8]) -> Fill {
    let held = match bitmap(chip) {
        Ok(held) => held,
        Err(_) => return Fill::Absent,
    };
    let mut cursor = Cursor::new(buffer);
    for element in 0..ELEMENTS {
        let digit = match (held >> element) & 1 {
            0 => b'0',
            _ => b'1',
        };
        cursor.byte(digit);
        cursor.byte(b'\n');
    }
    cursor.finish()
}

/// The [`ELEMENTS`] fields one `pe_occupancy` rendering carries.
///
/// `pe_occupancy` is eight fields and not one token. `od -c` on an idle RNGD
/// card answers `0  \n` eight times, which is the sixteen bytes
/// [`OCCUPANCY_BYTES`] names and the same sixteen bytes [`occupancy`] writes,
/// so a reader that takes one line takes one eighth of the attribute and
/// reads an idle function out of a function holding seven elements.
///
/// This is the reader every reader in this driver goes through. It answers
/// the eight flags, one per processing element in element order, and it
/// answers them only for a text that is exactly [`ELEMENTS`] fields, each one
/// digit that is `0` or `1` followed by one newline, and nothing after the
/// last of them. Any other text answers nothing at all: a text one field
/// short, a text one field long, a text separated some other way and a text
/// carrying a digit that is neither flag are each refused rather than
/// answered with the part of them that parsed.
#[must_use]
pub fn occupancy_fields(rendering: &[u8]) -> Option<[u8; ELEMENTS]> {
    if rendering.len() != OCCUPANCY_BYTES {
        return None;
    }
    let mut taken = [0u8; ELEMENTS];
    for element in 0..ELEMENTS {
        let digit = *rendering.get(element * 2)?;
        let separator = *rendering.get(element * 2 + 1)?;
        if separator != b'\n' {
            return None;
        }
        let flag = match digit {
            b'0' => 0,
            b'1' => 1,
            _ => return None,
        };
        *taken.get_mut(element)? = flag;
    }
    Some(taken)
}

/// Renders `pe_holders` into a caller-supplied buffer.
///
/// One line per held element, each `<element> <process> <command>`. An idle
/// function renders nothing, which is the empty table `furiosa-smi ps` prints
/// when no core is held.
pub fn holders(chip: u32, buffer: &mut [u8]) -> Fill {
    let chip_index = match usize::try_from(chip) {
        Ok(index) => index,
        Err(_) => return Fill::Absent,
    };
    let slots = match TABLE.get(chip_index) {
        Some(slots) => slots,
        None => return Fill::Absent,
    };
    let mut cursor = Cursor::new(buffer);
    for element in 0..slots.len() {
        let holder = match holder(chip, element) {
            Ok(holder) => holder,
            Err(_) => continue,
        };
        cursor.decimal(element);
        cursor.byte(b' ');
        match usize::try_from(holder.process) {
            Ok(process) => cursor.decimal(process),
            Err(_) => cursor.byte(b'?'),
        }
        cursor.byte(b' ');
        cursor.printable(holder.command());
        cursor.byte(b'\n');
    }
    cursor.finish()
}

/// Renders `npu_id`, the function's own index, into a caller-supplied buffer.
pub fn identifier(chip: u32, buffer: &mut [u8]) -> Fill {
    let chip_index = match usize::try_from(chip) {
        Ok(index) => index,
        Err(_) => return Fill::Absent,
    };
    if chip_index >= FUNCTIONS {
        return Fill::Absent;
    }
    let mut cursor = Cursor::new(buffer);
    cursor.decimal(chip_index);
    cursor.byte(b'\n');
    cursor.finish()
}

/// The value `device_state` publishes, where zero is a healthy device.
///
/// `hardware` carries the hardware-error word the doorbell window reports at
/// `0x3fc`, so a nonzero word answers `1` exactly as `npu_hw_is_err` does.
/// `health` carries the liveness reading that stands in for the vendor's
/// device-alive admin command, and a function whose liveness cannot be read
/// answers `1`: this driver publishes no health it did not read.
pub fn device_state(
    chip: u32,
    hardware: u32,
    health: Health,
) -> Result<i32, Refusal> {
    let chip_index = usize::try_from(chip).map_err(|_| Refusal::Absent)?;
    if chip_index >= FUNCTIONS {
        return Err(Refusal::Absent);
    }
    if hardware != 0 {
        return Ok(1);
    }
    match health.alive() {
        true => Ok(0),
        false => Ok(1),
    }
}

/// Records what a reader of one function's doorbell window read.
///
/// This is the one door a health reading enters by. A stream that maps the
/// window calls this with the words it read, and a driver half that maps no
/// window never calls it, which is why a guest carrying no RNGD function has
/// `device_state` answer `1`: the driver established no health, and it
/// publishes no health it did not read.
///
/// [`Reading::Unestablished`] forgets a reading, which is what a function
/// whose window is unmapped again owes its next reader.
///
/// The answers are the record it wrote, [`Refusal::Absent`] for a function
/// this table does not carry, and [`Refusal::Unsettled`] for a record whose
/// writer is still inside it after [`ATTEMPTS`] looks. The last of those is
/// the bound that keeps this from waiting without an end; it writes nothing
/// and leaves the record as it found it.
pub fn establish(chip: u32, reading: Reading) -> Result<(), Refusal> {
    let record = record(chip).ok_or(Refusal::Absent)?;
    let mut look = 0;
    while record
        .writer
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        look += 1;
        if look >= ATTEMPTS {
            return Err(Refusal::Unsettled);
        }
        core::hint::spin_loop();
    }
    let generation = record.generation.swap(0, Ordering::AcqRel);
    // The fence keeps the zero above from being taken after the words below,
    // so a reader that sees one of those words sees the zero that says a
    // writer is inside them.
    fence(Ordering::Release);
    match reading {
        Reading::Unestablished => {
            record.established.store(0, Ordering::Relaxed);
            record.hardware.store(0, Ordering::Relaxed);
            record.first.store(0, Ordering::Relaxed);
            record.second.store(0, Ordering::Relaxed);
        }
        Reading::Doorbell {
            hardware,
            first,
            second,
        } => {
            record.hardware.store(hardware, Ordering::Relaxed);
            record.first.store(first, Ordering::Relaxed);
            record.second.store(second, Ordering::Relaxed);
            record.established.store(1, Ordering::Relaxed);
        }
    }
    record
        .generation
        .store(following(generation), Ordering::Release);
    record.writer.store(0, Ordering::Release);
    Ok(())
}

/// What established one function's health, or that nothing did.
pub fn established(chip: u32) -> Result<Reading, Refusal> {
    let record = record(chip).ok_or(Refusal::Absent)?;
    let mut attempt = 0;
    while attempt < RETRIES {
        attempt += 1;
        let before = record.generation.load(Ordering::Acquire);
        if before == 0 {
            continue;
        }
        let established = record.established.load(Ordering::Relaxed);
        let hardware = record.hardware.load(Ordering::Relaxed);
        let first = record.first.load(Ordering::Relaxed);
        let second = record.second.load(Ordering::Relaxed);
        // The fence keeps the word reads above from being taken after the
        // generation is read again, which is what makes that second read the
        // proof that the words are one reading.
        fence(Ordering::Acquire);
        if record.generation.load(Ordering::Relaxed) != before {
            continue;
        }
        return Ok(match established {
            0 => Reading::Unestablished,
            _ => Reading::Doorbell {
                hardware,
                first,
                second,
            },
        });
    }
    Err(Refusal::Unsettled)
}

/// The value `device_state` publishes for one function.
///
/// `hardware` carries a hardware-error word the caller read itself, and zero
/// when the caller read none. The answer is `0` only when a reading
/// established that this function's firmware advances its heartbeat and no
/// hardware-error word is set, and `1` in every other case, which includes the
/// function whose health nothing established.
///
/// `contrib/polytime-machine-npu/src/arch/furiosa/device.rs:47-54` reads this
/// attribute and requires `0` before it accepts the device:
///
/// ```text
/// // RNGD reports an error flag (0 = OK); Warboy reports alive (1).
/// let ready = match architecture {
///     Architecture::Warboy => "1",
///     Architecture::Rngd => "0",
/// };
/// if read(&mgmt.join(architecture.health_attribute()))?.trim() != ready {
///     return Err(Error::Unavailable("Furiosa device is not ready"));
/// }
/// ```
///
/// A function this driver never read is therefore refused by that probe with
/// `Furiosa device is not ready`, which is the truthful outcome: the guest
/// carries no RNGD function, so no doorbell window was mapped, so no heartbeat
/// was sampled, so nothing established health.
pub fn state(chip: u32, hardware: u32) -> Result<i32, Refusal> {
    match established(chip)? {
        Reading::Unestablished => {
            device_state(chip, hardware, Health::Unavailable)
        }
        Reading::Doorbell {
            hardware: word,
            first,
            second,
        } => device_state(
            chip,
            hardware | word,
            Health::Heartbeat { first, second },
        ),
    }
}

/// Renders what established one function's health, as one line.
///
/// A function nothing read renders `unestablished`, a function a doorbell
/// reading established renders that reading, and a function whose record was
/// moving through [`RETRIES`] reads renders `unsettled`. A function this table
/// does not carry renders nothing and answers [`Fill::Absent`], because there
/// is no reason to give for a function that is not there. The kernel half
/// prints this beside `device_state`, so the number never stands without the
/// reason.
pub fn source(chip: u32, buffer: &mut [u8]) -> Fill {
    let reading = match established(chip) {
        Ok(reading) => reading,
        Err(Refusal::Absent) => return Fill::Absent,
        Err(_) => {
            let mut cursor = Cursor::new(buffer);
            cursor.printable(b"unsettled");
            return cursor.finish();
        }
    };
    let mut cursor = Cursor::new(buffer);
    match reading {
        Reading::Unestablished => cursor.printable(b"unestablished"),
        Reading::Doorbell {
            hardware,
            first,
            second,
        } => {
            cursor.printable(b"doorbell,hardware=");
            cursor.number(hardware);
            cursor.printable(b",heartbeat=");
            cursor.number(first);
            cursor.printable(b"->");
            cursor.number(second);
        }
    }
    cursor.finish()
}

/// The management class this driver registers.
pub fn class() -> Answer<&'static str> {
    Ok(CLASS)
}

/// The platform this driver serves.
pub fn platform_type() -> Answer<&'static str> {
    Ok(PLATFORM_TYPE)
}

/// The device type this driver serves.
pub fn device_type() -> Answer<&'static str> {
    Ok(DEVICE_TYPE)
}

/// This driver's `version` attribute.
pub fn version() -> Answer<&'static str> {
    Ok(VERSION)
}

/// A vendor management attribute this driver does not publish.
///
/// This carries no list and reads the name it is given. It answers one
/// refusal to every name, because a name this driver does publish reaches its
/// own function and never this one, and a name it does not publish reaches a
/// value whose meaning the reverse-engineering record marks unknown, so
/// publishing it would invent a format. The refusal names the reason rather
/// than the attribute for the same reason: the reason is the same for all of
/// them. `ATTRIBUTES` in `kmod/manage.rs` is the list, and the kernel half
/// creates a file for its eight non-null entries and for nothing else.
pub fn unserved(attribute: &str) -> Answer<&'static str> {
    let _ = attribute;
    Err(Unserved::new("management attribute with an unknown format"))
}

/// Writes text into a caller-supplied buffer without ever writing past it.
struct Cursor<'a> {
    buffer: &'a mut [u8],
    written: usize,
    needed: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of one buffer.
    fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            written: 0,
            needed: 0,
        }
    }

    /// Appends one byte, counting it whether or not it fits.
    fn byte(&mut self, value: u8) {
        self.needed += 1;
        if let Some(place) = self.buffer.get_mut(self.written) {
            *place = value;
            self.written += 1;
        }
    }

    /// Appends text, replacing every byte outside printable ASCII.
    fn printable(&mut self, text: &[u8]) {
        for byte in text {
            let value = match *byte {
                0x20..=0x7e => *byte,
                _ => b'?',
            };
            self.byte(value);
        }
    }

    /// Appends one decimal word.
    fn number(&mut self, value: u32) {
        match usize::try_from(value) {
            Ok(value) => self.decimal(value),
            Err(_) => self.byte(b'?'),
        }
    }

    /// Appends one decimal number.
    fn decimal(&mut self, value: usize) {
        const DIGITS: &[u8; 10] = b"0123456789";
        let mut rendered = [b'0'; 20];
        let mut count = 0;
        let mut rest = value;
        loop {
            if let Some(place) = rendered.get_mut(count) {
                *place = DIGITS[rest % 10];
            }
            count += 1;
            rest /= 10;
            if rest == 0 || count == rendered.len() {
                break;
            }
        }
        let mut index = count;
        while index > 0 {
            index -= 1;
            match rendered.get(index) {
                Some(digit) => self.byte(*digit),
                None => self.byte(b'0'),
            }
        }
    }

    /// What this rendering answered.
    fn finish(self) -> Fill {
        match self.needed == self.written {
            true => Fill::Wrote(self.written),
            false => Fill::NoRoom(self.needed),
        }
    }
}

/// Renders one text answer into a caller-supplied buffer.
///
/// A null `buffer` answers [`ABSENT`] and is never dereferenced. That is the
/// one answer this gives on its own; every other answer is the rendering's.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
unsafe fn render(
    render: impl FnOnce(&mut [u8]) -> Fill,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    if buffer.is_null() {
        return ABSENT;
    }
    // SAFETY: the caller states that `buffer` addresses `capacity` writable
    // bytes held by no other thread, and the null case answered above.
    let buffer = unsafe { core::slice::from_raw_parts_mut(buffer, capacity) };
    render(buffer).code()
}

/// Carries [`elements`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_elements() -> i32 {
    crate::count(elements())
}

/// Carries [`functions`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_functions() -> i32 {
    crate::count(functions())
}

/// Carries [`occupancy`] to the kernel half, answering the bytes written.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_occupancy(
    chip: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which this call passes on
    // unchanged.
    unsafe { render(|buffer| occupancy(chip, buffer), buffer, capacity) }
}

/// Carries [`holders`] to the kernel half, answering the bytes written.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_holders(
    chip: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which this call passes on
    // unchanged.
    unsafe { render(|buffer| holders(chip, buffer), buffer, capacity) }
}

/// Carries [`identifier`] to the kernel half, answering the bytes written.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_identifier(
    chip: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which this call passes on
    // unchanged.
    unsafe { render(|buffer| identifier(chip, buffer), buffer, capacity) }
}

/// Carries the management device name to the kernel half.
///
/// The name is `rngd/npu{chip}mgmt`, which the kernel publishes as
/// `/sys/class/rngd_mgmt/rngd!npu{chip}mgmt`.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_device_name(
    chip: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which this call passes on
    // unchanged.
    unsafe {
        render(
            |buffer| {
                let chip_index = match usize::try_from(chip) {
                    Ok(index) => index,
                    Err(_) => return Fill::Absent,
                };
                if chip_index >= FUNCTIONS {
                    return Fill::Absent;
                }
                let mut cursor = Cursor::new(buffer);
                cursor.printable(DEVICE_PREFIX.as_bytes());
                cursor.decimal(chip_index);
                cursor.printable(DEVICE_SUFFIX.as_bytes());
                cursor.finish()
            },
            buffer,
            capacity,
        )
    }
}

/// Carries the management class name to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_class(
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which `place` states in
    // the same words.
    unsafe { place(class(), buffer, capacity) }
}

/// Carries [`platform_type`] to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_platform_type(
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which `place` states in
    // the same words.
    unsafe { place(platform_type(), buffer, capacity) }
}

/// Carries [`device_type`] to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_device_type(
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which `place` states in
    // the same words.
    unsafe { place(device_type(), buffer, capacity) }
}

/// Carries [`version`] to the kernel half.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_version(
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which `place` states in
    // the same words.
    unsafe { place(version(), buffer, capacity) }
}

/// Carries [`state`] to the kernel half, which is what `device_state`
/// publishes.
///
/// `hardware` is a hardware-error word the caller read itself, and zero from a
/// caller that read none. The liveness half of the answer comes from the
/// function's own health record and never from a constant, so a function no
/// reading reached answers `1`.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_device_state(chip: u32, hardware: u32) -> i32 {
    match state(chip, hardware) {
        Ok(state) => state,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`establish`] to the kernel half with one doorbell reading.
///
/// A stream that maps a function's doorbell window calls this with the
/// hardware-error word it read at `0x3fc` and two heartbeat samples it took at
/// `0x270`, in the order it took them.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_establish_doorbell(
    chip: u32,
    hardware: u32,
    first: u32,
    second: u32,
) -> i32 {
    let reading = Reading::Doorbell {
        hardware,
        first,
        second,
    };
    match establish(chip, reading) {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`establish`] to the kernel half, forgetting a reading.
///
/// A function whose window is unmapped again has no current reading, and a
/// stale one would outlive what read it.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_forget_health(chip: u32) -> i32 {
    match establish(chip, Reading::Unestablished) {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`source`] to the kernel half, answering the bytes written.
///
/// # Safety
///
/// `buffer` addresses at least `capacity` writable bytes, and no other thread
/// reads or writes that range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_health_source(
    chip: u32,
    buffer: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: the caller states the buffer contract, which this call passes on
    // unchanged.
    unsafe { render(|buffer| source(chip, buffer), buffer, capacity) }
}

/// Carries [`occupancy_fields`] to the kernel half.
///
/// `rendering` addresses `length` bytes one caller took from [`occupancy`],
/// and `flags` addresses [`ELEMENTS`] writable bytes the answer lands in. The
/// answer is the number of fields taken, which is [`ELEMENTS`] and never
/// fewer, or [`MALFORMED`] for a text that is not one whole rendering. A
/// caller that hands a negative `length`, which is what a refused rendering
/// answers, is told [`MALFORMED`] as well.
///
/// # Safety
///
/// `rendering` addresses at least `length` readable bytes when `length` is
/// positive, `flags` addresses at least [`ELEMENTS`] writable bytes, and no
/// other thread writes either range while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_occupancy_fields(
    rendering: *const u8,
    length: i32,
    flags: *mut u8,
) -> i32 {
    let Ok(length) = usize::try_from(length) else {
        return MALFORMED;
    };
    if rendering.is_null() || flags.is_null() {
        return MALFORMED;
    }
    // SAFETY: the caller states that `rendering` addresses `length` readable
    // bytes that no other thread writes while this call runs.
    let text = unsafe { core::slice::from_raw_parts(rendering, length) };
    let Some(taken) = occupancy_fields(text) else {
        return MALFORMED;
    };
    for element in 0..ELEMENTS {
        let flag = match taken.get(element) {
            Some(flag) => *flag,
            None => return MALFORMED,
        };
        // SAFETY: the caller states that `flags` addresses `ELEMENTS`
        // writable bytes, and `element` stays below that count.
        unsafe { *flags.add(element) = flag };
    }
    match i32::try_from(ELEMENTS) {
        Ok(count) => count,
        Err(_) => MALFORMED,
    }
}

/// Carries [`bitmap`] to the kernel half.
///
/// The answer is the bitmap as a value, or a refusal as its own negative code,
/// which is why it is wider than the bitmap needs.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_bitmap(chip: u32) -> i64 {
    match bitmap(chip) {
        Ok(held) => i64::from(held),
        Err(refusal) => i64::from(refusal.code()),
    }
}

/// Carries [`device_state`] to the kernel half with two heartbeat samples.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_device_state_heartbeat(
    chip: u32,
    hardware: u32,
    first: u32,
    second: u32,
) -> i32 {
    let health = Health::Heartbeat { first, second };
    match device_state(chip, hardware, health) {
        Ok(state) => state,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`claim`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_claim(
    chip: u32,
    element: usize,
    process: u32,
) -> i32 {
    match claim(chip, element, process) {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`claim_named`] to the kernel half.
///
/// # Safety
///
/// `command` addresses at least `length` readable bytes, or is null with a
/// `length` of zero, and no other thread writes that range while this call
/// runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_claim_named(
    chip: u32,
    element: usize,
    process: u32,
    command: *const u8,
    length: usize,
) -> i32 {
    let name: &[u8] = match command.is_null() || length == 0 {
        true => &[],
        // SAFETY: the caller states that `command` addresses `length` readable
        // bytes held by no other writer, and the null case answered above.
        false => unsafe { core::slice::from_raw_parts(command, length) },
    };
    match claim_named(chip, element, process, name) {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`release`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_release(
    chip: u32,
    element: usize,
    process: u32,
) -> i32 {
    match release(chip, element, process) {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`release_process`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_release_process(chip: u32, process: u32) -> i32 {
    match release_process(chip, process) {
        Ok(released) => match i32::try_from(released) {
            Ok(released) => released,
            Err(_) => ABSENT,
        },
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`release_process_everywhere`] to the kernel half.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_release_everywhere(process: u32) -> i32 {
    match release_process_everywhere(process) {
        Ok(released) => match i32::try_from(released) {
            Ok(released) => released,
            Err(_) => ABSENT,
        },
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`holder`] to the kernel half, answering the holding process.
///
/// A free element answers zero, and a refusal answers its own negative code.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_holder(chip: u32, element: usize) -> i64 {
    match holder(chip, element) {
        Ok(holder) => i64::from(holder.process),
        Err(Refusal::NotHeld) => 0,
        Err(refusal) => i64::from(refusal.code()),
    }
}

/// Carries [`claim_identified`] to the kernel half.
///
/// `token` names the incarnation of the claiming process, which a caller takes
/// from the thread group leader's `task_struct::start_boottime`, the same task
/// the liveness test reads, and zero names none.
///
/// # Safety
///
/// `command` addresses at least `length` readable bytes, or is null with a
/// `length` of zero, and no other thread writes that range while this call
/// runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_claim_identified(
    chip: u32,
    element: usize,
    process: u32,
    token: u64,
    command: *const u8,
    length: usize,
) -> i32 {
    let name: &[u8] = match command.is_null() || length == 0 {
        true => &[],
        // SAFETY: the caller states that `command` addresses `length` readable
        // bytes held by no other writer, and the null case answered above.
        false => unsafe { core::slice::from_raw_parts(command, length) },
    };
    match claim_identified(chip, element, process, token, name) {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`release_identified`] to the kernel half.
///
/// A caller that read a holder with [`rngd_manage_holder_identity`] frees that
/// holder by naming the pair it read. A thread-group number the kernel gave to
/// another task since that read frees nothing, and the answer is `-EINVAL`.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_release_identified(
    chip: u32,
    element: usize,
    process: u32,
    token: u64,
) -> i32 {
    match release_identified(chip, element, process, token) {
        Ok(()) => 0,
        Err(refusal) => refusal.code(),
    }
}

/// Carries [`holder`] to the kernel half as a pair.
///
/// The answer is the holding process, zero for a free element, or a refusal as
/// its own negative code, and `token` receives the incarnation recorded beside
/// that process. Both come from one read of the slot, so the number and the
/// incarnation this answers name one holder rather than two moments. A free
/// element and a refusal both write [`UNIDENTIFIED`] there, so a caller that
/// reuses the word from an earlier call never carries a stale incarnation into
/// the next one.
///
/// # Safety
///
/// `token` addresses eight writable bytes, or is null, and no other thread
/// reads or writes them while this call runs.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rngd_manage_holder_identity(
    chip: u32,
    element: usize,
    token: *mut u64,
) -> i64 {
    let answer = holder(chip, element);
    let recorded = match answer {
        Ok(holder) => holder.token,
        Err(_) => UNIDENTIFIED,
    };
    if !token.is_null() {
        // SAFETY: the caller states that `token` addresses eight writable
        // bytes held by no other thread, and the null case answered above.
        unsafe { token.write(recorded) };
    }
    match answer {
        Ok(holder) => i64::from(holder.process),
        Err(Refusal::NotHeld) => 0,
        Err(refusal) => i64::from(refusal.code()),
    }
}

/// Carries [`occupied`] to the kernel half as zero or one.
#[unsafe(no_mangle)]
pub extern "C" fn rngd_manage_occupied(chip: u32, element: usize) -> i32 {
    match occupied(chip, element) {
        Ok(occupied) => i32::from(occupied),
        Err(refusal) => refusal.code(),
    }
}

#[cfg(test)]
mod tests {
    //! The management contracts, checked against the protocol each one owes.
    //!
    //! Every expectation here is derived from the protocol this module states
    //! and from the format its reader parses, never from what the code beside
    //! it happens to do. The holder table and the health records are statics
    //! shared by the whole binary, so each test names its own function index.

    extern crate std;

    use core::sync::atomic::{AtomicBool, AtomicUsize};

    use super::*;

    /// A claimant takes the field area before it writes a field, so a claim
    /// that meets an area another claimant owns writes nothing at all. The
    /// element it leaves behind is as free as it found it, and the answer it
    /// gives is the one the vendor's open gives for an element it cannot
    /// reserve: the holder, never a code that says to come back later.
    #[test]
    fn a_claim_meeting_an_owned_field_area_answers_the_element_held() {
        // Function 0 is named by no other test in this file.
        let chip = 0;
        let slot = slot(chip, 4).expect("the table carries this element");
        slot.writer
            .compare_exchange(0, 4242, Ordering::AcqRel, Ordering::Acquire)
            .expect("the field area is free before this");
        let refused = claim_named(chip, 4, 99, b"furiosa-smi");
        assert_eq!(refused, Err(Refusal::Held(4242)));
        assert_eq!(refused.err().map(Refusal::code), Some(HELD));
        assert_eq!(occupied(chip, 4), Ok(false));
        assert_eq!(bitmap(chip), Ok(0));
        assert_eq!(holder(chip, 4), Err(Refusal::NotHeld));
        slot.writer.store(0, Ordering::Release);
        assert_eq!(claim_named(chip, 4, 99, b"furiosa-smi"), Ok(()));
        assert_eq!(bitmap(chip), Ok(1 << 4));
        assert_eq!(release(chip, 4, 99), Ok(()));
    }

    /// A reader accepts a reading only under one settled generation, so a
    /// reader that meets a record a writer is inside reports that the record
    /// moved rather than answering words that are half one reading and half
    /// another. This drives that state directly rather than waiting for a race
    /// to produce it.
    #[test]
    fn a_reader_refuses_a_record_a_writer_is_inside() {
        // Function 1 carries the health record no other test in this file
        // reads.
        let chip = 1;
        let record = record(chip).expect("the table carries this function");
        let generation = record.generation.swap(0, Ordering::AcqRel);
        assert_eq!(established(chip), Err(Refusal::Unsettled));
        assert_eq!(state(chip, 0), Err(Refusal::Unsettled));
        assert_eq!(rngd_manage_device_state(chip, 0), UNSETTLED);
        record
            .generation
            .store(following(generation), Ordering::Release);
        assert_eq!(established(chip), Ok(Reading::Unestablished));
        assert_eq!(state(chip, 0), Ok(1));
    }

    /// A settled claim leaves the state word carrying its holder, and the
    /// pair under that word is the process and the name that process runs
    /// under. The generation beside the holder moved once for the claim and
    /// once for the release, so the element the release leaves free is a
    /// different state from the element the claim found.
    #[test]
    fn a_settled_claim_carries_the_process_and_its_name() {
        // Function 2 is named by no other test in this file.
        let chip = 2;
        let slot = slot(chip, 1).expect("the table carries this element");
        let before = generation(slot.state.load(Ordering::Acquire));
        assert_eq!(claim_named(chip, 1, 7, b"furiosa-smi"), Ok(()));
        let taken = slot.state.load(Ordering::Acquire);
        assert_eq!(holding(taken), 7);
        assert_eq!(generation(taken), before.wrapping_add(1));
        let row = holder(chip, 1).expect("a held element answers its holder");
        assert_eq!(row.process, 7);
        assert_eq!(row.command(), b"furiosa-smi");
        let mut buffer = [0u8; 64];
        let Fill::Wrote(written) = holders(chip, &mut buffer) else {
            panic!("a held function renders its holder table")
        };
        let text = core::str::from_utf8(&buffer[..written])
            .expect("the rendering is text");
        assert_eq!(text, "1 7 furiosa-smi\n");
        assert_eq!(release(chip, 1, 7), Ok(()));
        assert_eq!(holder(chip, 1), Err(Refusal::NotHeld));
        let freed = slot.state.load(Ordering::Acquire);
        assert_eq!(holding(freed), 0);
        assert_eq!(generation(freed), before.wrapping_add(2));
    }

    /// A claim of an element this table carries answers what
    /// `npu_pe_ncdev_open` answers and nothing else. The vendor reserves a
    /// free element and returns zero, and refuses a held one with
    /// `PE(%u) already in use`, which is `-EBUSY`. Those are the two answers
    /// for such an element; a function the table does not carry answers
    /// `-ENODEV`, which this asserts as well, and the reader's `-EAGAIN` is
    /// among none of them.
    #[test]
    fn a_claim_answers_what_the_vendor_open_answers() {
        // Function 1 carries no holder in any other test of this file.
        let chip = 1;
        assert_eq!(claim_named(chip, 2, 313, b"furiosa-smi"), Ok(()));
        assert_eq!(rngd_manage_claim(chip, 3, 313), 0);
        let refused = claim_named(chip, 2, 314, b"furiosa-smi");
        assert_eq!(refused, Err(Refusal::Held(313)));
        assert_eq!(rngd_manage_claim(chip, 2, 314), HELD);
        assert_eq!(HELD, -16);
        assert_eq!(rngd_manage_claim(chip, 2, 314), -16);
        assert_eq!(
            rngd_manage_claim(u32::try_from(FUNCTIONS).unwrap_or(0), 0, 314),
            ABSENT
        );
        assert_eq!(release(chip, 2, 313), Ok(()));
        assert_eq!(rngd_manage_claim(chip, 2, 314), 0);
        assert_eq!(release(chip, 2, 314), Ok(()));
        assert_eq!(release(chip, 3, 313), Ok(()));
    }

    /// A holder is a process and the incarnation of that process, so a
    /// thread-group number the kernel gave to another task frees nothing the
    /// old task held. This is the number a reaper reads and the number it
    /// names when it frees: reading the pair and naming the pair is what keeps
    /// a recycled number from taking a living holder's element, and what keeps
    /// a dead holder's slot from standing forever.
    #[test]
    fn a_recycled_number_frees_no_other_incarnation() {
        // Function 1 carries no holder in any other test of this file.
        let chip = 1;
        let first = 0x0001_0000_0000_1111;
        let second = 0x0002_0000_0000_2222;
        assert_eq!(claim_identified(chip, 5, 2002, first, b"worker"), Ok(()));
        let held = holder(chip, 5).expect("the element carries a holder");
        assert_eq!(held.process, 2002);
        assert_eq!(held.token, first);
        assert_eq!(held.command(), b"worker");

        // The same number on another incarnation frees nothing.
        assert_eq!(
            release_identified(chip, 5, 2002, second),
            Err(Refusal::NotHeld)
        );
        assert_eq!(
            rngd_manage_release_identified(chip, 5, 2002, second),
            NOT_HELD
        );
        assert_eq!(occupied(chip, 5), Ok(true));
        assert_eq!(holder(chip, 5).map(|held| held.token), Ok(first));

        // The kernel half reads the pair in one call.
        let mut token = UNIDENTIFIED;
        // SAFETY: `token` addresses eight writable bytes on this frame that no
        // other thread reads or writes while this call runs.
        let answered =
            unsafe { rngd_manage_holder_identity(chip, 5, &raw mut token) };
        assert_eq!(answered, 2002);
        assert_eq!(token, first);

        // The incarnation that holds it frees it.
        assert_eq!(release_identified(chip, 5, 2002, first), Ok(()));
        assert_eq!(occupied(chip, 5), Ok(false));

        // A free element answers the pair as no holder at all.
        let mut token = first;
        // SAFETY: as above.
        let answered =
            unsafe { rngd_manage_holder_identity(chip, 5, &raw mut token) };
        assert_eq!(answered, 0);
        assert_eq!(token, UNIDENTIFIED);

        // A holder recorded by number alone answers to every token, because
        // the number is all the table was told.
        assert_eq!(claim_named(chip, 6, 2002, b"worker"), Ok(()));
        assert_eq!(holder(chip, 6).map(|held| held.token), Ok(UNIDENTIFIED));
        assert_eq!(release_identified(chip, 6, 2002, second), Ok(()));
        assert_eq!(occupied(chip, 6), Ok(false));
    }

    /// The protocol promises a reader one settled pair or a refusal, so a
    /// reader running beside a writer answers a process and the name beside it
    /// or answers that the pair moved, and never a process with an empty name.
    /// A run in which the reader caught no holder at all establishes nothing,
    /// so the count of the pairs it did catch is asserted as well.
    #[test]
    fn a_reader_never_observes_a_holder_without_its_command() {
        // Function 3 is named by no other test in this file.
        let chip = 3;
        let process = 4242;
        let name: &[u8] = b"furiosa-smi";
        let rounds = 200_000;
        let stop = AtomicBool::new(false);
        let caught = AtomicUsize::new(0);
        let torn = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..rounds {
                    if claim_named(chip, 0, process, name).is_ok() {
                        let _ = release(chip, 0, process);
                    }
                }
                stop.store(true, Ordering::Release);
            });
            scope.spawn(|| {
                while !stop.load(Ordering::Acquire) {
                    match holder(chip, 0) {
                        Ok(row) => {
                            caught.fetch_add(1, Ordering::Relaxed);
                            if row.process != process || row.command() != name {
                                torn.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err(Refusal::NotHeld) | Err(Refusal::Unsettled) => (),
                        Err(_) => {
                            torn.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        });
        assert_eq!(
            torn.load(Ordering::Acquire),
            0,
            "a reader answered a holder the protocol never settled"
        );
        assert!(
            caught.load(Ordering::Acquire) > 0,
            "the reader caught no holder at all, so this run establishes \
             nothing"
        );
        assert_eq!(bitmap(chip), Ok(0));
    }

    /// `pe_occupancy` publishes the driver's own bitmap, in the format
    /// `contrib/polytime-machine-npu/src/arch/furiosa/rngd/runtime.rs:297-298`
    /// parses: eight whitespace fields, one per processing element. That
    /// reader accepts a chip only when every field is `0`, so a held element
    /// must both set its bit and spell the field the reader refuses.
    #[test]
    fn the_bitmap_and_the_rendering_are_one_word() {
        // Function 4 is named by no other test in this file.
        let chip = 4;
        assert_eq!(bitmap(chip), Ok(0));
        let mut buffer = [0u8; 64];
        let Fill::Wrote(written) = occupancy(chip, &mut buffer) else {
            panic!("an idle function renders its occupancy")
        };
        let text = core::str::from_utf8(&buffer[..written])
            .expect("the rendering is text");
        assert_eq!(text, "0\n0\n0\n0\n0\n0\n0\n0\n");
        assert_eq!(text.split_whitespace().count(), 8);
        assert!(text.split_whitespace().all(|field| field == "0"));

        assert_eq!(claim_named(chip, 3, 900, b"furiosa-llm"), Ok(()));
        assert_eq!(bitmap(chip), Ok(1 << 3));
        let Fill::Wrote(written) = occupancy(chip, &mut buffer) else {
            panic!("a held function renders its occupancy")
        };
        let text = core::str::from_utf8(&buffer[..written])
            .expect("the rendering is text");
        assert_eq!(text, "0\n0\n0\n1\n0\n0\n0\n0\n");
        assert_eq!(text.split_whitespace().count(), 8);
        assert!(text.split_whitespace().any(|field| field != "0"));

        assert_eq!(release(chip, 3, 900), Ok(()));
        assert_eq!(bitmap(chip), Ok(0));
        assert_eq!(
            bitmap(u32::try_from(FUNCTIONS).unwrap_or(0)),
            Err(Refusal::Absent)
        );
    }

    /// `device_state` answers `0` only for a function a reading established as
    /// alive, and `1` for every other function, which includes the one nothing
    /// read. The probe at
    /// `contrib/polytime-machine-npu/src/arch/furiosa/device.rs:47-54` accepts
    /// only `0`, so this is what stands between a reading and that acceptance.
    #[test]
    fn device_state_answers_one_until_a_reading_establishes_health() {
        // Function 5 is named by no other test in this file.
        let chip = 5;
        assert_eq!(established(chip), Ok(Reading::Unestablished));
        assert_eq!(state(chip, 0), Ok(1));
        assert_eq!(rngd_manage_device_state(chip, 0), 1);

        let advancing = Reading::Doorbell {
            hardware: 0,
            first: 0x11,
            second: 0x12,
        };
        assert_eq!(establish(chip, advancing), Ok(()));
        assert_eq!(established(chip), Ok(advancing));
        assert_eq!(state(chip, 0), Ok(0));
        assert_eq!(rngd_manage_device_state(chip, 0), 0);
        // A hardware-error word the caller read itself answers one, whatever
        // the heartbeat did.
        assert_eq!(state(chip, 1), Ok(1));

        let standing = Reading::Doorbell {
            hardware: 0,
            first: 7,
            second: 7,
        };
        assert_eq!(establish(chip, standing), Ok(()));
        assert_eq!(state(chip, 0), Ok(1));

        let faulted = Reading::Doorbell {
            hardware: 4,
            first: 1,
            second: 2,
        };
        assert_eq!(establish(chip, faulted), Ok(()));
        assert_eq!(state(chip, 0), Ok(1));

        assert_eq!(establish(chip, Reading::Unestablished), Ok(()));
        assert_eq!(state(chip, 0), Ok(1));

        let beyond = u32::try_from(FUNCTIONS).unwrap_or(0);
        assert_eq!(state(beyond, 0), Err(Refusal::Absent));
        assert_eq!(established(beyond), Err(Refusal::Absent));
        assert_eq!(rngd_manage_device_state(beyond, 0), ABSENT);
    }

    /// The number `device_state` publishes never stands without the reason, so
    /// a function nothing read names what is missing rather than leaving a
    /// reader to guess why the answer is one.
    #[test]
    fn the_health_source_names_what_established_the_answer() {
        // Function 6 is named by no other test in this file.
        let chip = 6;
        let mut buffer = [0u8; 64];
        let Fill::Wrote(written) = source(chip, &mut buffer) else {
            panic!("a function with no reading names that")
        };
        let text = core::str::from_utf8(&buffer[..written])
            .expect("the rendering is text");
        assert_eq!(text, "unestablished");

        let reading = Reading::Doorbell {
            hardware: 0,
            first: 17,
            second: 18,
        };
        assert_eq!(establish(chip, reading), Ok(()));
        let Fill::Wrote(written) = source(chip, &mut buffer) else {
            panic!("a function with a reading names it")
        };
        let text = core::str::from_utf8(&buffer[..written])
            .expect("the rendering is text");
        assert_eq!(text, "doorbell,hardware=0,heartbeat=17->18");
        assert_eq!(state(chip, 0), Ok(0));
        assert_eq!(establish(chip, Reading::Unestablished), Ok(()));
    }

    /// Process zero is the idle task, which opens nothing and holds nothing,
    /// so neither a claim nor a release in its name is an operation this table
    /// can answer.
    #[test]
    fn the_idle_task_neither_claims_nor_releases() {
        // Function 7 is named by no other test in this file.
        let chip = 7;
        assert_eq!(claim_named(chip, 0, 0, b"swapper"), Err(Refusal::NotHeld));
        assert_eq!(release(chip, 0, 0), Err(Refusal::NotHeld));
        assert_eq!(bitmap(chip), Ok(0));
        assert_eq!(claim_named(chip, 0, 5, b"sh"), Ok(()));
        assert_eq!(release(chip, 0, 0), Err(Refusal::NotHeld));
        assert_eq!(bitmap(chip), Ok(1));
        assert_eq!(release(chip, 0, 5), Ok(()));
    }

    /// One contention run, counted by the kind of answer each call gave.
    ///
    /// Every field is a count of one answer: a run that refuses nothing
    /// carries `claims` claims, the same number of `releases`, and zero in
    /// every other field.
    #[derive(Debug, Default)]
    struct Counts {
        /// Claims that took the element.
        claims: usize,
        /// Claims refused with the holder's identifier, which is `-EBUSY`.
        held: usize,
        /// Claims refused because the slot moved, which is `-EAGAIN`.
        claim_unsettled: usize,
        /// Releases that freed the element.
        releases: usize,
        /// Releases refused because the caller held nothing.
        not_held: usize,
        /// Releases refused because the slot moved, which is `-EAGAIN`.
        release_unsettled: usize,
        /// Answers no path of this protocol carries.
        absent: usize,
    }

    impl Counts {
        /// Adds one run's counts to another's.
        fn join(&mut self, other: &Self) {
            self.claims += other.claims;
            self.held += other.held;
            self.claim_unsettled += other.claim_unsettled;
            self.releases += other.releases;
            self.not_held += other.not_held;
            self.release_unsettled += other.release_unsettled;
            self.absent += other.absent;
        }
    }

    /// Runs `threads` threads of `rounds` claim-and-release rounds each on one
    /// element, and answers what every call answered.
    ///
    /// Each thread claims the same element under its own process number and
    /// releases what it claimed, so every release names the element that
    /// thread holds: a release that answers anything but success is the
    /// protocol failing, never the test asking for something it does not
    /// hold.
    fn contend(
        chip: u32,
        element: usize,
        threads: usize,
        rounds: usize,
    ) -> Counts {
        let mut total = Counts::default();
        std::thread::scope(|scope| {
            let mut handles = std::vec::Vec::new();
            for index in 0..threads {
                handles.push(scope.spawn(move || {
                    let process = 2000 + u32::try_from(index).unwrap_or(0);
                    let mut counts = Counts::default();
                    for _ in 0..rounds {
                        match claim_named(chip, element, process, b"worker") {
                            Ok(()) => {
                                counts.claims += 1;
                                match release(chip, element, process) {
                                    Ok(()) => counts.releases += 1,
                                    Err(Refusal::NotHeld) => {
                                        counts.not_held += 1
                                    }
                                    Err(Refusal::Unsettled) => {
                                        counts.release_unsettled += 1;
                                    }
                                    Err(Refusal::Absent | Refusal::Held(_)) => {
                                        counts.absent += 1;
                                    }
                                }
                            }
                            Err(Refusal::Held(_)) => counts.held += 1,
                            Err(Refusal::Unsettled) => {
                                counts.claim_unsettled += 1
                            }
                            Err(Refusal::Absent | Refusal::NotHeld) => {
                                counts.absent += 1;
                            }
                        }
                    }
                    counts
                }));
            }
            for handle in handles {
                let counts = handle.join().expect("a contending thread ended");
                total.join(&counts);
            }
        });
        total
    }

    /// Two threads contending for one element leave every release answered and
    /// the element free.
    #[test]
    fn two_threads_release_every_element_they_claim() {
        // Function 5 carries no holder in any other test of this file.
        let chip = 5;
        let counts = contend(chip, 0, 2, 200_000);
        std::eprintln!("two threads, element 0 of npu5: {counts:?}");
        assert_eq!(
            counts.release_unsettled, 0,
            "a release refused under contention"
        );
        assert_eq!(
            counts.claim_unsettled, 0,
            "a claim answered a contention code"
        );
        assert_eq!(counts.not_held, 0, "a release lost the element it claimed");
        assert_eq!(
            counts.absent, 0,
            "an answer no path of this protocol carries"
        );
        assert_eq!(
            counts.claims, counts.releases,
            "a claim outlived its release"
        );
        assert_eq!(
            bitmap(chip),
            Ok(0),
            "an element stayed held after every thread joined"
        );
        let mut buffer = [0u8; 256];
        assert_eq!(holders(chip, &mut buffer), Fill::Wrote(0));
    }

    /// Four threads contending for one element leave every release answered
    /// and the element free.
    #[test]
    fn four_threads_release_every_element_they_claim() {
        // Function 6 carries no holder in any other test of this file.
        let chip = 6;
        let counts = contend(chip, 1, 4, 200_000);
        std::eprintln!("four threads, element 1 of npu6: {counts:?}");
        assert_eq!(
            counts.release_unsettled, 0,
            "a release refused under contention"
        );
        assert_eq!(
            counts.claim_unsettled, 0,
            "a claim answered a contention code"
        );
        assert_eq!(counts.not_held, 0, "a release lost the element it claimed");
        assert_eq!(
            counts.absent, 0,
            "an answer no path of this protocol carries"
        );
        assert_eq!(
            counts.claims, counts.releases,
            "a claim outlived its release"
        );
        assert_eq!(
            bitmap(chip),
            Ok(0),
            "an element stayed held after every thread joined"
        );
        let mut buffer = [0u8; 256];
        assert_eq!(holders(chip, &mut buffer), Fill::Wrote(0));
    }

    /// Every reader takes all eight fields, and a text carrying fewer is no
    /// reading.
    ///
    /// `od -c` on an idle RNGD card answers `0  \n` eight times, which is
    /// what an idle function renders here, and a reader that takes one line
    /// takes one eighth of it. [`occupancy_fields`] is the reader this
    /// driver's own halves go through, and it answers a text only when that
    /// text is exactly [`ELEMENTS`] fields.
    #[test]
    fn a_reader_takes_all_eight_fields_or_none() {
        // Function 7 is named by no other test in this file.
        let chip = 7;
        let mut buffer = [0u8; 64];
        let Fill::Wrote(written) = occupancy(chip, &mut buffer) else {
            panic!("an idle function renders its occupancy")
        };
        assert_eq!(written, OCCUPANCY_BYTES);
        let rendering = &buffer[..written];
        assert_eq!(rendering, b"0\n0\n0\n0\n0\n0\n0\n0\n");
        assert_eq!(occupancy_fields(rendering), Some([0; ELEMENTS]));

        assert_eq!(claim_named(chip, 6, 901, b"furiosa-llm"), Ok(()));
        let Fill::Wrote(written) = occupancy(chip, &mut buffer) else {
            panic!("a held function renders its occupancy")
        };
        let rendering = &buffer[..written];
        assert_eq!(
            occupancy_fields(rendering),
            Some([0, 0, 0, 0, 0, 0, 1, 0]),
            "the sixth element is held, so the sixth field is the one set"
        );
        assert_eq!(release(chip, 6, 901), Ok(()));

        // One line is one eighth of the attribute, and one eighth is no
        // reading: a reader handed it would read an idle function out of a
        // function holding seven elements.
        assert_eq!(occupancy_fields(b"0\n"), None);
        assert_eq!(occupancy_fields(b"0\n0\n0\n0\n0\n0\n0\n"), None);
        // A ninth field is not this attribute either.
        assert_eq!(occupancy_fields(b"0\n0\n0\n0\n0\n0\n0\n0\n0\n"), None);
        // The separator is a newline and nothing else, and the field is a
        // flag and nothing else.
        assert_eq!(occupancy_fields(b"0 0 0 0 0 0 0 0 "), None);
        assert_eq!(occupancy_fields(b"0\n0\n0\n2\n0\n0\n0\n0\n"), None);
        assert_eq!(occupancy_fields(b""), None);
    }

    /// The kernel boundary answers the count it took and never a shorter one.
    #[test]
    fn the_boundary_answers_eight_or_refuses() {
        let whole = b"0\n0\n0\n1\n0\n0\n0\n0\n";
        let mut flags = [9u8; ELEMENTS];
        let length = i32::try_from(whole.len()).expect("a small count");
        // SAFETY: `whole` addresses `length` readable bytes this frame owns,
        // `flags` addresses `ELEMENTS` writable bytes on this frame, and no
        // other thread touches either while this call runs.
        let taken = unsafe {
            rngd_manage_occupancy_fields(
                whole.as_ptr(),
                length,
                flags.as_mut_ptr(),
            )
        };
        assert_eq!(taken, 8);
        assert_eq!(flags, [0, 0, 0, 1, 0, 0, 0, 0]);

        let part = b"0\n";
        let mut untouched = [9u8; ELEMENTS];
        let length = i32::try_from(part.len()).expect("a small count");
        // SAFETY: as above.
        let taken = unsafe {
            rngd_manage_occupancy_fields(
                part.as_ptr(),
                length,
                untouched.as_mut_ptr(),
            )
        };
        assert_eq!(taken, MALFORMED);
        assert_eq!(
            untouched, [9u8; ELEMENTS],
            "a refused reading wrote a flag"
        );

        let mut flags = [9u8; ELEMENTS];
        // SAFETY: as above, with a negative length, which is what a refused
        // rendering answers and which this call reads as no text at all.
        let taken = unsafe {
            rngd_manage_occupancy_fields(
                whole.as_ptr(),
                -19,
                flags.as_mut_ptr(),
            )
        };
        assert_eq!(taken, MALFORMED);
    }
}
