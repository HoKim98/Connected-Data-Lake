//! The guest every stepping fixture runs, assembled and read back as a real
//! one.
//!
//! A hand-written table of guest bodies belongs nowhere near the crate the
//! passes live in, because a mirror of the guest is a second truth: two
//! statements of one program are free to drift and the one nothing measures is
//! the one that stops being true. What is here is not a mirror and not a
//! table. It is a builder: a fixture names the instructions it wants, and they
//! are laid out, encoded through [`polyasm_format::executable::encode`],
//! wrapped in a `.poly` envelope, written to disk, read back and decoded
//! before anything runs them. So it is the codec and never this module that
//! decides the frames are well formed, and the records a fixture indexes by
//! are the records the image came back carrying.
//!
//! # Why a record's ordinal is checked and not assumed
//!
//! A fixture calls a record by the number [`Guest::record`] answered, and the
//! format numbers records by their order in the image, which is strictly
//! ascending name order. Those two numberings agree only while the names a
//! fixture gives ascend in the order it gives them, so [`Guest::build`]
//! refuses a guest whose names do not, and reads the names back off the
//! decoded image to say they came back in the order they went in. An
//! unchecked assumption here would put every call in every fixture one record
//! off with nothing failing.

use std::sync::atomic::{AtomicU64, Ordering};

use ::wasm_direct_core::primitive::Primitive;

use ::polyasm_format::{
    Container, Header, decode_container, decode_sections, encode_container,
    executable::{
        AbiParam, CallingConvention, DefinedFunction, Function, Image,
        InstructionRecord, InstructionStream, Linkage, Opcode, OperandLayout,
        PACKED_REGISTER_BITS, ScalarType, decode, encode,
    },
    syscall::Id,
};

/// How much linear memory the image these fixtures run is given.
///
/// The environment a fixture lends and the memory the image declares are one
/// number, so it is stated here and read from here on both sides. Two
/// statements of it would let a run address memory the image never claimed.
pub const LINEAR_BYTES: usize = 4096;

/// Where the guest stack sits inside that memory.
pub const STACK_BASE: u64 = 2048;

/// How many bytes of stack stand above that base.
pub const STACK_BYTES: u64 = 1024;

/// The widest access any body below makes.
pub const MAX_ACCESS_BYTES: u32 = 8;

/// The host operation the crossing fixture names.
pub const WOKEN: Id = Id::RuntimeWake;

/// The byte a frame's operands begin at, counted from the frame's own start.
///
/// Two, which is the tag the frame opens with. A frame's advance is this plus
/// the operands it carries, and that sum is the distance a transfer's
/// displacement is measured in.
const OPERAND_OFFSET: u16 = 2;

/// How many bytes a transfer's displacement occupies.
const DISPLACEMENT_BYTES: usize = size_of::<i32>();

/// How many source records the envelope this module writes carries.
///
/// None. A source-language artifact writes its domain records ahead of the
/// section table and this image has none, so the payload is the table itself
/// and the header has to say so, or the two readings of one payload disagree
/// and the opener refuses the file.
const NO_SOURCES: u32 = 0;

/// How far apart two records are laid out, in bytes of alignment.
///
/// One, so a record begins where the record before it ended. The layout this
/// module computes for a call's displacement is the linker's layout only
/// while that holds.
const RECORD_ALIGNMENT: u32 = 1;

/// How many images this process has written out.
///
/// The process identifier alone is not one name per file: every fixture in
/// one binary shares it, the harness runs them on threads at once, and each
/// writes the image, reads it and takes the file away. One would read what
/// another overwrote and a third would find no file at all. Counting up gives
/// every write its own name.
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// Where one transfer inside a body lands.
///
/// A landing is a position in the body that names it, which is what
/// [`Body::here`] answers, and never a byte offset or a record. The two are
/// both numbers and only this says which one a fixture wrote.
#[derive(Copy, Clone, Debug)]
pub enum Reach {
    /// The instruction standing at this position in the same body.
    Step(usize),
}

/// One instruction of a body being built, before its transfer is placed.
///
/// A transfer is held apart from the rest because its operand bytes cannot be
/// written until every advance and every record's placement is known: the
/// wire spells a transfer as a displacement from the frame that makes it, and
/// that displacement is the difference of two program counters neither of
/// which exists while the instruction is being named.
enum Built {
    /// An instruction whose operands stand as the bytes it carries.
    Plain(Opcode, Vec<u8>),
    /// A transfer inside one body, naming its landing by position.
    Lands(Opcode, Vec<u8>, usize),
    /// An entry into another record, naming it by the ordinal it carries.
    Enters(Opcode, Vec<u8>, usize),
}

/// One record's instructions, named one at a time.
#[derive(Default)]
pub struct Body {
    built: Vec<Built>,
}

impl Body {
    /// Answers the position the next instruction named will stand at.
    ///
    /// This is what a transfer lands on, so it is taken before the loop body
    /// is written rather than counted afterwards.
    pub fn here(&self) -> usize {
        self.built.len()
    }

    /// Places a whole word in a register.
    pub fn constant(&mut self, into: u8, value: i64) {
        let mut operands = vec![into];
        operands.extend_from_slice(&value.to_le_bytes());
        self.built.push(Built::Plain(Opcode::Xconst64, operands));
    }

    /// Adds a folded constant to a register.
    pub fn add(&mut self, into: u8, left: u8, added: u32) {
        let mut operands = vec![into, left];
        operands.extend_from_slice(&added.to_le_bytes());
        self.built.push(Built::Plain(Opcode::Xadd64U32, operands));
    }

    /// Copies one register into another.
    pub fn mov(&mut self, into: u8, from: u8) {
        self.built
            .push(Built::Plain(Opcode::Xmov, vec![into, from]));
    }

    /// Reads a whole word out of linear memory.
    pub fn load(&mut self, into: u8, base: u8, offset: i32) {
        self.built.push(Built::Plain(
            Opcode::XLoad64LeO32,
            displaced(vec![into, base], offset),
        ));
    }

    /// Reads one byte out of linear memory.
    pub fn load_byte(&mut self, into: u8, base: u8, offset: i32) {
        self.built.push(Built::Plain(
            Opcode::XLoad8U32O32,
            displaced(vec![into, base], offset),
        ));
    }

    /// Writes a whole word into linear memory.
    ///
    /// The operand order is the store's own and is not the load's: the
    /// address comes first and the register written from comes last, which is
    /// the shape the primary access schema reads for a family whose direction
    /// is a write.
    pub fn store(&mut self, base: u8, offset: i32, from: u8) {
        let mut operands = displaced(vec![base], offset);
        operands.push(from);
        self.built
            .push(Built::Plain(Opcode::XStore64LeO32, operands));
    }

    /// Enters another record and comes back.
    pub fn call(&mut self, record: usize) {
        self.built
            .push(Built::Enters(Opcode::Call, Vec::new(), record));
    }

    /// Enters another record carrying two arguments into its first registers.
    ///
    /// The format spells this as the moves and the entry together, so both
    /// sources are read before either destination is written. A caller that
    /// placed the arguments itself would have had to name a scratch register
    /// for whichever of the two collides.
    pub fn call_two(&mut self, first: u8, second: u8, record: usize) {
        self.built.push(Built::Enters(
            Opcode::Call2,
            vec![first, second],
            record,
        ));
    }

    /// Crosses to the host.
    pub fn host_call(&mut self, operation: Id) {
        self.built.push(Built::Plain(
            Opcode::CallIndirectHost,
            vec![operation.to_byte()],
        ));
    }

    /// Transfers while a register stands below a folded constant.
    pub fn branch_if_below_constant(
        &mut self,
        register: u8,
        bound: u32,
        lands: Reach,
    ) {
        let mut operands = vec![register];
        operands.extend_from_slice(&bound.to_le_bytes());
        let Reach::Step(target) = lands;
        self.built
            .push(Built::Lands(Opcode::BrIfXult64U32, operands, target));
    }

    /// Transfers unconditionally.
    pub fn jump(&mut self, lands: Reach) {
        let Reach::Step(target) = lands;
        self.built
            .push(Built::Lands(Opcode::Jump, Vec::new(), target));
    }

    /// Opens a frame.
    pub fn push_frame(&mut self) {
        self.built.push(Built::Plain(Opcode::PushFrame, Vec::new()));
    }

    /// Closes a frame.
    pub fn pop_frame(&mut self) {
        self.built.push(Built::Plain(Opcode::PopFrame, Vec::new()));
    }

    /// Opens a frame that reserves `bytes` and promises the bank `mask` names.
    ///
    /// The word is [`::polyasm_format::saved::carried`]'s and not one written
    /// here, so a fixture cannot pack an extent and a bank in a way no
    /// frontend would, and the mask it hands over is refused before a step is
    /// built where the format answers nothing for it.
    pub fn push_frame_save(&mut self, bytes: u32, mask: u32) -> Option<()> {
        let word =
            ::polyasm_format::saved::carried(::polyasm_format::saved::FrameSave {
                extent_bytes: bytes,
                preserved_mask: mask,
            })?;
        self.built.push(Built::Plain(
            Opcode::PushFrameSave,
            word.to_le_bytes().to_vec(),
        ));
        Some(())
    }

    /// Closes the frame [`Self::push_frame_save`] opened, restoring the bank.
    pub fn pop_frame_restore(&mut self, bytes: u32, mask: u32) -> Option<()> {
        let word =
            ::polyasm_format::saved::carried(::polyasm_format::saved::FrameSave {
                extent_bytes: bytes,
                preserved_mask: mask,
            })?;
        self.built.push(Built::Plain(
            Opcode::PopFrameRestore,
            word.to_le_bytes().to_vec(),
        ));
        Some(())
    }

    /// Opens a frame whose word is written here rather than packed.
    ///
    /// What no frontend may produce and every machine must refuse: a bank
    /// naming a register a body may not keep a value in across a call.
    /// [`Self::push_frame_save`] cannot express it, because
    /// [`::polyasm_format::saved::carried`] answers nothing for such a mask,
    /// which is the refusal being tested one layer down.
    pub fn push_frame_promising(&mut self, bytes: u32, mask: u32) {
        let word = bytes | mask.wrapping_shl(u32::BITS.wrapping_div(2));
        self.built.push(Built::Plain(
            Opcode::PushFrameSave,
            word.to_le_bytes().to_vec(),
        ));
    }

    /// Reserves slack inside the open frame.
    pub fn stack_alloc(&mut self, bytes: u32) {
        self.built.push(Built::Plain(
            Opcode::StackAlloc32,
            bytes.to_le_bytes().to_vec(),
        ));
    }

    /// Releases that slack.
    pub fn stack_free(&mut self, bytes: u32) {
        self.built.push(Built::Plain(
            Opcode::StackFree32,
            bytes.to_le_bytes().to_vec(),
        ));
    }

    /// Reads the frame pointer into a register.
    pub fn read_frame(&mut self, into: u8) {
        self.one_register(Opcode::XmovFp, into);
    }

    /// Names one step whose whole operand list is a single register.
    ///
    /// The opcode comes from the caller for the reason [`Body::two_registers`]
    /// takes one: which register the slot names is the row's own answer, and a
    /// helper per row would be this module restating the registry. The wire
    /// order is the schema's own, which for a single-register row is the one
    /// byte and nothing after it.
    pub fn one_register(&mut self, opcode: Opcode, register: u8) {
        self.built.push(Built::Plain(opcode, vec![register]));
    }

    /// Names one step that reads a register and writes another.
    ///
    /// The opcode comes from the caller and no helper is written per vector
    /// operation, because which file each slot names is the registry's answer
    /// and a helper per operation would be this module restating it. The wire
    /// order is the schema's own: two register bytes, first slot first.
    pub fn two_registers(&mut self, opcode: Opcode, into: u8, from: u8) {
        self.built.push(Built::Plain(opcode, vec![into, from]));
    }

    /// Names one step that reads two registers and writes a third.
    pub fn three_registers(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
    ) {
        self.built
            .push(Built::Plain(opcode, vec![into, left, right]));
    }

    /// Names one step that reads three registers and writes a fourth.
    ///
    /// The wire order is the four-register schemas' own: the written register
    /// first, then the three read in the order the registry gives them. Which
    /// of the three is a condition and which are values is the row's own
    /// answer and never this builder's — and it is the *schema* that answers
    /// it now, since the registry split the one four-register shape into
    /// `SelectRegisters`, `AccumulateRegisters` and `CountedCompare`.
    pub fn four_registers(
        &mut self,
        opcode: Opcode,
        into: u8,
        first: u8,
        second: u8,
        third: u8,
    ) {
        self.built
            .push(Built::Plain(opcode, vec![into, first, second, third]));
    }

    /// Names one step whose three register names ride in one packed word.
    ///
    /// The word is what the `PackedRegisters` schema reads: three names of
    /// [`PACKED_REGISTER_BITS`] bits each, written register
    /// first, little end first on the wire. The shift comes from the format
    /// rather than from a number here, so a registry that widened a name
    /// widens this with it.
    pub fn packed_registers(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
    ) {
        let packed = u16::from(into)
            | (u16::from(left) << PACKED_REGISTER_BITS)
            | (u16::from(right) << (PACKED_REGISTER_BITS * 2));
        self.built
            .push(Built::Plain(opcode, packed.to_le_bytes().to_vec()));
    }

    /// Names one step that reads two registers and a lane order.
    ///
    /// The order rides behind the three register bytes as sixteen bytes,
    /// little end first, which is what the `ThreeRegistersU128` schema reads.
    pub fn three_registers_ordered(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
        order: u128,
    ) {
        let mut operands = vec![into, left, right];
        operands.extend_from_slice(&order.to_le_bytes());
        self.built.push(Built::Plain(opcode, operands));
    }

    /// Names one guarded access, whose one register byte is followed by the
    /// word that packs the other three and the displacement.
    pub fn guarded(&mut self, opcode: Opcode, register: u8, word: u32) {
        let mut operands = vec![register];
        operands.extend_from_slice(&word.to_le_bytes());
        self.built.push(Built::Plain(opcode, operands));
    }

    /// Names one step that writes a register out of a four-byte immediate.
    ///
    /// The value rides behind the one register byte, little end first, which
    /// is what the `RegisterU32` schema reads. Apart from [`Body::guarded`],
    /// which reads the same bytes off the wire and means something else by
    /// them: there the word packs three register names and a displacement,
    /// and here it is a value.
    pub fn register_word(&mut self, opcode: Opcode, into: u8, value: u32) {
        let mut operands = vec![into];
        operands.extend_from_slice(&value.to_le_bytes());
        self.built.push(Built::Plain(opcode, operands));
    }

    /// Names one step that writes a register out of an eight-byte immediate.
    ///
    /// The value rides behind the one register byte, little end first, which
    /// is what the `RegisterI64` schema reads. Apart from [`Body::constant`],
    /// which names one opcode and this takes the opcode from its caller.
    pub fn register_long(&mut self, opcode: Opcode, into: u8, value: i64) {
        let mut operands = vec![into];
        operands.extend_from_slice(&value.to_le_bytes());
        self.built.push(Built::Plain(opcode, operands));
    }

    /// Names one step that writes a register out of a sixteen-byte immediate.
    ///
    /// The value rides behind the one register byte, little end first, which
    /// is what the `RegisterU128` schema reads.
    pub fn register_wide(&mut self, opcode: Opcode, into: u8, value: u128) {
        let mut operands = vec![into];
        operands.extend_from_slice(&value.to_le_bytes());
        self.built.push(Built::Plain(opcode, operands));
    }

    /// Names one step that reads one register and a lane index.
    pub fn two_registers_lane(
        &mut self,
        opcode: Opcode,
        into: u8,
        from: u8,
        lane: u8,
    ) {
        self.built
            .push(Built::Plain(opcode, vec![into, from, lane]));
    }

    /// Names one step that reads two registers and a lane index.
    pub fn three_registers_lane(
        &mut self,
        opcode: Opcode,
        into: u8,
        from: u8,
        value: u8,
        lane: u8,
    ) {
        self.built
            .push(Built::Plain(opcode, vec![into, from, value, lane]));
    }

    /// Reads a whole vector out of linear memory.
    pub fn vector_load(
        &mut self,
        opcode: Opcode,
        into: u8,
        base: u8,
        offset: i32,
    ) {
        self.built
            .push(Built::Plain(opcode, displaced(vec![into, base], offset)));
    }

    /// Writes a whole vector into linear memory.
    ///
    /// The base and the displacement come before the register read from,
    /// which is the order every store schema in the format carries and is why
    /// this is no load with two operands swapped.
    pub fn vector_store(
        &mut self,
        opcode: Opcode,
        base: u8,
        offset: i32,
        from: u8,
    ) {
        let mut operands = displaced(vec![base], offset);
        operands.push(from);
        self.built.push(Built::Plain(opcode, operands));
    }

    /// Names one step of the atomic family.
    ///
    /// The wire order is the one the decoder reads: the destination where the
    /// operation names one, then the base, then the four-byte displacement,
    /// then the source where the operation names one. Which of the two ends a
    /// row carries is **the row's own schema** and never a list kept here, so
    /// a fixture spelling a load writes six operand bytes and one spelling an
    /// add writes seven, and neither writes a byte the next frame's tag would
    /// be read out of.
    ///
    /// It was the *operation* that answered this, through two calls that no
    /// longer exist: the format split `Atomic` into `AtomicLoad`,
    /// `AtomicStore` and `Atomic`, which is the whole of what those two calls
    /// said, and says it where a decoder already has to look.
    ///
    /// Answers nothing for the fence, which names no address at all and is
    /// spelled by [`Body::fence`], and for any row that is not of the family.
    pub fn atomic(
        &mut self,
        opcode: Opcode,
        into: u8,
        base: u8,
        offset: i32,
        source: u8,
    ) -> Option<()> {
        let (names_destination, names_source) = match opcode.operand_layout()
        {
            OperandLayout::AtomicLoad => (true, false),
            OperandLayout::AtomicStore => (false, true),
            OperandLayout::Atomic => (true, true),
            _ => return None,
        };
        let mut operands = Vec::new();
        if names_destination {
            operands.push(into);
        }
        operands.push(base);
        operands.extend_from_slice(&offset.to_le_bytes());
        if names_source {
            operands.push(source);
        }
        self.built.push(Built::Plain(opcode, operands));
        Some(())
    }

    /// Orders the accesses around it, and carries no operand.
    pub fn fence(&mut self) {
        self.built
            .push(Built::Plain(Opcode::AtomicFence, Vec::new()));
    }

    /// Refuses, where the guest itself placed the refusal.
    pub fn trap(&mut self) {
        self.built.push(Built::Plain(Opcode::Trap, Vec::new()));
    }

    /// Leaves the record.
    pub fn ret(&mut self) {
        self.built.push(Built::Plain(Opcode::Ret, Vec::new()));
    }
}

/// Answers the operand bytes one displaced access carries after its registers.
fn displaced(mut operands: Vec<u8>, offset: i32) -> Vec<u8> {
    operands.extend_from_slice(&offset.to_le_bytes());
    operands
}

/// Answers how far one built instruction advances the program counter.
fn advance_of(built: &Built) -> Option<u16> {
    let operands = match built {
        Built::Plain(_, operands) => operands.len(),
        Built::Lands(_, leading, _) | Built::Enters(_, leading, _) => {
            leading.len().checked_add(DISPLACEMENT_BYTES)?
        }
    };
    u16::try_from_usize(operands)?.checked_add(OPERAND_OFFSET)
}

/// Answers where each instruction of one record stands inside it, and how far
/// one fetch of the whole record advances.
fn counters(built: &[Built]) -> Option<(Vec<u32>, u32)> {
    let mut counters = Vec::new();
    let mut counter = 0_u32;
    for item in built {
        counters.push(counter);
        counter = counter.checked_add(u32::from(advance_of(item)?))?;
    }
    Some((counters, counter))
}

/// The whole program one fixture names, before any of it is encoded.
#[derive(Default)]
pub struct Guest {
    named: Vec<(String, Body)>,
    entry: Option<u32>,
}

impl Guest {
    /// Adds one record and answers the ordinal the image will give it.
    pub fn record(&mut self, name: &str, body: Body) -> usize {
        let at = self.named.len();
        self.named.push((name.to_owned(), body));
        at
    }

    /// Names the record a run begins at.
    pub fn enter(&mut self, record: usize) {
        self.entry = u32::try_from_usize(record);
    }

    /// Answers the container bytes, through a file on disk.
    ///
    /// The round trip is the point. A guest handed straight to a backend
    /// proves that this module and that backend agree; a guest written out as
    /// a `.poly` and read back proves that what the backend steps is what the
    /// format carries. The envelope is written and not the bare section
    /// table: an opener reads a payload as domain records followed by a table,
    /// or as a table alone where the header says there are no source records,
    /// and a payload with no envelope around it is neither.
    pub fn build(&self) -> Result<Vec<u8>, String> {
        self.ascending()?;

        let mut starts = Vec::new();
        let mut placed = 0_u32;
        for (name, body) in &self.named {
            let (_counters, size) = counters(&body.built)
                .ok_or_else(|| format!("record {name} outgrew a counter"))?;
            starts.push(placed);
            placed = placed
                .checked_add(size)
                .ok_or_else(|| format!("record {name} outgrew the image"))?;
        }

        let mut image = Image::empty(self.entry);
        for ((name, body), start) in self.named.iter().zip(&starts) {
            image.push_function(Function::defined(DefinedFunction {
                alignment: RECORD_ALIGNMENT,
                call_conv: CallingConvention::Fast,
                linkage: Linkage::Export,
                name: name.to_string(),
                params: Vec::new(),
                returns: vec![AbiParam::normal(ScalarType::I32)],
                relocations: Vec::new(),
                stream: framed(&body.built, *start, &starts)?,
            }))
        }

        let section =
            encode(&image).map_err(|error| format!("the image: {error}"))?;
        let functions = u32::try_from_usize(image.functions().len())
            .ok_or("more records than a container names")?;
        let memory_bytes = u64::try_from_usize(LINEAR_BYTES)
            .ok_or("more memory than a container names")?;
        let header = Header {
            entry: image.entry(),
            function_count: functions,
            memory_bytes,
            source_count: NO_SOURCES,
        };
        let bytes = encode_container(Container {
            domain: &[],
            header,
            sections: &[section],
        })
        .map_err(|error| format!("the container: {error}"))?;

        let read = saved(&bytes)?;
        self.came_back(&read)?;
        Ok(read)
    }

    /// Refuses a guest whose names do not ascend in the order it named them.
    ///
    /// The format numbers records by their place in an image whose names
    /// ascend strictly, and a fixture calls a record by the number
    /// [`Guest::record`] answered. Those are one numbering only while this
    /// holds, and a guest that broke it would put every call one record off
    /// with nothing here failing.
    fn ascending(&self) -> Result<(), String> {
        for pair in self.named.windows(2) {
            let [(before, _), (after, _)] = pair else {
                continue;
            };
            if before >= after {
                return Err(format!(
                    "record names do not ascend: {before} then {after}, so \
                     the ordinal this guest answered is not the ordinal the \
                     image carries"
                ));
            }
        }
        Ok(())
    }

    /// Reads the names back off the decoded image and holds them against the
    /// order this fixture names them in.
    fn came_back(&self, bytes: &[u8]) -> Result<(), String> {
        let view = decode_container(bytes)
            .map_err(|error| format!("the envelope: {error}"))?;
        let sections = decode_sections(view.payload())
            .map_err(|error| format!("the section table: {error}"))?;
        let section = sections.first().ok_or("the container holds no image")?;
        let image =
            decode(section).map_err(|error| format!("the image: {error}"))?;
        let carried: Vec<&str> = image
            .functions()
            .iter()
            .map(|function| function.name())
            .collect();
        let named: Vec<&str> =
            self.named.iter().map(|(name, _)| name.as_str()).collect();
        if carried == named {
            return Ok(());
        }
        Err(format!(
            "the image came back carrying {carried:?} where {named:?} went \
             in, so a record's ordinal here is not its ordinal there"
        ))
    }
}

/// Writes one image out and reads it back, under a name no other run holds.
fn saved(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let path = std::env::temp_dir().join(format!(
        "polytime-interpret-stepping-{}-{}.poly",
        std::process::id(),
        WRITTEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, bytes)
        .map_err(|error| format!("the image reaches no file: {error}"))?;
    let read = std::fs::read(&path)
        .map_err(|error| format!("the image comes back not: {error}"))?;
    std::fs::remove_file(&path)
        .map_err(|error| format!("the file stays behind: {error}"))?;
    Ok(read)
}

/// Answers the frames one record carries, canonically encoded.
///
/// Three passes and not one. The first reads every advance and lays one
/// record out; the second lays the records out against one another, which is
/// what an entry's displacement is measured against; and only the third
/// writes the operands, which is the point at which either displacement can
/// be formed.
fn framed(
    built: &[Built],
    start: u32,
    starts: &[u32],
) -> Result<InstructionStream, String> {
    let (counters, _size) =
        counters(built).ok_or("a record outgrew a counter")?;
    let mut records = Vec::new();
    for (position, item) in built.iter().enumerate() {
        let here = *counters
            .get(position)
            .ok_or("the first pass measured no such frame")?;
        let (opcode, operands) = match item {
            Built::Plain(opcode, operands) => (*opcode, operands.clone()),
            Built::Lands(opcode, leading, target) => {
                let there = *counters.get(*target).ok_or_else(|| {
                    format!("a transfer names step {target}, which is not one")
                })?;
                let mut operands = leading.clone();
                operands.extend_from_slice(
                    &displacement(i64::from(there) - i64::from(here))?
                        .to_le_bytes(),
                );
                (*opcode, operands)
            }
            Built::Enters(opcode, leading, record) => {
                let there = *starts.get(*record).ok_or_else(|| {
                    format!("an entry names record {record}, which is not one")
                })?;
                let mut operands = leading.clone();
                operands.extend_from_slice(
                    &displacement(
                        i64::from(there) - i64::from(start) - i64::from(here),
                    )?
                    .to_le_bytes(),
                );
                (*opcode, operands)
            }
        };
        let advance =
            advance_of(item).ok_or("a frame outgrew its own advance")?;
        records.push(InstructionRecord {
            advance,
            opcode,
            operand_offset: OPERAND_OFFSET,
            operands,
        });
    }
    InstructionStream::try_encoded(&records)
        .map_err(|error| format!("the record: {error}"))
}

/// Narrows one transfer's reach to the width the wire spells it at.
fn displacement(reach: i64) -> Result<i32, String> {
    i32::try_from(reach)
        .map_err(|_| format!("a transfer reaches {reach}, which is too far"))
}
