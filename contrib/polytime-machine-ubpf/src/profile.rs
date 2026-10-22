//! Runtime provenance for the explicitly selected uBPF safe profile.

use std::vec::Vec;

use polytime_core::Result;
use polytime_machine_ebpf::Insn;
use wasm_direct_core::error::{bail, error};

pub const READ: u32 = 1;
pub const WRITE: u32 = 2;
pub const ATOMIC: u32 = 4;
const INPUT: u32 = u32::MAX - 1;
const STACK: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExecutionProfile {
    #[default]
    Legacy,
    Safe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionKind {
    Pointer,
    Handle,
}

/// External host storage lent through `UbpfMachine::bind_safe_regions`.
/// The unsafe binding carries the storage lifetime and exclusivity obligation.
#[derive(Clone, Copy, Debug)]
pub struct SafeRegion {
    pub id: u32,
    pub address: u64,
    pub size: u64,
    pub kind: RegionKind,
    pub permissions: u32,
}

impl SafeRegion {
    pub fn check(&self) -> Result<()> {
        if self.id >= INPUT
            || self.address == 0
            || self.size == 0
            || self.permissions & !(READ | WRITE | ATOMIC) != 0
            || self.address.checked_add(self.size).is_none()
            || usize::try_from(self.address + self.size).is_err()
        {
            bail!(InvalidInput, "invalid safe region descriptor")
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResultKind {
    #[default]
    Scalar,
    Pointer,
    Handle,
}

#[derive(Clone, Copy, Debug)]
pub struct SafeHelper {
    pub ordinal: u32,
    pub kind: ResultKind,
    pub region: u32,
    pub size: u64,
}

impl SafeHelper {
    pub fn check(&self) -> Result<()> {
        if self.kind != ResultKind::Scalar
            && (self.region >= INPUT || self.size == 0)
        {
            bail!(InvalidInput, "invalid safe helper descriptor")
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Tag {
    kind: ResultKind,
    region: u32,
    permissions: u32,
    base: u64,
    size: u64,
}

impl Tag {
    fn pointer(region: u32, base: u64, size: u64, permissions: u32) -> Self {
        Self {
            kind: ResultKind::Pointer,
            region,
            permissions,
            base,
            size,
        }
    }

    fn offset(self, result: u64) -> Result<Self> {
        let end = self.base.checked_add(self.size).ok_or_else(|| {
            error!(InvalidInput, "safe region address overflow")
        })?;
        // Match the upstream stack-address arithmetic allowance; every memory
        // access still uses the exact storage bounds.
        let slack = if self.region == STACK {
            i16::MAX as u64
        } else {
            0
        };
        if result < self.base.saturating_sub(slack)
            || result > end.saturating_add(slack)
        {
            bail!(InvalidInput, "safe pointer arithmetic escaped its region")
        }
        Ok(self)
    }
}

pub(crate) struct State {
    pub tags: [Tag; 11],
    spills: Vec<Option<Tag>>,
    frames: Vec<[Tag; 4]>,
    stack_base: u64,
}

impl State {
    pub fn new() -> Self {
        Self {
            tags: [Tag::default(); 11],
            spills: Vec::new(),
            frames: Vec::new(),
            stack_base: 0,
        }
    }

    pub fn start(
        &mut self,
        memory: usize,
        stack: (u64, usize),
        depth: usize,
    ) -> Result<()> {
        self.tags.fill(Tag::default());
        self.spills.clear();
        self.frames.clear();
        self.spills.try_reserve(stack.1.div_ceil(8)).map_err(|_| {
            error!(OutOfMemory, "safe stack metadata allocation")
        })?;
        self.frames.try_reserve(depth).map_err(|_| {
            error!(OutOfMemory, "safe call metadata allocation")
        })?;
        self.spills.resize(stack.1.div_ceil(8), None);
        self.stack_base = stack.0;
        if memory > 0 {
            self.tags[1] =
                Tag::pointer(INPUT, 0, memory as u64, READ | WRITE | ATOMIC);
        }
        self.tags[10] =
            Tag::pointer(STACK, stack.0, stack.1 as u64, READ | WRITE | ATOMIC);
        Ok(())
    }

    pub fn access(
        &self,
        register: usize,
        value: u64,
        offset: i16,
        size: u32,
        permissions: u32,
    ) -> Result<u64> {
        let tag = self.tags[register];
        if tag.kind != ResultKind::Pointer
            || tag.permissions & permissions != permissions
        {
            bail!(
                InvalidInput,
                "safe memory access requires a permitted pointer"
            )
        }
        let address =
            value.checked_add_signed(i64::from(offset)).ok_or_else(|| {
                error!(InvalidInput, "safe memory address overflow")
            })?;
        if address < tag.base
            || address
                .checked_add(u64::from(size))
                .is_none_or(|end| end > tag.base + tag.size)
        {
            bail!(InvalidInput, "safe memory access exceeds its region")
        }
        Ok(address)
    }

    pub fn alu(&self, insn: Insn, result: u64) -> Result<Tag> {
        if insn.opcode & 7 == 4 {
            return Ok(Tag::default());
        }
        let left = self.tags[insn.destination() as usize];
        let right = if insn.opcode & 8 != 0 {
            self.tags[insn.source() as usize]
        } else {
            Tag::default()
        };
        use ResultKind::{Pointer, Scalar};
        match insn.opcode & 0xf0 {
            0xb0 => {
                if insn.offset != 0 && right.kind != Scalar {
                    bail!(InvalidInput, "safe extended move requires a scalar")
                }
                Ok(if insn.offset == 0 {
                    right
                } else {
                    Tag::default()
                })
            }
            0x00 => match (left.kind, right.kind) {
                (Pointer, Scalar) => left.offset(result),
                (Scalar, Pointer) => right.offset(result),
                (Scalar, Scalar) => Ok(Tag::default()),
                _ => bail!(InvalidInput, "invalid safe add operands"),
            },
            0x10 => match (left.kind, right.kind) {
                (Pointer, Scalar) => left.offset(result),
                (Pointer, Pointer) if left.region == right.region => {
                    Ok(Tag::default())
                }
                (Scalar, Scalar) => Ok(Tag::default()),
                _ => bail!(InvalidInput, "invalid safe subtract operands"),
            },
            _ if left.kind == Scalar && right.kind == Scalar => {
                Ok(Tag::default())
            }
            _ => {
                bail!(InvalidInput, "safe arithmetic requires scalar operands")
            }
        }
    }

    pub fn loaded(&self, base: usize, address: u64, width: u32) -> Tag {
        if width == 8
            && self.tags[base].region == STACK
            && (address - self.stack_base).is_multiple_of(8)
        {
            return self
                .spills
                .get(((address - self.stack_base) / 8) as usize)
                .copied()
                .flatten()
                .unwrap_or_default();
        }
        Tag::default()
    }

    pub fn invalidate(&mut self, address: u64, width: u32) {
        let end = address.saturating_add(u64::from(width));
        if end <= self.stack_base
            || address >= self.stack_base.saturating_add(self.tags[10].size)
        {
            return;
        }
        let first = (address.saturating_sub(self.stack_base) / 8) as usize;
        let last = ((end - 1 - self.stack_base) / 8) as usize;
        let len = self.spills.len();
        if let Some(slots) =
            self.spills.get_mut(first..=last.min(len.saturating_sub(1)))
        {
            slots.fill(None);
        }
    }

    pub fn stored(
        &mut self,
        base: usize,
        address: u64,
        width: u32,
        source: Tag,
    ) {
        if width == 8
            && self.tags[base].region == STACK
            && (address - self.stack_base).is_multiple_of(8)
            && let Some(slot) = self
                .spills
                .get_mut(((address - self.stack_base) / 8) as usize)
        {
            *slot = Some(source);
        }
    }

    pub fn call(&mut self) {
        self.frames.push(self.tags[6..10].try_into().unwrap());
    }

    pub fn leave(&mut self) -> Result<()> {
        let saved = self
            .frames
            .pop()
            .ok_or_else(|| error!(InvalidInput, "safe return frame missing"))?;
        self.tags[1..6].fill(Tag::default());
        self.tags[6..10].copy_from_slice(&saved);
        Ok(())
    }

    pub fn helper_begin(
        &mut self,
        ordinal: u32,
        helpers: &[SafeHelper],
        regions: &[SafeRegion],
    ) -> Result<SafeHelper> {
        let helper = *helpers
            .iter()
            .find(|helper| helper.ordinal == ordinal)
            .ok_or_else(|| {
            error!(InvalidInput, "safe helper metadata missing")
        })?;
        if helper.kind != ResultKind::Scalar
            && !regions.iter().any(|region| region.id == helper.region)
        {
            bail!(InvalidInput, "safe helper region missing")
        }
        // Helpers receive writable stack access. Retire all saved pointer
        // facts before dispatch, including on a failed callback.
        self.spills.fill(None);
        Ok(helper)
    }

    pub fn helper_end(
        &mut self,
        helper: SafeHelper,
        result: u64,
        regions: &[SafeRegion],
    ) -> Result<()> {
        self.tags[1..6].fill(Tag::default());
        self.tags[0] = Tag::default();
        if helper.kind == ResultKind::Scalar {
            return Ok(());
        }
        let region = regions
            .iter()
            .find(|region| region.id == helper.region)
            .ok_or_else(|| {
            error!(InvalidInput, "safe helper region missing")
        })?;
        let kind = match region.kind {
            RegionKind::Pointer => ResultKind::Pointer,
            RegionKind::Handle => ResultKind::Handle,
        };
        if kind != helper.kind
            || result < region.address
            || result
                .checked_add(helper.size)
                .is_none_or(|end| end > region.address + region.size)
        {
            bail!(InvalidInput, "safe helper result mismatches its region")
        }
        self.tags[0] = Tag {
            kind,
            region: region.id,
            permissions: region.permissions,
            base: result,
            size: helper.size,
        };
        Ok(())
    }
}
