//! Independent AArch64 instruction writer for RNGD task programs.

pub use crate::consts::compiler::isa::TUC_YIELD_STACK_BYTES;
use crate::consts::compiler::isa::{
    DC_CIVAC, DC_CVAC, DC_IVAC, TABLE_BATCH_COMMANDS, TUC_POLL_LIMIT,
    TUC_TIMEOUT_STATUS,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Label(usize);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Condition {
    Eq = 0,
    Ne = 1,
    Cs = 2,
    Cc = 3,
    Mi = 4,
    Pl = 5,
    Vs = 6,
    Vc = 7,
    Hi = 8,
    Ls = 9,
    Ge = 10,
    Lt = 11,
    Gt = 12,
    Le = 13,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Width {
    Byte,
    Half,
    Word,
    Dword,
}

impl Width {
    fn bytes(self) -> u32 {
        match self {
            Self::Byte => 1,
            Self::Half => 2,
            Self::Word => 4,
            Self::Dword => 8,
        }
    }

    fn load_base(self) -> u32 {
        match self {
            Self::Byte => 0x3940_0000,
            Self::Half => 0x7940_0000,
            Self::Word => 0xb940_0000,
            Self::Dword => 0xf940_0000,
        }
    }

    fn store_base(self) -> u32 {
        match self {
            Self::Byte => 0x3900_0000,
            Self::Half => 0x7900_0000,
            Self::Word => 0xb900_0000,
            Self::Dword => 0xf900_0000,
        }
    }
}

#[derive(Copy, Clone, Debug)]
enum PatchKind {
    B,
    Bl,
    BCond(Condition),
    Adr(u8),
}

#[derive(Copy, Clone, Debug)]
struct Patch {
    site: usize,
    target: Label,
    kind: PatchKind,
}

#[derive(Clone, Debug, Default)]
pub struct RngdAssembler {
    words: Vec<u32>,
    labels: Vec<Option<usize>>,
    patches: Vec<Patch>,
}

fn integer_register(value: u8) -> Result<u32, String> {
    if value <= 31 {
        Ok(u32::from(value))
    } else {
        Err(format!("AArch64 integer register {value} exceeds 31"))
    }
}

fn fp_register(value: u8) -> Result<u32, String> {
    if value <= 31 {
        Ok(u32::from(value))
    } else {
        Err(format!("AArch64 FP register {value} exceeds 31"))
    }
}

impl RngdAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn word_count(&self) -> usize {
        self.words.len()
    }

    pub fn emit_word(&mut self, word: u32) {
        self.words.push(word);
    }

    pub fn label(&mut self) -> Label {
        let label = Label(self.labels.len());
        self.labels.push(None);
        label
    }

    pub fn bind(&mut self, label: Label) -> Result<(), String> {
        let slot = self
            .labels
            .get_mut(label.0)
            .ok_or_else(|| format!("AArch64 label {} is unknown", label.0))?;
        if slot.replace(self.words.len()).is_some() {
            return Err(format!("AArch64 label {} binds twice", label.0));
        }
        Ok(())
    }

    fn branch(&mut self, target: Label, kind: PatchKind) -> Result<(), String> {
        if target.0 >= self.labels.len() {
            return Err(format!("AArch64 label {} is unknown", target.0));
        }
        let site = self.words.len();
        self.words.push(0);
        self.patches.push(Patch { site, target, kind });
        Ok(())
    }

    pub fn b(&mut self, target: Label) -> Result<(), String> {
        self.branch(target, PatchKind::B)
    }

    pub fn bl(&mut self, target: Label) -> Result<(), String> {
        self.branch(target, PatchKind::Bl)
    }

    pub fn b_cond(
        &mut self,
        condition: Condition,
        target: Label,
    ) -> Result<(), String> {
        self.branch(target, PatchKind::BCond(condition))
    }

    pub fn adr(&mut self, dst: u8, target: Label) -> Result<(), String> {
        integer_register(dst)?;
        self.branch(target, PatchKind::Adr(dst))
    }

    /// Embed a task-owned descriptor or SFR image after the executable body.
    /// The binary's load address must preserve the requested alignment.
    pub fn append_data_aligned(
        &mut self,
        data: &[u8],
        alignment: usize,
    ) -> Result<Label, String> {
        if alignment < 4 || !alignment.is_power_of_two() {
            return Err(String::from(
                "AArch64 embedded data alignment needs a power of two >= 4",
            ));
        }
        let byte_len =
            self.words.len().checked_mul(4).ok_or_else(|| {
                String::from("AArch64 image length overflows")
            })?;
        let padding = (alignment - (byte_len % alignment)) % alignment;
        self.words.extend(std::iter::repeat_n(0_u32, padding / 4));
        let label = self.label();
        self.bind(label)?;
        for chunk in data.chunks(4) {
            let mut word = [0_u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.words.push(u32::from_le_bytes(word));
        }
        Ok(label)
    }

    pub fn movz(
        &mut self,
        dst: u8,
        imm16: u16,
        shift: u8,
    ) -> Result<(), String> {
        let dst = integer_register(dst)?;
        if shift > 48 || shift % 16 != 0 {
            return Err(format!(
                "AArch64 MOVZ shift {shift} needs 0, 16, 32, or 48"
            ));
        }
        self.emit_word(
            0xd280_0000
                | (u32::from(shift / 16) << 21)
                | (u32::from(imm16) << 5)
                | dst,
        );
        Ok(())
    }

    pub fn movk(
        &mut self,
        dst: u8,
        imm16: u16,
        shift: u8,
    ) -> Result<(), String> {
        let dst = integer_register(dst)?;
        if shift > 48 || shift % 16 != 0 {
            return Err(format!(
                "AArch64 MOVK shift {shift} needs 0, 16, 32, or 48"
            ));
        }
        self.emit_word(
            0xf280_0000
                | (u32::from(shift / 16) << 21)
                | (u32::from(imm16) << 5)
                | dst,
        );
        Ok(())
    }

    pub fn mov_imm64(&mut self, dst: u8, value: u64) -> Result<(), String> {
        let mut first = true;
        for shift in [0_u8, 16, 32, 48] {
            let part = (value >> shift) as u16;
            if part == 0 && !first {
                continue;
            }
            if first {
                self.movz(dst, part, shift)?;
                first = false;
            } else {
                self.movk(dst, part, shift)?;
            }
        }
        Ok(())
    }

    pub fn mov_reg64(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (integer_register(dst)?, integer_register(src)?);
        self.emit_word(0xaa00_03e0 | (src << 16) | dst);
        Ok(())
    }

    pub fn mov_sp(&mut self, dst: u8) -> Result<(), String> {
        self.add_imm64(dst, 31, 0)
    }

    pub fn align_down_256(&mut self, dst: u8, src: u8) -> Result<(), String> {
        self.lsr_imm64(dst, src, 8)?;
        self.lsl_imm64(dst, dst, 8)
    }

    pub fn add_reg64(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        let (dst, left, right) = (
            integer_register(dst)?,
            integer_register(left)?,
            integer_register(right)?,
        );
        self.emit_word(0x8b00_0000 | (right << 16) | (left << 5) | dst);
        Ok(())
    }

    /// `add Xd, SP, Xm`: the extended-register form, whose first operand
    /// 31 names SP (`add_reg64` reads 31 as XZR).
    pub(crate) fn add_sp_reg64(
        &mut self,
        dst: u8,
        right: u8,
    ) -> Result<(), String> {
        let (dst, right) = (integer_register(dst)?, integer_register(right)?);
        self.emit_word(0x8b20_6000 | (right << 16) | (31 << 5) | dst);
        Ok(())
    }

    pub fn mul_reg64(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        let (dst, left, right) = (
            integer_register(dst)?,
            integer_register(left)?,
            integer_register(right)?,
        );
        self.emit_word(0x9b00_7c00 | (right << 16) | (left << 5) | dst);
        Ok(())
    }

    pub fn udiv_reg64(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        let (dst, left, right) = (
            integer_register(dst)?,
            integer_register(left)?,
            integer_register(right)?,
        );
        self.emit_word(0x9ac0_0800 | (right << 16) | (left << 5) | dst);
        Ok(())
    }

    pub fn sub_reg64(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        let (dst, left, right) = (
            integer_register(dst)?,
            integer_register(left)?,
            integer_register(right)?,
        );
        self.emit_word(0xcb00_0000 | (right << 16) | (left << 5) | dst);
        Ok(())
    }

    pub fn cmp_reg64(&mut self, left: u8, right: u8) -> Result<(), String> {
        let (left, right) = (integer_register(left)?, integer_register(right)?);
        self.emit_word(0xeb00_001f | (right << 16) | (left << 5));
        Ok(())
    }

    pub fn and_reg64(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.logic_reg64(0x8a00_0000, dst, left, right)
    }

    pub fn orr_reg64(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.logic_reg64(0xaa00_0000, dst, left, right)
    }

    pub fn eor_reg64(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.logic_reg64(0xca00_0000, dst, left, right)
    }

    fn logic_reg64(
        &mut self,
        opcode: u32,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        let (dst, left, right) = (
            integer_register(dst)?,
            integer_register(left)?,
            integer_register(right)?,
        );
        self.emit_word(opcode | (right << 16) | (left << 5) | dst);
        Ok(())
    }

    pub fn lsl_imm64(
        &mut self,
        dst: u8,
        src: u8,
        shift: u8,
    ) -> Result<(), String> {
        self.bitfield_shift64(dst, src, shift, true)
    }

    pub fn lsr_imm64(
        &mut self,
        dst: u8,
        src: u8,
        shift: u8,
    ) -> Result<(), String> {
        self.bitfield_shift64(dst, src, shift, false)
    }

    fn bitfield_shift64(
        &mut self,
        dst: u8,
        src: u8,
        shift: u8,
        left: bool,
    ) -> Result<(), String> {
        let (dst, src) = (integer_register(dst)?, integer_register(src)?);
        if shift >= 64 {
            return Err(format!("AArch64 shift {shift} exceeds 63"));
        }
        let (immr, imms) = if left {
            (
                u32::from((64 - u16::from(shift)) % 64),
                u32::from(63 - shift),
            )
        } else {
            (u32::from(shift), 63)
        };
        self.emit_word(
            0xd340_0000 | (immr << 16) | (imms << 10) | (src << 5) | dst,
        );
        Ok(())
    }

    pub fn cmp_imm64(&mut self, src: u8, immediate: u16) -> Result<(), String> {
        let src = integer_register(src)?;
        if immediate > 4095 {
            return Err(format!(
                "AArch64 compare immediate {immediate} exceeds 4095"
            ));
        }
        self.emit_word(0xf100_001f | (u32::from(immediate) << 10) | (src << 5));
        Ok(())
    }

    pub fn csel64(
        &mut self,
        dst: u8,
        yes: u8,
        no: u8,
        condition: Condition,
    ) -> Result<(), String> {
        let (dst, yes, no) = (
            integer_register(dst)?,
            integer_register(yes)?,
            integer_register(no)?,
        );
        self.emit_word(
            0x9a80_0000
                | (no << 16)
                | (u32::from(condition as u8) << 12)
                | (yes << 5)
                | dst,
        );
        Ok(())
    }

    pub fn add_imm64(
        &mut self,
        dst: u8,
        src: u8,
        immediate: u16,
    ) -> Result<(), String> {
        self.arith_imm64(0x9100_0000, dst, src, immediate)
    }

    pub(crate) fn add_imm32(
        &mut self,
        dst: u8,
        src: u8,
        immediate: u16,
    ) -> Result<(), String> {
        self.arith_imm64(0x1100_0000, dst, src, immediate)
    }

    pub fn sub_imm64(
        &mut self,
        dst: u8,
        src: u8,
        immediate: u16,
    ) -> Result<(), String> {
        self.arith_imm64(0xd100_0000, dst, src, immediate)
    }

    /// Lower SP by a frame of any size below 16 MiB, in 4 KiB and byte parts.
    pub fn reserve_stack(&mut self, bytes: u32) -> Result<(), String> {
        self.adjust_stack(0xd100_0000, bytes)
    }

    /// Release a frame that `reserve_stack` created.
    pub fn release_stack(&mut self, bytes: u32) -> Result<(), String> {
        self.adjust_stack(0x9100_0000, bytes)
    }

    fn adjust_stack(&mut self, base: u32, bytes: u32) -> Result<(), String> {
        if bytes % 16 != 0 || bytes >= 1 << 24 {
            return Err(format!(
                "AArch64 stack frame {bytes} needs 16-byte units below 16 MiB"
            ));
        }
        let (high, low) = (bytes >> 12, bytes & 0xfff);
        if high != 0 {
            self.emit_word(base | 0x0040_0000 | (high << 10) | (31 << 5) | 31);
        }
        if low != 0 {
            self.emit_word(base | (low << 10) | (31 << 5) | 31);
        }
        Ok(())
    }

    fn arith_imm64(
        &mut self,
        base: u32,
        dst: u8,
        src: u8,
        immediate: u16,
    ) -> Result<(), String> {
        let (dst, src) = (integer_register(dst)?, integer_register(src)?);
        if immediate > 4095 {
            return Err(format!(
                "AArch64 integer immediate {immediate} exceeds 4095"
            ));
        }
        self.emit_word(base | (u32::from(immediate) << 10) | (src << 5) | dst);
        Ok(())
    }

    pub fn load(
        &mut self,
        width: Width,
        dst: u8,
        base: u8,
        byte_offset: u32,
    ) -> Result<(), String> {
        self.memory(width.load_base(), width.bytes(), dst, base, byte_offset)
    }

    pub fn store(
        &mut self,
        width: Width,
        src: u8,
        base: u8,
        byte_offset: u32,
    ) -> Result<(), String> {
        self.memory(width.store_base(), width.bytes(), src, base, byte_offset)
    }

    pub(crate) fn load_unscaled(
        &mut self,
        width: Width,
        dst: u8,
        base: u8,
        byte_offset: i16,
    ) -> Result<(), String> {
        self.memory_unscaled(
            width.load_base() ^ 0x0100_0000,
            dst,
            base,
            byte_offset,
        )
    }

    pub(crate) fn store_unscaled(
        &mut self,
        width: Width,
        src: u8,
        base: u8,
        byte_offset: i16,
    ) -> Result<(), String> {
        self.memory_unscaled(
            width.store_base() ^ 0x0100_0000,
            src,
            base,
            byte_offset,
        )
    }

    fn memory_unscaled(
        &mut self,
        opcode: u32,
        rt: u8,
        rn: u8,
        byte_offset: i16,
    ) -> Result<(), String> {
        let (rt, rn) = (integer_register(rt)?, integer_register(rn)?);
        if !(-256..=255).contains(&byte_offset) {
            return Err(format!(
                "AArch64 unscaled memory offset {byte_offset} exceeds signed 9 bits"
            ));
        }
        self.emit_word(
            opcode
                | (((byte_offset as u16 as u32) & 0x1ff) << 12)
                | (rn << 5)
                | rt,
        );
        Ok(())
    }

    pub fn load_fp32(
        &mut self,
        dst: u8,
        base: u8,
        byte_offset: u32,
    ) -> Result<(), String> {
        let dst = fp_register(dst)?;
        self.memory(0xbd40_0000, 4, dst as u8, base, byte_offset)
    }

    pub fn store_fp32(
        &mut self,
        src: u8,
        base: u8,
        byte_offset: u32,
    ) -> Result<(), String> {
        let src = fp_register(src)?;
        self.memory(0xbd00_0000, 4, src as u8, base, byte_offset)
    }

    /// Copy the low 32 integer bits into an FP32 register without conversion.
    pub fn fmov_s_from_w(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (fp_register(dst)?, integer_register(src)?);
        self.emit_word(0x1e27_0000 | (src << 5) | dst);
        Ok(())
    }

    /// Copy an FP32 bit pattern into a 32-bit integer register.
    pub fn fmov_w_from_s(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (integer_register(dst)?, fp_register(src)?);
        self.emit_word(0x1e26_0000 | (src << 5) | dst);
        Ok(())
    }

    pub fn fmov_s(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (fp_register(dst)?, fp_register(src)?);
        self.emit_word(0x1e20_4000 | (src << 5) | dst);
        Ok(())
    }

    /// Copy all 64 integer bits into a double-precision register.
    pub fn fmov_d_from_x(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (fp_register(dst)?, integer_register(src)?);
        self.emit_word(0x9e67_0000 | (src << 5) | dst);
        Ok(())
    }

    /// Copy a double-precision bit pattern into a 64-bit integer register.
    pub fn fmov_x_from_d(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (integer_register(dst)?, fp_register(src)?);
        self.emit_word(0x9e66_0000 | (src << 5) | dst);
        Ok(())
    }

    /// Materialize exact double-precision bits, including zero and 0.5.
    pub fn fmov_d_bits(
        &mut self,
        dst: u8,
        scratch: u8,
        bits: u64,
    ) -> Result<(), String> {
        self.mov_imm64(scratch, bits)?;
        self.fmov_d_from_x(dst, scratch)
    }

    pub fn fcvt_d_from_s(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (fp_register(dst)?, fp_register(src)?);
        self.emit_word(0x1e22_c000 | (src << 5) | dst);
        Ok(())
    }

    pub fn fcvt_s_from_d(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (fp_register(dst)?, fp_register(src)?);
        self.emit_word(0x1e62_4000 | (src << 5) | dst);
        Ok(())
    }

    pub fn fcvtzs_x_from_d(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (integer_register(dst)?, fp_register(src)?);
        self.emit_word(0x9e78_0000 | (src << 5) | dst);
        Ok(())
    }

    pub fn scvtf_d_from_x(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (fp_register(dst)?, integer_register(src)?);
        self.emit_word(0x9e62_0000 | (src << 5) | dst);
        Ok(())
    }

    pub fn mrs_fpcr(&mut self, dst: u8) -> Result<(), String> {
        self.emit_word(0xd53b_4400 | integer_register(dst)?);
        Ok(())
    }

    pub fn msr_fpcr(&mut self, src: u8) -> Result<(), String> {
        self.emit_word(0xd51b_4400 | integer_register(src)?);
        Ok(())
    }

    /// Set FPCR to its IEEE nearest-even, gradual-underflow control image.
    pub fn fpcr_ieee_nearest(&mut self) {
        self.emit_word(0xd51b_441f); // msr fpcr, xzr
    }

    /// Clean the data-cache line to the point of coherency before device
    /// readback. A caller follows its complete output span with `dsb_sy`.
    pub fn dc_cvac(&mut self, address: u8) -> Result<(), String> {
        self.emit_word(DC_CVAC | integer_register(address)?);
        Ok(())
    }

    /// Invalidate a data-cache line after the loader completes a tensor DMA.
    pub fn dc_ivac(&mut self, address: u8) -> Result<(), String> {
        self.emit_word(DC_IVAC | integer_register(address)?);
        Ok(())
    }

    /// Clean and invalidate a data-cache line before a tensor DMA rewrites it.
    pub fn dc_civac(&mut self, address: u8) -> Result<(), String> {
        self.emit_word(DC_CIVAC | integer_register(address)?);
        Ok(())
    }

    /// X10 = the data-cache line size CTR_EL0 gives and X8 = X{address}
    /// rounded down to that line. Uses X11.
    pub fn cache_line_start(&mut self, address: u8) -> Result<(), String> {
        self.emit_word(0xd53b_002a); // mrs x10, ctr_el0
        self.lsr_imm64(10, 10, 16)?;
        self.mov_imm64(11, 15)?;
        self.and_reg64(10, 10, 11)?;
        self.mov_imm64(11, 4)?;
        self.emit_word(0x9aca_216a); // lslv x10, x11, x10
        self.sub_imm64(11, 10, 1)?;
        self.mov_imm64(8, u64::MAX)?;
        self.eor_reg64(11, 11, 8)?;
        self.and_reg64(8, address, 11)
    }

    /// Applies the `dc` word `operation` (its register field clear) to every
    /// line from X8 below X9 in steps of X10, between two `dsb sy` barriers.
    pub fn cache_line_walk(&mut self, operation: u32) -> Result<(), String> {
        let next = self.label();
        let done = self.label();
        self.dsb_sy();
        self.bind(next)?;
        self.cmp_reg64(8, 9)?;
        self.b_cond(Condition::Cs, done)?;
        self.emit_word(operation | 8);
        self.add_reg64(8, 8, 10)?;
        self.b(next)?;
        self.bind(done)?;
        self.dsb_sy();
        Ok(())
    }

    /// Applies the `dc` word `operation` to `[X{address}, X{address} +
    /// X{bytes})`. Uses X8..X11.
    pub fn cache_range(
        &mut self,
        operation: u32,
        address: u8,
        bytes: u8,
    ) -> Result<(), String> {
        self.cache_line_start(address)?;
        self.add_reg64(9, address, bytes)?;
        self.cache_line_walk(operation)
    }

    /// Cleans `[X{address}, X{address} + bytes)` to the point of coherency.
    /// Uses X8..X11.
    pub fn clean_range(
        &mut self,
        address: u8,
        bytes: u64,
    ) -> Result<(), String> {
        self.cache_line_start(address)?;
        self.mov_imm64(9, bytes)?;
        self.add_reg64(9, address, 9)?;
        self.cache_line_walk(DC_CVAC)
    }

    /// Cleans the 256-byte descriptor at X{address} to the point of
    /// coherency. Uses X8..X11.
    pub fn clean_descriptor(&mut self, address: u8) -> Result<(), String> {
        self.cache_line_start(address)?;
        self.add_imm64(9, address, 256)?;
        self.cache_line_walk(DC_CVAC)
    }

    fn memory(
        &mut self,
        base_word: u32,
        width: u32,
        rt: u8,
        rn: u8,
        byte_offset: u32,
    ) -> Result<(), String> {
        let (rt, rn) = (integer_register(rt)?, integer_register(rn)?);
        if byte_offset % width != 0 || byte_offset / width > 4095 {
            return Err(format!(
                "AArch64 memory offset {byte_offset} exceeds scaled unsigned immediate"
            ));
        }
        self.emit_word(
            base_word | ((byte_offset / width) << 10) | (rn << 5) | rt,
        );
        Ok(())
    }

    pub fn fadd_s(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e20_2800, dst, left, right)
    }

    pub fn fsub_s(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e20_3800, dst, left, right)
    }

    pub fn fmul_s(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e20_0800, dst, left, right)
    }

    pub fn fmax_s(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e20_4800, dst, left, right)
    }

    pub fn fdiv_s(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e20_1800, dst, left, right)
    }

    pub fn fadd_d(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e60_2800, dst, left, right)
    }

    pub fn fmul_d(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e60_0800, dst, left, right)
    }

    pub fn fdiv_d(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e60_1800, dst, left, right)
    }

    pub fn fsub_d(
        &mut self,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        self.fp_binary(0x1e60_3800, dst, left, right)
    }

    pub fn fsqrt_s(&mut self, dst: u8, src: u8) -> Result<(), String> {
        let (dst, src) = (fp_register(dst)?, fp_register(src)?);
        self.emit_word(0x1e21_c000 | (src << 5) | dst);
        Ok(())
    }

    fn fp_binary(
        &mut self,
        opcode: u32,
        dst: u8,
        left: u8,
        right: u8,
    ) -> Result<(), String> {
        let (dst, left, right) =
            (fp_register(dst)?, fp_register(left)?, fp_register(right)?);
        self.emit_word(opcode | (right << 16) | (left << 5) | dst);
        Ok(())
    }

    pub fn fcmp_s(&mut self, left: u8, right: u8) -> Result<(), String> {
        let (left, right) = (fp_register(left)?, fp_register(right)?);
        self.emit_word(0x1e20_2000 | (right << 16) | (left << 5));
        Ok(())
    }

    pub fn fcmp_d(&mut self, left: u8, right: u8) -> Result<(), String> {
        let (left, right) = (fp_register(left)?, fp_register(right)?);
        self.emit_word(0x1e60_2000 | (right << 16) | (left << 5));
        Ok(())
    }

    pub fn ret(&mut self, register: u8) -> Result<(), String> {
        self.emit_word(0xd65f_0000 | (integer_register(register)? << 5));
        Ok(())
    }

    pub fn br(&mut self, register: u8) -> Result<(), String> {
        self.emit_word(0xd61f_0000 | (integer_register(register)? << 5));
        Ok(())
    }

    pub fn dsb_sy(&mut self) {
        self.emit_word(0xd503_3f9f);
    }

    /// Resolve one loader-owned X0 table slot to its stage set task HBM
    /// address. The slot number comes from the stage weight, stack, and I/O
    /// descriptors.
    pub fn stage_hbm_slot(
        &mut self,
        dst: u8,
        table: u8,
        slot: u32,
        base_scratch: u8,
    ) -> Result<(), String> {
        if dst == table || dst == base_scratch || table == base_scratch {
            return Err(String::from(
                "stage X0 table, destination, and base registers need distinct storage",
            ));
        }
        let byte_offset = slot
            .checked_mul(8)
            .ok_or_else(|| String::from("stage X0 slot offset overflows"))?;
        self.load(Width::Dword, dst, table, byte_offset)?;
        self.mov_imm64(base_scratch, 0xc000_0000_00)?;
        self.add_reg64(dst, dst, base_scratch)
    }

    /// Start a task-local TUC queue cursor from the device command head.
    pub fn begin_tuc_queue(
        &mut self,
        tail_reg: u8,
        scratch_base: u8,
        scratch_head: u8,
        scratch_budget: u8,
    ) -> Result<(), String> {
        self.begin_tuc_queue_with_timeout(
            tail_reg,
            scratch_base,
            scratch_head,
            scratch_budget,
            None,
        )
    }

    /// Route an exhausted wait through the caller's return sequence.
    pub fn begin_tuc_queue_with_timeout(
        &mut self,
        tail_reg: u8,
        scratch_base: u8,
        scratch_head: u8,
        scratch_budget: u8,
        timeout: Option<Label>,
    ) -> Result<(), String> {
        if tail_reg == scratch_base
            || tail_reg == scratch_head
            || tail_reg == scratch_budget
            || scratch_base == scratch_head
            || scratch_base == scratch_budget
            || scratch_head == scratch_budget
        {
            return Err(String::from("TUC initial queue registers overlap"));
        }
        self.mov_imm64(scratch_base, 0x0c00_0000)?;
        self.mov_imm64(scratch_budget, TUC_POLL_LIMIT)?;
        let poll = self.label();
        let ready = self.label();
        self.bind(poll)?;
        self.load(Width::Dword, tail_reg, scratch_base, 0x28)?;
        self.load(Width::Dword, scratch_head, scratch_base, 0x20)?;
        self.cmp_reg64(scratch_head, tail_reg)?;
        self.b_cond(Condition::Eq, ready)?;
        self.sub_imm64(scratch_budget, scratch_budget, 1)?;
        self.cmp_imm64(scratch_budget, 0)?;
        self.b_cond(Condition::Ne, poll)?;
        self.tuc_timeout(timeout)?;
        self.bind(ready)
    }

    /// Wait until the task's previously published commands retire.
    /// This forms a safe operand-register lifetime boundary for a new command.
    pub fn drain_tuc_queue(
        &mut self,
        tail_reg: u8,
        scratch_base: u8,
        scratch_head: u8,
        scratch_budget: u8,
    ) -> Result<(), String> {
        self.drain_tuc_queue_with_timeout(
            tail_reg,
            scratch_base,
            scratch_head,
            scratch_budget,
            None,
        )
    }

    /// Preserve the callable's stack ownership when a device wait expires.
    pub fn drain_tuc_queue_with_timeout(
        &mut self,
        tail_reg: u8,
        scratch_base: u8,
        scratch_head: u8,
        scratch_budget: u8,
        timeout: Option<Label>,
    ) -> Result<(), String> {
        if tail_reg == scratch_base
            || tail_reg == scratch_head
            || tail_reg == scratch_budget
            || scratch_base == scratch_head
            || scratch_base == scratch_budget
            || scratch_head == scratch_budget
        {
            return Err(String::from("TUC queue cursor registers overlap"));
        }
        self.mov_imm64(scratch_base, 0x0c00_0000)?;
        self.mov_imm64(scratch_head, 63)?;
        self.and_reg64(tail_reg, tail_reg, scratch_head)?;
        self.mov_imm64(scratch_budget, TUC_POLL_LIMIT)?;
        let poll = self.label();
        let ready = self.label();
        self.bind(poll)?;
        self.load(Width::Dword, scratch_head, scratch_base, 0x20)?;
        self.cmp_reg64(scratch_head, tail_reg)?;
        self.b_cond(Condition::Eq, ready)?;
        self.sub_imm64(scratch_budget, scratch_budget, 1)?;
        self.cmp_imm64(scratch_budget, 0)?;
        self.b_cond(Condition::Ne, poll)?;
        self.tuc_timeout(timeout)?;
        self.bind(ready)?;
        self.dsb_sy();
        Ok(())
    }

    fn tuc_timeout(&mut self, target: Option<Label>) -> Result<(), String> {
        match target {
            Some(label) => {
                self.mov_imm64(0, u64::from(TUC_TIMEOUT_STATUS))?;
                self.b(label)
            }
            None => self.exit_runtime_pointer(TUC_TIMEOUT_STATUS),
        }
    }

    /// Publish one TUC command after retiring prior uses of its operand slots.
    /// The caller supplies four task-private AArch64 scratch registers.
    pub(crate) fn submit_tuc(
        &mut self,
        command: TucCommand,
        operands: [u64; 4],
        tail_reg: u8,
        scratch: [u8; 4],
    ) -> Result<(), String> {
        self.submit_tuc_operands(
            command,
            operands.map(TucOperand::Immediate),
            tail_reg,
            scratch,
        )
    }

    /// Publish a command with descriptor addresses computed by this task.
    pub(crate) fn submit_tuc_operands(
        &mut self,
        command: TucCommand,
        operands: [TucOperand; 4],
        tail_reg: u8,
        scratch: [u8; 4],
    ) -> Result<(), String> {
        let mut unique = std::collections::BTreeSet::new();
        if !unique.insert(tail_reg)
            || scratch.iter().any(|reg| !unique.insert(*reg))
        {
            return Err(String::from("TUC command scratch registers overlap"));
        }
        for &reg in &unique {
            integer_register(reg)?;
        }
        for operand in &operands {
            if let TucOperand::Register(register) = operand {
                if *register == 31 || unique.contains(register) {
                    return Err(String::from(
                        "TUC source operand register overlaps queue scratch state",
                    ));
                }
                integer_register(*register)?;
            }
        }
        let [base, head, value, index] = scratch;
        let opcode = command.0 >> 25;
        let operand_count = if opcode == 1 { 1 } else { 4 };
        let operand_registers = [
            ((command.0 >> 19) & 63) as u8,
            ((command.0 >> 13) & 63) as u8,
            ((command.0 >> 7) & 63) as u8,
            ((command.0 >> 1) & 63) as u8,
        ];
        if !matches!(opcode, 16 | 17 | 18) {
            for first in 0..operand_count {
                for second in first + 1..operand_count {
                    if operand_registers[first] == operand_registers[second]
                        && operands[first] != operands[second]
                    {
                        return Err(String::from(
                            "TUC command aliases distinct operand values",
                        ));
                    }
                }
            }
        }
        self.drain_tuc_queue(tail_reg, base, head, index)?;
        if !matches!(opcode, 16 | 17 | 18) {
            for (slot, operand) in
                operands.into_iter().take(operand_count).enumerate()
            {
                match operand {
                    TucOperand::Immediate(number) => {
                        self.mov_imm64(value, number)?
                    }
                    TucOperand::Register(register) => {
                        self.mov_reg64(value, register)?
                    }
                    TucOperand::Stack(offset) => {
                        self.load(Width::Dword, value, 31, offset)?
                    }
                }
                self.store(
                    Width::Dword,
                    value,
                    base,
                    0x200 + u32::from(operand_registers[slot]) * 8,
                )?;
            }
        }
        self.mov_imm64(value, u64::from(command.0))?;
        self.mov_imm64(index, 63)?;
        self.and_reg64(index, tail_reg, index)?;
        self.lsl_imm64(index, index, 2)?;
        self.add_imm64(index, index, 0x100)?;
        self.add_reg64(index, base, index)?;
        self.store(Width::Word, value, index, 0)?;
        self.dsb_sy();
        self.add_imm64(tail_reg, tail_reg, 1)?;
        self.mov_imm64(index, 63)?;
        self.and_reg64(tail_reg, tail_reg, index)?;
        self.store(Width::Dword, tail_reg, base, 0x28)
    }

    /// Stage a dependency-ordered TUC program in an empty command ring and
    /// publish its tail once. Every register operand gets a distinct TUC
    /// operand cell, so every queued value stays until its command reads it.
    pub fn submit_tuc_batch(
        &mut self,
        commands: &[(TucCommand, [TucOperand; 4])],
        tail_reg: u8,
        scratch: [u8; 4],
    ) -> Result<(), String> {
        self.submit_tuc_batch_with_timeout(commands, tail_reg, scratch, None)
    }

    /// Publish a batch and poll the command head until every command,
    /// including its trailing WAITs, retires. The task holds the PE for the
    /// whole batch, so the TUC head is the completion boundary.
    pub fn submit_tuc_batch_with_completion(
        &mut self,
        commands: &[(TucCommand, [TucOperand; 4])],
        tail_reg: u8,
        scratch: [u8; 4],
        timeout: Option<Label>,
    ) -> Result<(), String> {
        let [base, head, _, index] = scratch;
        self.submit_tuc_batch_with_timeout(
            commands, tail_reg, scratch, timeout,
        )?;
        self.drain_tuc_queue_with_timeout(tail_reg, base, head, index, timeout)
    }

    /// Publish a batch while retaining the caller's device-wait return route.
    pub fn submit_tuc_batch_with_timeout(
        &mut self,
        commands: &[(TucCommand, [TucOperand; 4])],
        tail_reg: u8,
        scratch: [u8; 4],
        timeout: Option<Label>,
    ) -> Result<(), String> {
        let mut unique = std::collections::BTreeSet::new();
        if !unique.insert(tail_reg)
            || scratch.iter().any(|reg| !unique.insert(*reg))
        {
            return Err(String::from("TUC batch scratch registers overlap"));
        }
        for &reg in &unique {
            integer_register(reg)?;
        }
        if commands.is_empty() {
            return Ok(());
        }
        if commands.len() >= 64 {
            return Err(String::from(
                "TUC batch fills its 64-entry command ring",
            ));
        }

        let mut prepared = Vec::with_capacity(commands.len());
        let mut next_operand = 0_u8;
        for (command, operands) in commands {
            let opcode = command.0 >> 25;
            let operand_count = match opcode {
                2 | 5 | 10 | 11 => 2,
                1 | 4 | 7 => 1,
                8 => 3,
                12 | 13 | 22 => 4,
                16 | 17 | 18 => 0,
                _ => {
                    return Err(format!(
                        "TUC batch opcode {opcode} lacks an operand layout"
                    ));
                }
            };
            let mut word = command.0;
            let mut bound = Vec::with_capacity(operand_count);
            for slot in 0..operand_count {
                let operand = operands[slot];
                if let TucOperand::Register(register) = operand {
                    if register == 31 || unique.contains(&register) {
                        return Err(String::from(
                            "TUC batch source operand overlaps queue scratch state",
                        ));
                    }
                    integer_register(register)?;
                }
                if next_operand >= 64 {
                    return Err(String::from(
                        "TUC batch needs more than 64 operand cells",
                    ));
                }
                let shift = 19 - 6 * slot;
                word &= !(63_u32 << shift);
                word |= u32::from(next_operand) << shift;
                bound.push((next_operand, operand));
                next_operand += 1;
            }
            prepared.push((word, bound));
        }

        let [base, head, value, index] = scratch;
        self.drain_tuc_queue_with_timeout(
            tail_reg, base, head, index, timeout,
        )?;
        if prepared.len() >= TABLE_BATCH_COMMANDS
            && prepared.iter().all(|(word, _)| *word != 0)
        {
            return self.publish_tuc_table(&prepared, tail_reg, scratch);
        }
        for (word, bound) in prepared {
            for (slot, operand) in bound {
                match operand {
                    TucOperand::Immediate(number) => {
                        self.mov_imm64(value, number)?
                    }
                    TucOperand::Register(register) => {
                        self.mov_reg64(value, register)?
                    }
                    TucOperand::Stack(offset) => {
                        self.load(Width::Dword, value, 31, offset)?
                    }
                }
                self.store(
                    Width::Dword,
                    value,
                    base,
                    0x200 + u32::from(slot) * 8,
                )?;
            }
            self.mov_imm64(value, u64::from(word))?;
            self.mov_imm64(index, 63)?;
            self.and_reg64(index, tail_reg, index)?;
            self.lsl_imm64(index, index, 2)?;
            self.add_imm64(index, index, 0x100)?;
            self.add_reg64(index, base, index)?;
            self.store(Width::Word, value, index, 0)?;
            self.add_imm64(tail_reg, tail_reg, 1)?;
        }
        self.dsb_sy();
        self.mov_imm64(index, 63)?;
        self.and_reg64(tail_reg, tail_reg, index)?;
        self.store(Width::Dword, tail_reg, base, 0x28)
    }

    /// Write a prepared batch from one table in the text: the operand cells
    /// take the table's immediates in one copy loop, task-computed operands
    /// overwrite their cells, and a second loop places the command words at
    /// the ring tail up to the table's zero terminator. The tail store then
    /// publishes the batch, as the straight-line form does.
    fn publish_tuc_table(
        &mut self,
        prepared: &[(u32, Vec<(u8, TucOperand)>)],
        tail_reg: u8,
        scratch: [u8; 4],
    ) -> Result<(), String> {
        let [base, head, value, index] = scratch;
        let cells =
            prepared.iter().map(|(_, bound)| bound.len()).sum::<usize>();
        let mut table = Vec::with_capacity(cells * 8 + prepared.len() * 4 + 8);
        let mut computed = Vec::new();
        for (_, bound) in prepared {
            for &(slot, operand) in bound {
                let immediate = match operand {
                    TucOperand::Immediate(number) => number,
                    other => {
                        computed.push((slot, other));
                        0
                    }
                };
                table.extend_from_slice(&immediate.to_le_bytes());
            }
        }
        for (word, _) in prepared {
            table.extend_from_slice(&word.to_le_bytes());
        }
        table.extend_from_slice(&0_u32.to_le_bytes());
        let skip = self.label();
        self.b(skip)?;
        let data = self.append_data_aligned(&table, 8)?;
        self.bind(skip)?;
        self.adr(head, data)?;
        if cells > 0 {
            // Operand cells 0..cells take the table's u64 values in order.
            let copy = self.label();
            self.add_imm64(index, base, 0x200)?;
            self.bind(copy)?;
            self.emit_word(
                0xf840_8400 | (u32::from(head) << 5) | u32::from(value),
            ); // ldr x, [head], #8
            self.emit_word(
                0xf800_8400 | (u32::from(index) << 5) | u32::from(value),
            ); // str x, [index], #8
            self.sub_reg64(value, index, base)?;
            self.cmp_imm64(value, (0x200 + 8 * cells) as u16)?;
            self.b_cond(Condition::Ne, copy)?;
        }
        for (slot, operand) in computed {
            let register = match operand {
                TucOperand::Register(register) => register,
                TucOperand::Stack(offset) => {
                    self.load(Width::Dword, value, 31, offset)?;
                    value
                }
                TucOperand::Immediate(_) => unreachable!(),
            };
            self.store(
                Width::Dword,
                register,
                base,
                0x200 + u32::from(slot) * 8,
            )?;
        }
        // Command words at ring cells (tail + i) mod 64 until the terminator.
        let (place, placed) = (self.label(), self.label());
        self.bind(place)?;
        self.emit_word(0xb840_4400 | (u32::from(head) << 5) | u32::from(value)); // ldr w, [head], #4
        self.cmp_imm64(value, 0)?;
        self.b_cond(Condition::Eq, placed)?;
        self.emit_word(
            0x9240_1400 | (u32::from(tail_reg) << 5) | u32::from(index),
        ); // and index, tail, #63
        // add index, base, index, lsl #2
        self.emit_word(
            0x8b00_0800
                | (u32::from(index) << 16)
                | (u32::from(base) << 5)
                | u32::from(index),
        );
        self.store(Width::Word, value, index, 0x100)?;
        self.add_imm64(tail_reg, tail_reg, 1)?;
        self.b(place)?;
        self.bind(placed)?;
        self.dsb_sy();
        self.mov_imm64(index, 63)?;
        self.and_reg64(tail_reg, tail_reg, index)?;
        self.store(Width::Dword, tail_reg, base, 0x28)
    }

    /// Publish and retire one TUC Wait command for the selected completion ID.
    pub(crate) fn wait_tuc(
        &mut self,
        selector: u8,
        id: u16,
        tail_reg: u8,
        scratch: [u8; 4],
    ) -> Result<(), String> {
        self.submit_tuc(
            TucCommand::wait(false, selector, id),
            [0; 4],
            tail_reg,
            scratch,
        )?;
        self.drain_tuc_queue(tail_reg, scratch[0], scratch[1], scratch[3])
    }

    /// Exit with `status` through the yield cell of the compile's target.
    pub fn exit_runtime_pointer(&mut self, status: u8) -> Result<(), String> {
        self.mov_imm64(0, u64::from(status))?;
        self.branch_firmware(crate::target::YIELD)
    }

    /// Tail-call through the firmware cell `cell` of the compile's target.
    /// Uses X9 and X10.
    pub fn branch_firmware(&mut self, cell: &str) -> Result<(), String> {
        self.branch_cell(&crate::compiler::target::firmware()?, cell)
    }

    /// Tail-call through the cell `cell` of `firmware`: X10 = [page +
    /// offset], `br x10`. Uses X9 and X10.
    pub fn branch_cell(
        &mut self,
        firmware: &crate::target::FirmwareTable,
        cell: &str,
    ) -> Result<(), String> {
        let (page, offset) = firmware.slot(cell)?;
        self.mov_imm64(9, page)?;
        self.load(
            Width::Dword,
            10,
            9,
            u32::try_from(offset)
                .map_err(|_| format!("firmware cell {cell} offset"))?,
        )?;
        self.br(10)
    }

    pub fn finish(mut self) -> Result<Vec<u8>, String> {
        for patch in self.patches {
            let target = self
                .labels
                .get(patch.target.0)
                .and_then(|entry| *entry)
                .ok_or_else(|| {
                    format!(
                        "AArch64 label {} lacks a bound address",
                        patch.target.0
                    )
                })?;
            let displacement = target as i64 - patch.site as i64;
            if let PatchKind::Adr(register) = patch.kind {
                let bytes = displacement.checked_mul(4).ok_or_else(|| {
                    String::from("AArch64 ADR displacement overflows")
                })?;
                if !(-(1_i64 << 20)..(1_i64 << 20)).contains(&bytes) {
                    return Err(format!(
                        "AArch64 ADR displacement {bytes} exceeds signed 21 bits"
                    ));
                }
                let encoded = (bytes as u32) & 0x1f_ffff;
                self.words[patch.site] = 0x1000_0000
                    | ((encoded & 3) << 29)
                    | ((encoded >> 2) << 5)
                    | u32::from(register);
                continue;
            }
            let (bits, opcode) = match patch.kind {
                PatchKind::B => (26, 0x1400_0000),
                PatchKind::Bl => (26, 0x9400_0000),
                PatchKind::BCond(condition) => {
                    (19, 0x5400_0000 | u32::from(condition as u8))
                }
                PatchKind::Adr(_) => unreachable!(),
            };
            let lower = -(1_i64 << (bits - 1));
            let upper = (1_i64 << (bits - 1)) - 1;
            if displacement < lower || displacement > upper {
                return Err(format!(
                    "AArch64 branch displacement {displacement} exceeds {bits} bits"
                ));
            }
            let encoded = (displacement as u32) & ((1_u32 << bits) - 1);
            self.words[patch.site] = if bits == 19 {
                opcode | (encoded << 5)
            } else {
                opcode | encoded
            };
        }
        let mut bytes = Vec::with_capacity(self.words.len() * 4);
        for word in self.words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        Ok(bytes)
    }
}

/// The seven-bit TUC opcode field and four six-bit operand registers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TucCommand(pub u32);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TucOperand {
    Immediate(u64),
    Register(u8),
    /// A task-computed u64 at this byte offset above SP, read while the
    /// batch writes its operand cells.
    Stack(u32),
}

impl TucCommand {
    /// Immediate-to-SFR names one cell holding an SFR address descriptor
    /// and a 19-bit literal. Queue assembly binds and remaps that cell.
    pub fn imm_to_sfr(operand: u8, literal: u32) -> Result<Self, String> {
        if operand > 63 || literal > 0x7ffff {
            return Err(String::from(
                "TUC immediate-to-SFR field exceeds its width",
            ));
        }
        Ok(Self((1 << 25) | (u32::from(operand) << 19) | literal))
    }

    pub fn registers(
        opcode: u8,
        operands: [u8; 4],
        option: bool,
    ) -> Result<Self, String> {
        if opcode > 127 || operands.iter().any(|register| *register > 63) {
            return Err(String::from(
                "TUC opcode or operand register exceeds its bit field",
            ));
        }
        Ok(Self(
            (u32::from(opcode) << 25)
                | (u32::from(operands[0]) << 19)
                | (u32::from(operands[1]) << 13)
                | (u32::from(operands[2]) << 7)
                | (u32::from(operands[3]) << 1)
                | u32::from(option),
        ))
    }

    pub fn execute(context: bool, main_id: u8, subunits: u16) -> Self {
        Self(
            (16 << 25)
                | (u32::from(context) << 24)
                | (u32::from(main_id) << 16)
                | u32::from(subunits),
        )
    }

    pub fn wait(context: bool, selector: u8, id: u16) -> Self {
        Self(
            (17 << 25)
                | (u32::from(context) << 24)
                | (u32::from(selector) << 16)
                | u32::from(id),
        )
    }

    pub fn interrupt() -> Self {
        Self(18 << 25)
    }

    pub fn dma_w(operands: [u8; 4]) -> Result<Self, String> {
        Self::registers(22, operands, false)
    }

    pub(crate) fn little_endian(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }
}

/// Wide DMA command's first 64-bit operand.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DmaWideOperand {
    pub descriptor_address: u64,
    pub completion_tag: u8,
    pub profile_enable: bool,
    pub profile_id: u16,
}

impl DmaWideOperand {
    pub fn encode(self) -> Result<u64, String> {
        if self.descriptor_address >= (1_u64 << 40)
            || self.descriptor_address & 255 != 0
            || self.completion_tag > 31
        {
            return Err(String::from(
                "DMA_W descriptor address or completion tag exceeds device format",
            ));
        }
        Ok(self.descriptor_address
            | (u64::from(self.completion_tag) << 40)
            | (u64::from(self.profile_enable) << 47)
            | (u64::from(self.profile_id) << 48))
    }
}

/// Complete 256-byte direct tensor DMA descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectDmaDescriptor {
    pub source_base: u64,
    pub destination_base: u64,
    pub source_limits: [u16; 8],
    pub source_strides: [i32; 8],
    pub destination_limits: [u16; 8],
    pub destination_strides: [i32; 8],
}

impl DirectDmaDescriptor {
    pub fn encode(&self) -> [u8; 256] {
        let mut output = [0_u8; 256];
        output[16..24].copy_from_slice(&self.source_base.to_le_bytes());
        output[24..32].copy_from_slice(&self.destination_base.to_le_bytes());
        for index in 0..8 {
            let limit = index * 2;
            let stride = index * 4;
            output[32 + limit..34 + limit]
                .copy_from_slice(&self.source_limits[index].to_le_bytes());
            output[48 + stride..52 + stride]
                .copy_from_slice(&self.source_strides[index].to_le_bytes());
            output[80 + limit..82 + limit]
                .copy_from_slice(&self.destination_limits[index].to_le_bytes());
            output[96 + stride..100 + stride].copy_from_slice(
                &self.destination_strides[index].to_le_bytes(),
            );
        }
        output
    }
}

/// A three-bit source selector in the FP cluster route word.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FpClusterSource {
    Hang = 0,
    ToFma = 1,
    ToFpu = 2,
    ToExp = 3,
    ToMul0 = 4,
    ToMul1 = 5,
    ToClusterIo = 6,
}

/// The 1320-byte main SFR image used by a TUC Execute command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainSfrImage {
    bytes: [u8; 1320],
}

impl MainSfrImage {
    pub fn zeroed() -> Self {
        Self { bytes: [0; 1320] }
    }

    /// Connect FMA, FPU, Exp, Mul0, Mul1, and cluster IO in that order.
    pub fn set_fp_sources(
        &mut self,
        sources: [FpClusterSource; 6],
    ) -> Result<(), String> {
        let mut packed = 0_u32;
        for (index, source) in sources.into_iter().enumerate() {
            packed |= (source as u32) << (index * 4);
        }
        self.set_u32(0x338, packed)
    }

    pub fn set_u8(&mut self, offset: usize, value: u8) -> Result<(), String> {
        let slot = self.bytes.get_mut(offset).ok_or_else(|| {
            format!("main SFR offset {offset} exceeds 1320 bytes")
        })?;
        *slot = value;
        Ok(())
    }

    pub fn set_u16(&mut self, offset: usize, value: u16) -> Result<(), String> {
        self.write_at(offset, &value.to_le_bytes())
    }

    pub fn set_u32(&mut self, offset: usize, value: u32) -> Result<(), String> {
        self.write_at(offset, &value.to_le_bytes())
    }

    pub fn set_i32(&mut self, offset: usize, value: i32) -> Result<(), String> {
        self.write_at(offset, &value.to_le_bytes())
    }

    fn write_at(&mut self, offset: usize, value: &[u8]) -> Result<(), String> {
        let end = offset
            .checked_add(value.len())
            .ok_or_else(|| String::from("main SFR offset overflows"))?;
        let slot = self.bytes.get_mut(offset..end).ok_or_else(|| {
            format!("main SFR span {offset}..{end} exceeds 1320 bytes")
        })?;
        slot.copy_from_slice(value);
        Ok(())
    }

    pub fn bytes(&self) -> &[u8; 1320] {
        &self.bytes
    }
}
