//! Canonical saved-register slots and their single-port frame circuit.

use polyasm_format::{board::InstructionClass, register::Register, saved};
use polytime_core::Result;
use wasm_direct_core::error::{bail, error};

use crate::{options::VerilogMachineOptions, rtl, sink::Sink};

#[derive(Copy, Clone)]
pub(crate) enum Direction {
    Reserve,
    Release,
}

pub(crate) struct Frame {
    pub extent: u32,
    registers: [Register; Register::WIDTH],
    pub count: usize,
}

impl Frame {
    pub fn new(
        extent: u32,
        mask: u32,
        registers: usize,
        bits: u32,
    ) -> Result<Self> {
        if !saved::preservable(mask) {
            bail!(InvalidData, "a frame names an invalid preserved bank")
        }
        let mut frame = Self {
            extent,
            registers: [Register::R0; Register::WIDTH],
            count: 0,
        };
        for bit in 0..u32::BITS {
            if mask & (1_u32 << bit) != 0 {
                let register = saved::named(bit).ok_or_else(|| {
                    error!(InvalidData, "a saved bit names no register")
                })?;
                if usize::from(register.number()) >= registers
                    || bits != u64::BITS
                {
                    bail!(
                        Unsupported,
                        "saved frames require their complete 64-bit register bank"
                    )
                }
                frame.registers[frame.count] = register;
                frame.count += 1;
            }
        }
        if frame.count != 0
            && frame.offset(frame.count - 1)? > u64::from(extent)
        {
            bail!(InvalidData, "saved registers exceed the frame extent")
        }
        Ok(frame)
    }

    pub fn slots(&self) -> impl Iterator<Item = Register> + '_ {
        self.registers[..self.count].iter().copied()
    }

    pub fn offset(&self, ordinal: usize) -> Result<u64> {
        saved::slot(u32::try_from(ordinal).map_err(|_| {
            error!(InvalidData, "saved slot exceeds its ordinal")
        })?)
        .map(i64::unsigned_abs)
        .ok_or_else(|| error!(InvalidData, "no canonical saved slot"))
    }

    pub fn emit(
        &self,
        sink: &mut Sink<'_>,
        options: &VerilogMachineOptions,
        position: u32,
        direction: Direction,
    ) -> Result<()> {
        let cycles =
            u32::from(options.board()?.cycles(InstructionClass::Memory));
        if cycles < 2 {
            bail!(
                Unsupported,
                "saved frame memory requires a request and response cycle"
            )
        }
        rtl::arm(sink, options, position)?;
        sink.text("case (phase)\n0: begin\nif (")?;
        match direction {
            Direction::Reserve => {
                sink.text("sp > XLEN'(STACK_TOP) || sp < ")?;
                sink.sized_decimal(
                    options.register_bits,
                    u64::from(self.extent),
                )?;
                sink.text(" || sp - ")?;
                sink.sized_decimal(
                    options.register_bits,
                    u64::from(self.extent),
                )?;
                sink.text(" < XLEN'(STACK_FLOOR)")?;
            }
            Direction::Release => {
                sink.text(
                    "sp > XLEN'(frame_ceiling) || XLEN'(frame_ceiling) - sp < ",
                )?;
                sink.sized_decimal(
                    options.register_bits,
                    u64::from(self.extent),
                )?;
            }
        }
        sink.text(") begin trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1; end else begin\n")?;
        if self.count == 0 {
            self.finish(sink, options, position, direction)?;
        } else {
            sink.text("phase <= 32'd1;\n")?;
        }
        sink.text("end\nend\n")?;
        for (ordinal, register) in self.slots().enumerate() {
            let start = 1 + u32::try_from(ordinal)
                .map_err(|_| error!(InvalidData, "too many saved slots"))?
                * cycles;
            sink.sized_decimal(32, u64::from(start))?;
            sink.text(": begin\nmem_address <= ALEN'(sp")?;
            if matches!(direction, Direction::Release) {
                sink.text(" + ")?;
                sink.sized_decimal(
                    options.register_bits,
                    u64::from(self.extent),
                )?;
            }
            sink.text(" - ")?;
            sink.sized_decimal(options.register_bits, self.offset(ordinal)?)?;
            sink.text(");\nmem_strobe <= 8'hff;\n")?;
            match direction {
                Direction::Reserve => {
                    sink.text("mem_write <= 1'b1; mem_wdata <= ")?;
                    sink.register(register)?;
                    sink.text(";\n")?;
                }
                Direction::Release => sink.text("mem_read <= 1'b1;\n")?,
            }
            sink.text("phase <= phase + 32'd1;\nend\n")?;
            sink.sized_decimal(32, u64::from(start + cycles - 1))?;
            sink.text(": begin\nmem_write <= 1'b0; mem_read <= 1'b0;\n")?;
            if matches!(direction, Direction::Release) {
                sink.register(register)?;
                sink.text(" <= mem_rdata;\n")?;
            }
            if ordinal + 1 == self.count {
                self.finish(sink, options, position, direction)?;
            } else {
                sink.text("phase <= phase + 32'd1;\n")?;
            }
            sink.text("end\n")?;
        }
        sink.text("default: begin mem_write <= 1'b0; phase <= phase + 32'd1; end\nendcase\n")?;
        rtl::arm_end(sink)
    }

    fn finish(
        &self,
        sink: &mut Sink<'_>,
        options: &VerilogMachineOptions,
        position: u32,
        direction: Direction,
    ) -> Result<()> {
        sink.text("sp <= sp ")?;
        sink.text(match direction {
            Direction::Reserve => "- ",
            Direction::Release => "+ ",
        })?;
        sink.sized_decimal(options.register_bits, u64::from(self.extent))?;
        sink.text("; phase <= 32'd0;\n")?;
        rtl::transfer(sink, options, 0, position + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_banks_require_real_registers_and_complete_slots() {
        let mask = saved::naming(Register::R16).unwrap();
        assert!(Frame::new(7, mask, Register::WIDTH, 64).is_err());
        assert!(Frame::new(8, mask, 16, 64).is_err());
        for bits in [8, 16, 32] {
            assert!(Frame::new(8, mask, Register::WIDTH, bits).is_err());
            assert!(Frame::new(0, 0, Register::WIDTH, bits).is_ok());
        }
        for bit in 0..u32::BITS {
            let mask = 1_u32 << bit;
            assert_eq!(
                Frame::new(8, mask, Register::WIDTH, 64).is_ok(),
                saved::named(bit).is_some()
            );
        }
        let frame =
            Frame::new(128, saved::every(), Register::WIDTH, 64).unwrap();
        assert_eq!(
            frame.count,
            usize::try_from(saved::counted(saved::every())).unwrap()
        );
        assert_eq!(frame.slots().last(), Some(Register::R31));
    }
}
