//! Counted forward copies through the design's single byte-enabled memory port.

use polyasm_format::{board::InstructionClass, register::Register};
use polytime_core::Result;
use wasm_direct_core::error::bail;

use crate::{options::VerilogMachineOptions, rtl, sink::Sink};

pub(crate) fn copy(
    sink: &mut Sink<'_>,
    options: &VerilogMachineOptions,
    position: u32,
    destination: Register,
    source: Register,
    count: Register,
) -> Result<()> {
    if options.register_bits < options.address_bits {
        bail!(
            Unsupported,
            "a counted copy requires registers wide enough for the memory port"
        )
    }
    let cycles = u64::from(options.board()?.cycles(InstructionClass::Memory));
    if cycles < 2 {
        bail!(
            Unsupported,
            "a counted copy requires memory request and response cycles"
        )
    }
    rtl::arm(sink, options, position)?;
    sink.text("case (phase)\n0: begin\nif (")?;
    sink.register(count)?;
    sink.text(" == 0) begin\n")?;
    rtl::transfer(sink, options, 0, position + 1)?;
    sink.text("end else if (")?;
    for (ordinal, register) in [source, destination].into_iter().enumerate() {
        if ordinal != 0 {
            sink.text(" || ")?;
        }
        sink.register(register)?;
        sink.text(" > XLEN'(STACK_TOP) || ")?;
        sink.register(count)?;
        sink.text(" > XLEN'(STACK_TOP) - ")?;
        sink.register(register)?;
    }
    sink.text(") begin trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1; end else begin\nbulk_from <= ")?;
    sink.register(source)?;
    sink.text("; bulk_to <= ")?;
    sink.register(destination)?;
    sink.text("; bulk_left <= ")?;
    sink.register(count)?;
    sink.text("; phase <= 32'd1;\nend\nend\n1: begin\nmem_address <= ALEN'(bulk_from); mem_read <= 1'b1; phase <= phase + 32'd1;\nif (bulk_left >= 8 && bulk_from[2:0] == 0 && bulk_to[2:0] == 0) begin bulk_width <= 4'd8; mem_strobe <= 8'hff; end else begin bulk_width <= 4'd1; mem_strobe <= 8'h01; end\nend\n")?;
    sink.sized_decimal(32, cycles)?;
    sink.text(": begin\nmem_read <= 1'b0; mem_wdata <= bulk_width == 8 ? mem_rdata : 64'(mem_rdata[7:0]); mem_address <= ALEN'(bulk_to); mem_write <= 1'b1; phase <= phase + 32'd1;\nend\n")?;
    sink.sized_decimal(32, cycles * 2)?;
    sink.text(": begin\nmem_write <= 1'b0;\nif (bulk_left == XLEN'(bulk_width)) begin phase <= 32'd0;\n")?;
    rtl::transfer(sink, options, 0, position + 1)?;
    sink.text("end else begin bulk_left <= bulk_left - XLEN'(bulk_width); bulk_from <= bulk_from + XLEN'(bulk_width); bulk_to <= bulk_to + XLEN'(bulk_width); phase <= 32'd1; end\nend\ndefault: begin mem_write <= 1'b0; phase <= phase + 32'd1; end\nendcase\n")?;
    rtl::arm_end(sink)
}

pub(crate) fn set(
    sink: &mut Sink<'_>, options: &VerilogMachineOptions, position: u32,
    destination: Register, fill: Register, count: Register,
) -> Result<()> {
    if options.register_bits < options.address_bits {
        bail!(Unsupported, "a counted fill requires address-width registers")
    }
    let cycles = u64::from(options.board()?.cycles(InstructionClass::Memory));
    if cycles < 2 { bail!(Unsupported, "a counted fill requires request and response cycles") }
    rtl::arm(sink, options, position)?;
    sink.text("case (phase)\n0: begin\nif (")?;
    sink.register(count)?; sink.text(" == 0) begin\n")?;
    rtl::transfer(sink, options, 0, position + 1)?;
    sink.text("end else if (")?;
    sink.register(destination)?; sink.text(" > XLEN'(STACK_TOP) || ")?;
    sink.register(count)?; sink.text(" > XLEN'(STACK_TOP) - ")?;
    sink.register(destination)?;
    sink.text(") begin trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1; end else begin\nbulk_to <= ")?;
    sink.register(destination)?; sink.text("; bulk_left <= ")?;
    sink.register(count)?; sink.text("; bulk_from <= ")?;
    sink.register(fill)?; sink.text("; phase <= 32'd1;\nend\nend\n1: begin\nmem_address <= ALEN'(bulk_to); mem_wdata <= {8{bulk_from[7:0]}}; mem_write <= 1'b1; phase <= phase + 32'd1;\nif (bulk_left >= 8 && bulk_to[2:0] == 0) begin bulk_width <= 4'd8; mem_strobe <= 8'hff; end else begin bulk_width <= 4'd1; mem_strobe <= 8'h01; end\nend\n")?;
    sink.sized_decimal(32, cycles)?;
    sink.text(": begin\nmem_write <= 1'b0;\nif (bulk_left == XLEN'(bulk_width)) begin phase <= 32'd0;\n")?;
    rtl::transfer(sink, options, 0, position + 1)?;
    sink.text("end else begin bulk_left <= bulk_left - XLEN'(bulk_width); bulk_to <= bulk_to + XLEN'(bulk_width); phase <= 32'd1; end\nend\ndefault: begin mem_write <= 1'b0; phase <= phase + 32'd1; end\nendcase\n")?;
    rtl::arm_end(sink)
}
