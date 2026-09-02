use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use polytime_compiler::{
    capability::{
        AnalysisHints, Capability, FunctionAnalyzer, InstructionClass,
    },
    emit::{
        AtomicImplementation, FPGA_TARGET_NAMES, FpgaBoard, VerilogEmitter,
    },
    graph::{
        AtomicOperator, BasicBlock, BinaryOperator, Function, Immediate,
        Instruction, MemoryAddress, MemoryWidth, Operand, Signature,
        Terminator, ValueType,
    },
};

#[test]
fn every_board_executes_chained_u32_and_u64_atomics() {
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        for width in [MemoryWidth::U32, MemoryWidth::U64] {
            for order in
                [::polyasm::ByteOrder::Little, ::polyasm::ByteOrder::Big]
            {
                let function = chained_atomic_function(width, order);
                let report = FunctionAnalyzer
                    .analyze(
                        &function,
                        AnalysisHints {
                            machine_clock: Some(board.clock()),
                        },
                    )
                    .unwrap();
                assert!(report.proves(Capability::Verilog));
                assert!(!report.proves(Capability::Accelerator));
                assert!(!report.proves(Capability::LinuxSafe));

                let verilog =
                    VerilogEmitter::new(board).emit(&function).unwrap();
                // LANG rule 12 separates the boards by their cycle table and
                // their atomic implementation, so the emitted unit must carry
                // this board's own atomic latency and exactly the RAM
                // directive its own vendor toolchain reads.
                let primitive = board
                    .clock()
                    .cycles(InstructionClass::Atomic)
                    .expect("every board defines atomic latency");
                assert!(
                    verilog.contains(&format!(
                        "POLYASM_ATOMIC_CYCLES = 16'd{primitive};"
                    )),
                    "{target}",
                );
                for (implementation, attribute) in [
                    (AtomicImplementation::Serialized, None),
                    (
                        AtomicImplementation::InferredDualPort,
                        Some("(* ram_style = \"block\" *)"),
                    ),
                    (
                        AtomicImplementation::InferredM20k,
                        Some("(* ramstyle = \"M20K\" *)"),
                    ),
                ] {
                    let Some(attribute) = attribute else {
                        continue;
                    };
                    assert_eq!(
                        verilog.contains(attribute),
                        board.atomic() == implementation,
                        "{target}",
                    );
                }
                // Both chained operations cross request launch, primitive
                // acceptance, primitive completion and the outer handshake.
                let expected_cycles = 2 * (u64::from(primitive) + 3);
                simulate(target, width, order, expected_cycles, &verilog);
            }
        }
    }
}

#[test]
fn every_atomic_operator_accepts_only_native_atomic_widths() {
    let board = FpgaBoard::from_target(FPGA_TARGET_NAMES[0]).unwrap();
    for width in [MemoryWidth::U32, MemoryWidth::U64] {
        for operator in [
            AtomicOperator::Add,
            AtomicOperator::And,
            AtomicOperator::Or,
            AtomicOperator::Xor,
            AtomicOperator::Exchange,
            AtomicOperator::CompareExchange,
            AtomicOperator::Load,
            AtomicOperator::Store,
        ] {
            let function =
                atomic_function(operator, width, MemoryAddress::Fixed(0));
            let report = FunctionAnalyzer
                .analyze(
                    &function,
                    AnalysisHints {
                        machine_clock: Some(board.clock()),
                    },
                )
                .unwrap();
            assert!(report.proves(Capability::Verilog));
            VerilogEmitter::new(board).emit(&function).unwrap();
        }
    }

    for width in [MemoryWidth::U8, MemoryWidth::U16] {
        let function = atomic_function(
            AtomicOperator::Add,
            width,
            MemoryAddress::Fixed(0),
        );
        assert_rejected(&board, &function);
    }
}

#[test]
fn dynamic_unaligned_and_out_of_range_addresses_fail_closed() {
    let board = FpgaBoard::from_target(FPGA_TARGET_NAMES[0]).unwrap();
    for address in [
        MemoryAddress::Register {
            base: 0,
            offset: 0,
            upper_bound: None,
        },
        MemoryAddress::Fixed(4),
        MemoryAddress::Fixed(65_532),
    ] {
        let function =
            atomic_function(AtomicOperator::Add, MemoryWidth::U64, address);
        assert_rejected(&board, &function);
    }
}

fn assert_rejected(board: &FpgaBoard, function: &Function) {
    if let Ok(report) = FunctionAnalyzer.analyze(
        function,
        AnalysisHints {
            machine_clock: Some(board.clock()),
        },
    ) {
        assert!(!report.proves(Capability::Verilog));
    }
    assert!(VerilogEmitter::new(*board).emit(function).is_err());
}

fn atomic_function(
    operator: AtomicOperator,
    width: MemoryWidth,
    address: MemoryAddress,
) -> Function {
    let ty = match width {
        MemoryWidth::U8 | MemoryWidth::U16 | MemoryWidth::U32 => ValueType::U32,
        MemoryWidth::U64 => ValueType::U64,
    };
    let mut params = vec![ty];
    let expected = if operator == AtomicOperator::CompareExchange {
        params.push(ty);
        Some(1)
    } else {
        None
    };
    // A load names no source and a store names no destination, so only the
    // reading operators claim a register beyond the parameters.
    let dst = if operator.defines_destination() {
        params.len() as u16
    } else {
        ::polyasm::UNUSED_REGISTER
    };
    let src = if operator.reads_source() {
        0
    } else {
        ::polyasm::UNUSED_REGISTER
    };
    let mut function = Function::new(
        "atomic",
        Signature {
            params,
            returns: vec![ty],
        },
    );
    let result = if operator.defines_destination() {
        function.registers.push(ty);
        dst
    } else {
        0
    };
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Atomic {
            order: ::polyasm::ByteOrder::Little,
            operator,
            width,
            dst,
            address,
            src,
            expected,
        }],
        Terminator::Return(vec![result]),
    ));
    function
}

fn chained_atomic_function(
    width: MemoryWidth,
    order: ::polyasm::ByteOrder,
) -> Function {
    let (name, ty, address, five, nine) = match width {
        MemoryWidth::U32 => (
            "atomic_u32",
            ValueType::U32,
            MemoryAddress::Fixed(4),
            Immediate::U32(5),
            Immediate::U32(9),
        ),
        MemoryWidth::U64 => (
            "atomic_u64",
            ValueType::U64,
            MemoryAddress::Fixed(0),
            Immediate::U64(5),
            Immediate::U64(9),
        ),
        MemoryWidth::U8 | MemoryWidth::U16 => unreachable!(),
    };
    let mut function = Function::new(
        name,
        Signature {
            params: vec![],
            returns: vec![ty, ty],
        },
    );
    function.registers.extend([ty; 5]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 0,
                value: five,
            },
            Instruction::Atomic {
                order,
                operator: AtomicOperator::Add,
                width,
                dst: 1,
                address,
                src: 0,
                expected: None,
            },
            Instruction::Const {
                dst: 2,
                value: nine,
            },
            Instruction::Binary {
                operator: BinaryOperator::Add,
                ty,
                dst: 3,
                lhs: Operand::Register(1),
                rhs: Operand::Register(0),
            },
            Instruction::Atomic {
                order,
                operator: AtomicOperator::CompareExchange,
                width,
                dst: 4,
                address,
                src: 2,
                expected: Some(3),
            },
        ],
        Terminator::Return(vec![1, 4]),
    ));
    function
}

fn simulate(
    target: &str,
    width: MemoryWidth,
    order: ::polyasm::ByteOrder,
    expected_cycles: u64,
    verilog: &str,
) {
    let width_name = match width {
        MemoryWidth::U32 => "u32",
        MemoryWidth::U64 => "u64",
        MemoryWidth::U8 | MemoryWidth::U16 => unreachable!(),
    };
    let module_name =
        format!("polyasm_{}_atomic_{width_name}", target.replace('-', "_"));
    let (output_width, initial, final_value) = match (width, order) {
        (MemoryWidth::U32, ::polyasm::ByteOrder::Little) => {
            (32, "64'h00000007feedbeef", "64'h00000009feedbeef")
        }
        (MemoryWidth::U32, ::polyasm::ByteOrder::Big) => {
            (32, "64'h07000000feedbeef", "64'h09000000feedbeef")
        }
        (MemoryWidth::U64, ::polyasm::ByteOrder::Little) => {
            (64, "64'h0000000000000007", "64'h0000000000000009")
        }
        (MemoryWidth::U64, ::polyasm::ByteOrder::Big) => {
            (64, "64'h0700000000000000", "64'h0900000000000000")
        }
        (MemoryWidth::U8 | MemoryWidth::U16, _) => unreachable!(),
    };
    let order_name = match order {
        ::polyasm::ByteOrder::Little => "little",
        ::polyasm::ByteOrder::Big => "big",
    };
    let testbench = format!(
        r#"{verilog}
module testbench;
    reg clk = 1'b0;
    reg reset_n = 1'b0;
    reg request = 1'b0;
    wire [{output_width_minus_one}:0] old_add;
    wire [{output_width_minus_one}:0] old_compare_exchange;
    wire ready;
    integer cycles;
    {module_name} dut (
        .clk(clk),
        .reset_n(reset_n),
        .request(request),
        .out_0(old_add),
        .out_1(old_compare_exchange),
        .ready(ready)
    );
    always #1 clk = ~clk;
    initial begin
        dut.atomic_unit.memory[0] = {initial};
        repeat (2) @(negedge clk);
        reset_n = 1'b1;
        request = 1'b1;
        @(negedge clk);
        request = 1'b0;
        cycles = 0;
        repeat (128) begin
            @(negedge clk);
            cycles = cycles + 1;
            if (ready) begin
                if (cycles !== {expected_cycles})
                    $fatal(1, "ready cycle mismatch");
                if (old_add !== {output_width}'d7)
                    $fatal(1, "add old value mismatch");
                if (old_compare_exchange !== {output_width}'d12)
                    $fatal(1, "compare-exchange old value mismatch");
                if (dut.atomic_unit.memory[0] !== {final_value})
                    $fatal(1, "final memory mismatch");
                $display("PASS {target} {width_name} {order_name}");
                $finish;
            end
        end
        $fatal(1, "ready timeout");
    end
endmodule
"#,
        output_width_minus_one = output_width - 1,
    );
    let simulation = ::std::env::temp_dir().join(format!(
        "polyasm-fpga-atomic-{}-{target}-{width_name}-{order_name}",
        ::std::process::id(),
    ));
    compile(&testbench, &simulation);
    let output = Command::new("vvp")
        .arg(&simulation)
        .output()
        .expect("vvp is required for FPGA atomic verification");
    assert!(
        output.status.success(),
        "vvp failed for {target} {width_name} {order_name}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().lines().next(),
        Some(format!("PASS {target} {width_name} {order_name}").as_str())
    );
    fs::remove_file(simulation).unwrap();
}

fn compile(source: &str, output: &Path) {
    let mut child = Command::new("iverilog")
        .args(["-g2012", "-s", "testbench", "-o"])
        .arg(output)
        .arg("/dev/stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iverilog is required for FPGA atomic verification");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "iverilog failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
