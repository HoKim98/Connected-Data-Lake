//! Select row-major BF16 matrix products through loop and address operands.

use polyasm_format::executable::{Opcode, STACK_POINTER, ScalarType};
use polytime_core::ir::Image;

use crate::compiler::{
    native_matmul::MatmulArguments, native_matrix::MatrixOutput,
};

#[derive(Copy, Clone, Debug)]
pub(crate) struct MatmulCallable {
    pub(crate) record: u32,
    pub(crate) arguments: MatmulArguments,
    pub(crate) output: MatrixOutput,
}

#[derive(Copy, Clone)]
enum Reg {
    Input,
    Weights,
    Output,
    Rows,
    Outputs,
    Columns,
    Shift,
    Zero,
    One,
    Two,
    A,
    B,
    C,
    D,
    OnlyOne,
    Even,
    Row,
    Channel,
    InputRow,
    WeightRow,
    Column,
    Counter,
    Tail,
    NextChannel,
    NextRow,
    Stack,
    Fa,
    Fb,
    Fc,
    Accumulator,
    Prefix,
    Before,
    Result,
    InputStride,
    WeightStride,
}

#[derive(Copy, Clone)]
enum Slot {
    Frame,
    Odd,
    OutputRow,
    Floating,
    OnlyOne,
    Even,
    NextRow,
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Label {
    ColumnsGuard,
    ZeroColumns,
    Setup,
    Row,
    Channel,
    Single,
    Pair,
    PairDone,
    TailGuard,
    Prefix,
    Tail,
    Store,
    ChannelDone,
    Return,
}

struct Pattern {
    opcode: Opcode,
    registers: &'static [Reg],
    immediate: Option<i64>,
    aux: Option<u32>,
    slot: Option<Slot>,
    label: Option<Label>,
    target: Option<Label>,
}

impl Pattern {
    const fn value(mut self, value: i64) -> Self {
        self.immediate = Some(value);
        self
    }

    const fn aux(mut self, value: u32) -> Self {
        self.aux = Some(value);
        self
    }

    const fn slot(mut self, slot: Slot) -> Self {
        self.slot = Some(slot);
        self
    }

    const fn at(mut self, label: Label) -> Self {
        self.label = Some(label);
        self
    }

    const fn to(mut self, label: Label) -> Self {
        self.target = Some(label);
        self
    }
}

const fn p(opcode: Opcode, registers: &'static [Reg]) -> Pattern {
    Pattern {
        opcode,
        registers,
        immediate: None,
        aux: None,
        slot: None,
        label: None,
        target: None,
    }
}

fn dot(rows: &mut Vec<Pattern>, index: Reg, tail: bool, weight_first: bool) {
    use Opcode::*;
    use Reg::*;
    let first: &'static [Reg] = match index {
        Column => &[B, Column],
        C => &[B, C],
        _ => &[B, Tail],
    };
    let second: &'static [Reg] = match index {
        Column => &[D, Column],
        C => &[D, C],
        _ => &[D, Tail],
    };
    let mut start = p(Xmov, first);
    if tail {
        start = start.at(Label::Tail);
    }
    rows.extend([
        start,
        p(Xshl64U6, &[B, B]).aux(1),
        if weight_first {
            p(Xadd64, &[A, WeightRow, B])
        } else {
            p(Xadd64, &[A, InputRow, B])
        },
        p(XLoad16LeU32O64, &[A, A]).value(0),
        p(Zext16, &[A, A]),
        p(Xshl32U6, &[A, A]).aux(16),
        p(BitcastFloatFromInt32, &[Fa, A]),
        p(Xmov, second),
        p(Xshl64U6, &[D, D]).aux(1),
        if weight_first {
            p(Xadd64, &[B, InputRow, D])
        } else {
            p(Xadd64, &[B, WeightRow, D])
        },
        p(XLoad16LeU32O64, &[B, B]).value(0),
        p(Zext16, &[B, B]),
        p(Xshl32U6, &[B, B]).aux(16),
        p(BitcastFloatFromInt32, &[Fb, B]),
        p(Fmul32, &[Fa, Fa, Fb]),
        if tail {
            p(Fadd32, &[Fa, Before, Fa])
        } else {
            p(Fadd32, &[Accumulator, Accumulator, Fa])
        },
    ]);
}

fn strided_tail(rows: &mut Vec<Pattern>) {
    use Opcode::*;
    use Reg::*;
    rows.extend([
        p(Xmov, &[A, Tail]).at(Label::Tail),
        p(Xshl64U6, &[A, A]).aux(1),
        p(Xadd64, &[B, WeightRow, A]),
        p(XLoad16LeU32O64, &[B, B]).value(0),
        p(Zext16, &[B, B]),
        p(Xshl32U6, &[B, B]).aux(16),
        p(BitcastFloatFromInt32, &[Fb, B]),
        p(Xmov, &[D, Tail]),
        p(Xshl64U6, &[D, D]).aux(1),
        p(Xadd64, &[A, InputRow, D]),
        p(XLoad16LeU32O64, &[A, A]).value(0),
        p(Zext16, &[A, A]),
        p(Xshl32U6, &[A, A]).aux(16),
        p(BitcastFloatFromInt32, &[Fa, A]),
        p(Fmul32, &[Fb, Fb, Fa]),
        p(Fadd32, &[Fb, Before, Fb]),
        p(BitcastIntFromFloat64, &[B, Fb]),
        p(XStore64LeO64, &[B, Stack]).slot(Slot::Floating),
        p(XLoad64LeO64, &[A, Stack]).slot(Slot::Floating),
        p(BitcastFloatFromInt64, &[Fa, A]),
        p(Fmov, &[Result, Fa]),
        p(Jump, &[]).to(Label::Store),
    ]);
}

fn pattern(output: MatrixOutput, strided: bool) -> Vec<Pattern> {
    use Opcode::*;
    use Reg::*;
    let mut rows = vec![
        p(PushFrameSave, &[]).slot(Slot::Frame),
        p(Xconst32, &[Shift]).value(16),
        p(Xconst32, &[Zero]).value(0),
        p(Xconst32, &[One]).value(1),
        p(Xconst32, &[Two]).value(2),
        p(
            Xeq64,
            if strided {
                &[C, Rows, Zero]
            } else {
                &[B, Rows, Zero]
            },
        ),
        p(Xeq64, &[A, Outputs, Zero]),
        p(XBor32, if strided { &[A, C, A] } else { &[A, B, A] }),
        p(BrIf, &[A]).to(Label::Return),
        p(Jump, &[]).to(Label::ColumnsGuard),
        p(BrIfXeq64I8, &[Columns])
            .aux(0)
            .at(Label::ColumnsGuard)
            .to(Label::ZeroColumns),
        p(Jump, &[]).to(Label::Setup),
        p(XMul64, &[A, Outputs, Rows]).at(Label::ZeroColumns),
        p(Xshl64U6, &[A, A]).aux(if output == MatrixOutput::F32 {
            2
        } else {
            1
        }),
        p(MemorySet, &[Output, Zero, A]),
        p(Jump, &[]).to(Label::Return),
        p(Xband64S8, &[A, Columns]).value(1).at(Label::Setup),
    ];
    if strided {
        rows.extend([
            p(Xeq64, &[C, Columns, One]),
            p(XStore8O64, &[C, Stack]).slot(Slot::OnlyOne),
            p(Xband64S8, &[B, Columns]).value(-2),
            p(XStore64LeO64, &[B, Stack]).slot(Slot::Even),
        ]);
    } else {
        rows.extend([
            p(Xeq64, &[OnlyOne, Columns, One]),
            p(Xband64S8, &[Even, Columns]).value(-2),
        ]);
    }
    rows.extend([
        p(Xeq64, &[A, A, Zero]),
        p(XStore8O64, &[A, Stack]).slot(Slot::Odd),
        p(Xmov, &[Row, Zero]),
        p(Jump, &[]).to(Label::Row),
        p(
            XMul64,
            if strided {
                &[A, Row, InputStride]
            } else {
                &[A, Row, Columns]
            },
        )
        .at(Label::Row),
        p(Xmov, &[B, A]),
        p(Xshl64U6, &[B, B]).aux(1),
        p(Xadd64, &[InputRow, Input, B]),
        p(XMul64, &[B, Row, Outputs]),
        p(Xmov, &[C, B]),
        p(Xshl64U6, &[C, C]).aux(if output == MatrixOutput::F32 {
            2
        } else {
            1
        }),
        p(Xadd64, &[A, Output, C]),
        p(XStore64LeO64, &[A, Stack]).slot(Slot::OutputRow),
        p(Xmov, &[Channel, Zero]),
        p(Jump, &[]).to(Label::Channel),
        p(
            XMul64,
            if strided {
                &[A, Channel, WeightStride]
            } else {
                &[A, Channel, Columns]
            },
        )
        .at(Label::Channel),
        p(Xmov, &[C, A]),
        p(Xshl64U6, &[C, C]).aux(1),
        p(Xadd64, &[WeightRow, Weights, C]),
    ]);
    if strided {
        rows.extend([
            p(XLoad8U32O64, &[C, Stack]).slot(Slot::OnlyOne),
            p(BrIf, &[C]).to(Label::Single),
        ]);
    } else {
        rows.push(p(BrIf, &[OnlyOne]).to(Label::Single));
    }
    rows.extend([
        p(Xmov, &[Column, Zero]),
        p(FConst32, &[Fc]).aux(0),
        p(Fmov, &[Accumulator, Fc]),
        p(Xmov, &[Counter, Zero]),
        p(Jump, &[]).to(Label::Pair),
        p(Xconst32, &[C]).value(0).at(Label::Single),
        p(Fmov, &[Prefix, Fc]),
        p(Xmov, &[Tail, Zero]),
        p(FConst32, &[Fc]).aux(0),
        p(Fmov, &[Before, Fc]),
        p(Jump, &[]).to(Label::TailGuard),
        p(Xbor64S8, &[C, Column]).value(1).at(Label::Pair),
    ]);
    dot(&mut rows, Column, false, output == MatrixOutput::F32);
    rows.push(p(Xadd64U8, &[Column, Column]).value(2));
    dot(&mut rows, C, false, output == MatrixOutput::F32);
    if strided {
        rows.extend([
            p(Xadd64U8, &[Even, Counter]).value(2),
            p(XLoad64LeO64, &[A, Stack]).slot(Slot::Even),
            p(Xeq64, &[B, Even, A]),
            p(BrIf, &[B]).to(Label::PairDone),
            p(Xmov, &[Counter, Even]),
            p(Jump, &[]).to(Label::Pair),
        ]);
    } else {
        rows.extend([
            p(Xadd64U8, &[Counter, Counter]).value(2),
            p(Xeq64, &[A, Counter, Even]),
            p(BrIf, &[A]).to(Label::PairDone),
            p(Jump, &[]).to(Label::Pair),
        ]);
    }
    rows.extend([
        p(Fmov, &[Prefix, Accumulator]).at(Label::PairDone),
        p(Xmov, &[Tail, Column]),
        p(Fmov, &[Before, Accumulator]),
        p(Jump, &[]).to(Label::TailGuard),
        p(
            XLoad8U32O64,
            if strided { &[B, Stack] } else { &[A, Stack] },
        )
        .slot(Slot::Odd)
        .at(Label::TailGuard),
        p(BrIf, if strided { &[B] } else { &[A] }).to(Label::Prefix),
        p(Jump, &[]).to(Label::Tail),
        p(Fmov, &[Result, Prefix]).at(Label::Prefix),
        p(Jump, &[]).to(Label::Store),
    ]);
    if strided {
        strided_tail(&mut rows);
    } else {
        dot(&mut rows, Tail, true, output == MatrixOutput::F32);
        rows.extend([
            p(BitcastIntFromFloat64, &[A, Fa]),
            p(XStore64LeO64, &[A, Stack]).slot(Slot::Floating),
            p(XLoad64LeO64, &[B, Stack]).slot(Slot::Floating),
            p(BitcastFloatFromInt64, &[Fb, B]),
            p(Fmov, &[Result, Fb]),
            p(Jump, &[]).to(Label::Store),
        ]);
    }
    rows.push(
        p(Xadd64U8, &[NextChannel, Channel])
            .value(1)
            .at(Label::Store),
    );
    let completed = if output == MatrixOutput::F32 {
        rows.extend([
            p(
                XLoad64LeO64,
                if strided { &[B, Stack] } else { &[A, Stack] },
            )
            .slot(Slot::OutputRow),
            p(Xmov, &[D, Channel]),
            p(Xshl64U6, &[D, D]).aux(2),
            p(Xadd64, if strided { &[A, B, D] } else { &[B, A, D] }),
            p(
                Fstore32LeO64,
                if strided { &[Result, A] } else { &[Result, B] },
            )
            .value(0),
            p(
                Xeq64,
                if strided {
                    &[A, NextChannel, Outputs]
                } else {
                    &[B, NextChannel, Outputs]
                },
            ),
        ]);
        if strided { A } else { B }
    } else {
        rows.extend([
            p(BitcastIntFromFloat32, &[A, Result]),
            p(Xshr32UU6, &[B, A]).aux(16),
            p(Xband32S8, &[B, B]).value(1),
            p(Xadd32U32, &[A, A]).aux(0x7fff),
            p(Xadd32, &[B, A, B]),
            p(Xshr32UU6, &[B, B]).aux(16),
            p(Zext16, &[B, B]),
            p(XLoad64LeO64, &[A, Stack]).slot(Slot::OutputRow),
            p(Xmov, &[C, Channel]),
            p(Xshl64U6, &[C, C]).aux(1),
            p(Xadd64, &[D, A, C]),
            p(XStore16LeO64, &[B, D]).value(0),
            p(Xeq64, &[D, NextChannel, Outputs]),
        ]);
        D
    };
    let branch: &'static [Reg] = if strided {
        &[A]
    } else if output == MatrixOutput::F32 {
        &[B]
    } else {
        &[D]
    };
    rows.extend([
        p(BrIf, branch).to(Label::ChannelDone),
        p(Xmov, &[Channel, NextChannel]),
        p(Jump, &[]).to(Label::Channel),
    ]);
    if strided {
        rows.extend([
            p(Xadd64U8, &[A, Row]).value(1).at(Label::ChannelDone),
            p(XStore64LeO64, &[A, Stack]).slot(Slot::NextRow),
            p(Xeq64, &[B, A, Rows]),
            p(BrIf, &[B]).to(Label::Return),
            p(XLoad64LeO64, &[B, Stack]).slot(Slot::NextRow),
            p(Xmov, &[Row, B]),
        ]);
    } else {
        rows.extend([
            p(Xadd64U8, &[NextRow, Row]).value(1).at(Label::ChannelDone),
            p(
                Xeq64,
                match completed {
                    B => &[B, NextRow, Rows],
                    _ => &[D, NextRow, Rows],
                },
            ),
            p(BrIf, branch).to(Label::Return),
            p(Xmov, &[Row, NextRow]),
        ]);
    }
    rows.extend([
        p(Jump, &[]).to(Label::Row),
        p(PopFrameRestore, &[]).slot(Slot::Frame).at(Label::Return),
        p(Ret, &[]),
    ]);
    rows
}

fn select(
    image: &Image,
    record: u32,
    rows: &[Pattern],
    output: MatrixOutput,
    strided: bool,
) -> Option<MatmulCallable> {
    let program = image.program();
    let function = program.function_by_record(record)?;
    if function.params.len() != if strided { 8 } else { 6 }
        || !function.returns.is_empty()
        || function
            .params
            .iter()
            .any(|parameter| parameter.ty != ScalarType::I64)
        || function.count as usize != rows.len()
    {
        return None;
    }
    let mut registers = [None; 35];
    registers[Reg::Stack as usize] = Some(STACK_POINTER.number());
    let mut slots = [None; 7];
    let mut saved = None;
    for (index, row) in rows.iter().enumerate() {
        let step = program.at(function.first + index as u32)?;
        if step.opcode != row.opcode
            || row.immediate.is_some_and(|value| value != step.immediate)
            || row.aux.is_some_and(|value| value != step.aux)
        {
            return None;
        }
        let actual = step.regs.iter().flatten().collect::<Vec<_>>();
        if actual.len() != row.registers.len() {
            return None;
        }
        for (actual, &capture) in actual.iter().zip(row.registers) {
            let value = actual.number();
            let slot = &mut registers[capture as usize];
            if slot.is_some_and(|previous| previous != value) {
                return None;
            }
            *slot = Some(value);
        }
        if let Some(capture) = row.slot {
            let slot = &mut slots[capture as usize];
            if slot.is_some_and(|previous| previous != step.immediate) {
                return None;
            }
            *slot = Some(step.immediate);
        }
        let target = row
            .target
            .and_then(|label| {
                rows.iter().position(|row| row.label == Some(label))
            })
            .map(|index| function.first + index as u32);
        if step.target_index != target {
            return None;
        }
        match step.opcode {
            Opcode::PushFrameSave => saved = Some(step.aux),
            Opcode::PopFrameRestore if saved != Some(step.aux) => return None,
            _ => {}
        }
    }
    for range in [0..26, 26..33] {
        for index in range.clone() {
            if strided && registers[index].is_none() {
                continue;
            }
            if registers[index].is_none()
                || registers[index + 1..range.end].contains(&registers[index])
            {
                return None;
            }
        }
    }
    if strided {
        for index in 33..35 {
            if registers[index].is_none()
                || registers[..26].contains(&registers[index])
                || registers[index + 1..35].contains(&registers[index])
            {
                return None;
            }
        }
    }
    let slot_count = if strided { 7 } else { 4 };
    for index in 1..slot_count {
        if slots[index].is_none()
            || slots[index + 1..slot_count].contains(&slots[index])
        {
            return None;
        }
    }
    let argument = |capture: Reg| {
        registers[capture as usize]
            .filter(|&slot| usize::from(slot) < function.params.len())
            .map(u32::from)
    };
    Some(MatmulCallable {
        record,
        output,
        arguments: MatmulArguments {
            input: argument(Reg::Input)?,
            weights: argument(Reg::Weights)?,
            output: argument(Reg::Output)?,
            rows: argument(Reg::Rows)?,
            outputs: argument(Reg::Outputs)?,
            columns: argument(Reg::Columns)?,
            input_stride: if strided {
                Some(argument(Reg::InputStride)?)
            } else {
                None
            },
            weight_stride: if strided {
                Some(argument(Reg::WeightStride)?)
            } else {
                None
            },
        },
    })
}

/// Bind ordinary matrix loops to the target's shared-weight batch callable.
pub(crate) fn find_matmul_functions(image: &Image) -> Vec<MatmulCallable> {
    let patterns = [
        (MatrixOutput::Bf16, false),
        (MatrixOutput::F32, false),
        (MatrixOutput::F32, true),
    ]
    .map(|(output, strided)| (output, strided, pattern(output, strided)));
    image
        .program()
        .records()
        .filter_map(|record| {
            patterns.iter().find_map(|(output, strided, rows)| {
                select(image, record, rows, *output, *strided)
            })
        })
        .collect()
}
