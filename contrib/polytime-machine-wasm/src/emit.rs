//! The WebAssembly spelling of every PolyASM instruction.
//!
//! An instruction reads its operands from the locals of their registers onto
//! the operand stack, applies the WebAssembly instructions of its operation
//! and writes its answer into the local of its target. The labels split the
//! code of a record into segments, and the code of each segment lies inside
//! the blocks of every later segment: a transfer to a later label leaves the
//! blocks up to it, and a transfer to an earlier label writes the number of
//! its segment into the dispatch local and leaves for the dispatch loop,
//! whose table leaves the blocks up to that segment. An address takes the
//! width of linear memory: a 32-bit value widens with zero bits into a memory
//! of 64-bit addresses, and a 64-bit count holds at most `u32::MAX` in a
//! memory of 32-bit addresses. The record of a function of the matrix set
//! writes its engine, whose loops hold zero transfers of the record, and the
//! record of a function of the vector set over the lanes of its vectors the
//! instruction of its name.

use ::alloc::vec::Vec;
use ::core::{fmt::Debug, iter::once};

use ::polyasm_format::Bytecode;
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_tensor as tensor;
use ::polyasm_plugin_vector as vector;
use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Extension, Label,
        Record, Register, Type, Unary, Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
};

use crate::{
    Text, WasmMachine,
    consts::{
        ACCESSES, ADD, ATOMIC, ATOMIC_EXCHANGE, ATOMIC_LOAD, ATOMIC_RMW,
        ATOMIC_STORE, BINARY, BLOCK, BR, BR_IF, BR_TABLE, CALL, CALL_INDIRECT,
        COMPARE, CONSTS, CONVERSIONS, EMPTY, END, EXTEND_S, EXTEND_U, FENCE,
        FORMS, GLOBAL_GET, GLOBAL_SET, I32_AND, I32_EQZ, I32_OR, I64_EQZ, IF,
        LANE_PRODUCTS, LANES, LE_U, LOCAL_GET, LOCAL_SET, LOOP, LT_U,
        MEMORY_COPY, MEMORY_FILL, MEMORY_GROW, MEMORY_SIZE, MUL, PADDED,
        PRODUCTS, RETURN, SELECT, SHAPES, SPLAT, SUB, UNARY, UNREACHABLE, V128,
        V128_LOAD, V128_STORE, VALUES, VECTOR, WRAP,
    },
    ordinal,
};

/// Writes every instruction as WebAssembly over the locals of the open
/// record, and the record of each function of the matrix set as its engine.
impl Emitter for WasmMachine {
    fn register(&mut self, ty: Type) -> Register {
        let index = self.text.registers;
        self.text.registers = index.saturating_add(1);
        Register { index, ty }
    }

    fn label(&mut self) -> Label {
        let label = Label(self.text.labels);
        self.text.labels = label.0.saturating_add(1);
        label
    }

    fn emit_label(&mut self, label: Label) -> Result<()> {
        self.put(&[END]);
        self.text.segment += 1;
        self.text.landings.insert(label.0, self.text.segment);
        Ok(())
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        self.transfer(None, to);
        Ok(())
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        self.transfer(Some(condition), to);
        Ok(())
    }

    fn emit_switch(
        &mut self,
        index: Register,
        targets: &[Label],
        default: Label,
    ) -> Result<()> {
        let Ok(count) = u32::try_from(targets.len()) else {
            bail!(InvalidInput, "a switch spans {} targets", targets.len())
        };
        // the table leaves k + 1 blocks of the nest for target k, and every
        // block for the default
        for _ in 0..=count {
            self.put(&[BLOCK, EMPTY]);
        }
        self.text.depth += count + 1;
        self.narrow(index, u64::from(count));
        self.put(&[BR_TABLE]);
        let depths: Vec<u64> = (0..u64::from(count)).collect();
        depths.write(&mut self.text.code);
        self.number(u64::from(count));
        for &to in targets.iter().chain(once(&default)) {
            self.put(&[END]);
            self.text.depth -= 1;
            self.transfer(None, to);
        }
        Ok(())
    }

    fn emit_call(
        &mut self,
        record: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        if record.to_usize() >= self.records.len() {
            bail!(InvalidInput, "record {record} lies outside the program")
        }
        let function = 1 + self.imports.len().to_u64() + u64::from(record);
        self.invoke(arguments, results, |machine| {
            machine.at(CALL, function);
        });
        Ok(())
    }

    fn emit_call_indirect(
        &mut self,
        callee: Register,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let types = |registers: &[Register]| {
            registers.iter().map(|each| each.ty).collect()
        };
        let ty = self.signature((types(arguments), types(results)));
        let records = self.records.len().to_u64();
        self.invoke(arguments, results, |machine| {
            // a callee past the records reaches past the table, which traps
            machine.narrow(callee, records);
            machine.at(CALL_INDIRECT, ty.to_u64());
            machine.put(&[0]);
        });
        Ok(())
    }

    fn emit_host(
        &mut self,
        import: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        if import.to_usize() >= self.imports.len() {
            bail!(InvalidInput, "import {import} lies outside the program")
        }
        self.invoke(arguments, results, |machine| {
            machine.at(CALL, 1 + u64::from(import));
        });
        Ok(())
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        values.iter().for_each(|&value| self.get(value));
        self.put(&[RETURN]);
        Ok(())
    }

    fn emit_trap(&mut self) -> Result<()> {
        self.put(&[UNREACHABLE]);
        Ok(())
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        self.literal(value.ty(), crate::bits(value));
        self.set(to);
        Ok(())
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        self.get(from);
        self.set(to);
        Ok(())
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        self.get(then);
        self.get(otherwise);
        self.truth(condition);
        self.put(&[SELECT]);
        self.set(to);
        Ok(())
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let code = self::spelled(&UNARY, op, from.ty)?;
        self.get(from);
        self.put(&[code]);
        let answer = if op == Unary::Eqz { Type::I32 } else { from.ty };
        self.settle(answer, to);
        Ok(())
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let code = self::spelled(&BINARY, op, a.ty)?;
        self.get(a);
        self.get(b);
        self.put(&[code]);
        self.set(to);
        Ok(())
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let code = self::spelled(&COMPARE, op, a.ty)?;
        self.get(a);
        self.get(b);
        self.put(&[code]);
        self.settle(Type::I32, to);
        Ok(())
    }

    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let code = self::conversion(op, to.ty, from.ty)?;
        self.get(from);
        self.put(code);
        self.set(to);
        Ok(())
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let codes = self::access(to.ty, access.bytes)?;
        let offset = self.address(access);
        if access.atomic {
            self.put(&[ATOMIC, ATOMIC_LOAD + codes[3]]);
        } else {
            self.put(&[codes[usize::from(signed)]]);
        }
        self.memarg(access.bytes, offset);
        // an atomic load reads the integer of its width with zero bits above
        if access.atomic && to.ty.float() {
            let bits = self::integer(to.ty);
            self.put(self::conversion(Convert::Reinterpret, to.ty, bits)?);
        } else if access.atomic && signed && access.bytes != to.ty.bytes() {
            let extension = match access.bytes {
                Bytes::One => Unary::Extend8S,
                Bytes::Two => Unary::Extend16S,
                _ => Unary::Extend32S,
            };
            self.put(&[self::spelled(&UNARY, extension, to.ty)?]);
        }
        self.set(to);
        Ok(())
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let codes = self::access(from.ty, access.bytes)?;
        let offset = self.address(access);
        self.get(from);
        if access.atomic {
            if from.ty.float() {
                let bits = self::integer(from.ty);
                self.put(self::conversion(
                    Convert::Reinterpret,
                    bits,
                    from.ty,
                )?);
            }
            self.put(&[ATOMIC, ATOMIC_STORE + codes[3]]);
        } else {
            self.put(&[codes[2]]);
        }
        self.memarg(access.bytes, offset);
        Ok(())
    }

    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        let form = self::form(to.ty, access.bytes)?;
        let offset = self.address(access);
        self.get(value);
        let family = match op {
            Atomic::Add => 0,
            Atomic::Sub => 1,
            Atomic::And => 2,
            Atomic::Or => 3,
            Atomic::Xor => 4,
            Atomic::Swap => 5,
        };
        self.put(&[ATOMIC, ATOMIC_RMW + FORMS * family + form]);
        self.memarg(access.bytes, offset);
        self.set(to);
        Ok(())
    }

    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        let form = self::form(to.ty, access.bytes)?;
        let offset = self.address(access);
        self.get(expected);
        self.get(replacement);
        self.put(&[ATOMIC, ATOMIC_EXCHANGE + form]);
        self.memarg(access.bytes, offset);
        self.set(to);
        Ok(())
    }

    fn emit_fence(&mut self) -> Result<()> {
        self.put(&FENCE);
        Ok(())
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        self.global(GLOBAL_GET, global)?;
        self.set(to);
        Ok(())
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        self.get(from);
        self.global(GLOBAL_SET, global)
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        self.put(&MEMORY_SIZE);
        self.settle(self.pointer(), to);
        Ok(())
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        self.index(pages);
        self.put(&MEMORY_GROW);
        self.settle(self.pointer(), to);
        Ok(())
    }

    fn emit_memory_copy(
        &mut self,
        to: Register,
        from: Register,
        length: Register,
    ) -> Result<()> {
        [to, from, length]
            .into_iter()
            .for_each(|each| self.index(each));
        self.put(&MEMORY_COPY);
        Ok(())
    }

    fn emit_memory_fill(
        &mut self,
        to: Register,
        value: Register,
        length: Register,
    ) -> Result<()> {
        self.index(to);
        self.get(value);
        if value.ty == Type::I64 {
            self.put(&[WRAP]);
        }
        self.index(length);
        self.put(&MEMORY_FILL);
        Ok(())
    }

    fn emit_extension(
        &mut self,
        extension: &Extension,
        record: &Record,
    ) -> Result<()> {
        let operands = record.parameters.as_slice();
        if let Some((op, arity)) = self::lanewise(extension) {
            return self.lanes(op, arity, record);
        }
        match self::accelerated(extension) {
            Some(Spelled::Matrix(matrix::Name::DotI32)) => {
                self.dot(Type::I32, operands)
            }
            Some(Spelled::Matrix(matrix::Name::AxpyI32)) => {
                self.axpy(Type::I32, operands)
            }
            Some(Spelled::Tensor(tensor::Name::GemmI32)) => {
                self.gemm(Type::I32, operands)
            }
            Some(Spelled::Matrix(matrix::Name::SumI32)) => {
                self.sum(Type::I32, operands)
            }
            Some(Spelled::Matrix(matrix::Name::DotI64)) => {
                self.dot(Type::I64, operands)
            }
            Some(Spelled::Matrix(matrix::Name::AxpyI64)) => {
                self.axpy(Type::I64, operands)
            }
            Some(Spelled::Tensor(tensor::Name::GemmI64)) => {
                self.gemm(Type::I64, operands)
            }
            Some(Spelled::Matrix(matrix::Name::SumI64)) => {
                self.sum(Type::I64, operands)
            }
            Some(Spelled::Matrix(
                matrix::Name::DotF32Exact
                | matrix::Name::DotF32WithinMicro
                | matrix::Name::DotF32WithinMilli,
            )) => self.dot(Type::F32, operands),
            Some(Spelled::Matrix(matrix::Name::AxpyF32)) => {
                self.axpy(Type::F32, operands)
            }
            Some(Spelled::Tensor(
                tensor::Name::GemmF32Exact
                | tensor::Name::GemmF32WithinMicro
                | tensor::Name::GemmF32WithinMilli,
            )) => self.gemm(Type::F32, operands),
            Some(Spelled::Matrix(
                matrix::Name::SumF32Exact
                | matrix::Name::SumF32WithinMicro
                | matrix::Name::SumF32WithinMilli,
            )) => self.sum(Type::F32, operands),
            Some(Spelled::Matrix(
                matrix::Name::DotF64Exact
                | matrix::Name::DotF64WithinMicro
                | matrix::Name::DotF64WithinMilli,
            )) => self.dot(Type::F64, operands),
            Some(Spelled::Matrix(matrix::Name::AxpyF64)) => {
                self.axpy(Type::F64, operands)
            }
            Some(Spelled::Tensor(
                tensor::Name::GemmF64Exact
                | tensor::Name::GemmF64WithinMicro
                | tensor::Name::GemmF64WithinMilli,
            )) => self.gemm(Type::F64, operands),
            Some(Spelled::Matrix(
                matrix::Name::SumF64Exact
                | matrix::Name::SumF64WithinMicro
                | matrix::Name::SumF64WithinMilli,
            )) => self.sum(Type::F64, operands),
            Some(Spelled::Matrix(_) | Spelled::Tensor(_)) | None => {
                let Extension { namespace, name } = extension;
                bail!(
                    Unsupported,
                    "{namespace}.{name} lies outside this machine"
                )
            }
        }
    }
}

impl WasmMachine {
    /// Writes the record of a function of the vector set over the lanes of
    /// its vectors as the vector instruction `op` over the `arity` vectors of
    /// its parameters, each packed lane by lane, answering each lane of the
    /// vector `op` writes, and writes its body where the record takes vectors
    /// in another shape.
    fn lanes(&mut self, op: u8, arity: usize, record: &Record) -> Result<()> {
        let (p, results) = (&record.parameters, &record.results);
        let lanes = results.len();
        let shape = match (results.first(), lanes) {
            (Some(Type::I32), 16) => 0,
            (Some(Type::I32), 8) => 1,
            (Some(Type::I32), 4) => 2,
            (Some(Type::I64), 2) => 3,
            (Some(Type::F32), 4) => 4,
            (Some(Type::F64), 2) => 5,
            _ => usize::MAX,
        };
        let Some(&(splat, extract, replace)) = SHAPES.get(shape) else {
            return record.body.iter().try_for_each(|each| self.emit(each));
        };
        if p.len() != arity * lanes {
            return record.body.iter().try_for_each(|each| self.emit(each));
        }
        for vector in p.chunks(lanes) {
            self.get(vector[0]);
            self.vector(splat);
            for (k, &lane) in (1..).zip(&vector[1..]) {
                self.get(lane);
                self.vector(replace);
                self.put(&[k]);
            }
        }
        self.vector(op);
        let answer = self.local(V128);
        self.at(LOCAL_SET, answer);
        let answers: Vec<_> =
            results.iter().map(|&ty| self.register(ty)).collect();
        for (k, &to) in (0..).zip(&answers) {
            self.at(LOCAL_GET, answer);
            self.vector(extract);
            self.put(&[k]);
            self.set(to);
        }
        self.emit_return(&answers)
    }

    /// Writes the engine of the dot product of the slices of `operands` over
    /// `ty` elements, summing the products in order as the fallback body
    /// does.
    fn dot(&mut self, ty: Type, operands: &[Register]) -> Result<()> {
        let [a, a_count, b, b_count] = self::operands(operands)?;
        let to = self.register(ty);
        self.literal(ty, 0);
        self.set(to);
        let [x, y] = [a, b].map(|r| self.copy(r));
        let left = self.least(a_count, b_count);
        let size = self.constant(u64::from(ty.bytes().count()));
        self.turns(left, 1, &[(x, size), (y, size)], |machine| {
            machine.get(to);
            machine.at(LOCAL_GET, x);
            machine.element(ty, false)?;
            machine.at(LOCAL_GET, y);
            machine.element(ty, false)?;
            machine.put(&PRODUCTS[ordinal(ty)]);
            machine.set(to);
            Ok(())
        })?;
        self.emit_return(&[to])
    }

    /// Writes the engine of `axpy` over the scalar and the slices of
    /// `operands` of `ty` elements, in vectors of 128 bits where the turns
    /// of a vector read elements no turn writes before.
    fn axpy(&mut self, ty: Type, operands: &[Register]) -> Result<()> {
        let [alpha, x, x_count, y, y_count] = self::operands(operands)?;
        let [source, target] = [x, y].map(|r| self.copy(r));
        let left = self.least(x_count, y_count);
        let guard = |machine: &mut Self| machine.apart(&[(target, source)]);
        self.vectors(ty, left, &[source, target], guard, |machine| {
            let [mul, add] = LANE_PRODUCTS[ordinal(ty)];
            machine.at(LOCAL_GET, target);
            machine.at(LOCAL_GET, target);
            machine.whole(V128_LOAD);
            machine.at(LOCAL_GET, source);
            machine.whole(V128_LOAD);
            machine.get(alpha);
            machine.vector(SPLAT[ordinal(ty)]);
            machine.vector(mul);
            machine.vector(add);
            machine.whole(V128_STORE);
            Ok(())
        })?;
        let size = self.constant(u64::from(ty.bytes().count()));
        self.turns(left, 1, &[(source, size), (target, size)], |machine| {
            machine.at(LOCAL_GET, target);
            machine.at(LOCAL_GET, target);
            machine.element(ty, false)?;
            machine.at(LOCAL_GET, source);
            machine.element(ty, false)?;
            machine.get(alpha);
            machine.put(&PRODUCTS[ordinal(ty)]);
            machine.element(ty, true)
        })?;
        self.emit_return(&[])
    }

    /// Writes the engine of the product of two matrices of `element` values
    /// over the shape and the slices of `operands`: each cell sums its depth
    /// in order, the columns of a row in vectors of 128 bits where the span
    /// of `c` lies apart from the spans of `a` and `b`. The shape holds six
    /// words of the address type, and the engine traps where its cells, rows
    /// or columns reach past their slices.
    fn gemm(&mut self, element: Type, operands: &[Register]) -> Result<()> {
        let [shape, a, a_count, b, b_count, c, c_count] =
            self::operands(operands)?;
        let width = shape.ty.bytes();
        let mut fields = [shape; 6];
        for (offset, field) in
            (0..).step_by(width.count().into()).zip(&mut fields)
        {
            *field = self.register(shape.ty);
            let access = Access {
                address: shape,
                offset,
                bytes: width,
                atomic: false,
            };
            self.emit_load(*field, access, false)?;
        }
        let [rows, columns, depth, a_stride, b_stride, c_stride] = fields;
        let (cells, sums) =
            (self.register(Type::I32), self.register(Type::I32));
        self.emit_unary(Unary::Eqz, cells, rows)?;
        self.emit_unary(Unary::Eqz, sums, columns)?;
        self.emit_binary(Binary::Or, cells, cells, sums)?;
        self.emit_unary(Unary::Eqz, sums, depth)?;
        self.emit_binary(Binary::Or, sums, sums, cells)?;
        self.reach(cells, [rows, c_stride, columns, c_count])?;
        self.reach(sums, [rows, a_stride, depth, a_count])?;
        self.reach(sums, [depth, b_stride, columns, b_count])?;
        let kind = ordinal(element);
        let size = self.constant(u64::from(element.bytes().count()));
        let operands = [a, b, c, rows, columns, depth];
        let [row, column, out, rows, columns, depth] =
            operands.map(|r| self.copy(r));
        let [line_a, line_b, line_c] =
            [a_stride, b_stride, c_stride].map(|r| {
                self.index(r);
                self.at(LOCAL_GET, size);
                self.arith(MUL);
                self.fresh()
            });
        // the vectors keep the answers of the fallback body where c lies
        // apart from a and b
        let end_c = self.end(out, [rows, line_c], [columns, size]);
        let end_a = self.end(row, [rows, line_a], [depth, size]);
        let end_b = self.end(column, [depth, line_b], [columns, size]);
        self.disjoint([out, end_c], [row, end_a]);
        self.disjoint([out, end_c], [column, end_b]);
        self.put(&[I32_AND]);
        let apart = self.local(VALUES[0]);
        self.at(LOCAL_SET, apart);
        let (vector, sum) = (self.local(V128), self.local(VALUES[kind]));
        let [mul, add] = PRODUCTS[kind];
        let [lane_mul, lane_add] = LANE_PRODUCTS[kind];
        let lines = [(row, line_a), (out, line_c)];
        self.turns(rows, 1, &lines, |machine| {
            let [top, cell, left] =
                [column, out, columns].map(|l| machine.keep(l));
            let guard = |machine: &mut Self| machine.at(LOCAL_GET, apart);
            machine.vectors(element, left, &[top, cell], guard, |machine| {
                let [across, down, turns] =
                    [row, top, depth].map(|l| machine.keep(l));
                machine.literal(element, 0);
                machine.vector(SPLAT[kind]);
                machine.at(LOCAL_SET, vector);
                let cursors = [(across, size), (down, line_b)];
                machine.turns(turns, 1, &cursors, |machine| {
                    machine.at(LOCAL_GET, vector);
                    machine.at(LOCAL_GET, across);
                    machine.element(element, false)?;
                    machine.vector(SPLAT[kind]);
                    machine.at(LOCAL_GET, down);
                    machine.whole(V128_LOAD);
                    machine.vector(lane_mul);
                    machine.vector(lane_add);
                    machine.at(LOCAL_SET, vector);
                    Ok(())
                })?;
                machine.at(LOCAL_GET, cell);
                machine.at(LOCAL_GET, vector);
                machine.whole(V128_STORE);
                Ok(())
            })?;
            machine.turns(left, 1, &[(top, size), (cell, size)], |machine| {
                let [across, down, turns] =
                    [row, top, depth].map(|l| machine.keep(l));
                machine.literal(element, 0);
                machine.at(LOCAL_SET, sum);
                let cursors = [(across, size), (down, line_b)];
                machine.turns(turns, 1, &cursors, |machine| {
                    machine.at(LOCAL_GET, sum);
                    machine.at(LOCAL_GET, across);
                    machine.element(element, false)?;
                    machine.at(LOCAL_GET, down);
                    machine.element(element, false)?;
                    machine.put(&[mul, add]);
                    machine.at(LOCAL_SET, sum);
                    Ok(())
                })?;
                machine.at(LOCAL_GET, cell);
                machine.at(LOCAL_GET, sum);
                machine.element(element, true)
            })
        })?;
        self.emit_return(&[])
    }

    /// Writes the engine of the sum of the slice of `operands` over `ty`
    /// elements, summing the elements in order as the fallback body does.
    fn sum(&mut self, ty: Type, operands: &[Register]) -> Result<()> {
        let [a, count] = self::operands(operands)?;
        let to = self.register(ty);
        self.literal(ty, 0);
        self.set(to);
        let [x, left] = [a, count].map(|r| self.copy(r));
        let size = self.constant(u64::from(ty.bytes().count()));
        self.turns(left, 1, &[(x, size)], |machine| {
            let [_, add] = PRODUCTS[ordinal(ty)];
            machine.get(to);
            machine.at(LOCAL_GET, x);
            machine.element(ty, false)?;
            machine.put(&[add]);
            machine.set(to);
            Ok(())
        })?;
        self.emit_return(&[to])
    }

    /// Answers a fresh local of the address type holding the lesser of the
    /// counts `a` and `b`.
    fn least(&mut self, a: Register, b: Register) -> u64 {
        self.index(a);
        self.index(b);
        self.index(a);
        self.index(b);
        self.arith(LT_U);
        self.put(&[SELECT]);
        self.fresh()
    }

    /// Writes a trap where `lines` lines of `width` elements, the start of
    /// each `stride` elements past the one before, reach past `count`
    /// elements, and `empty` holds zero, at 64 bits.
    fn reach(
        &mut self,
        empty: Register,
        [lines, stride, width, count]: [Register; 4],
    ) -> Result<()> {
        let [lines, stride, width, count] =
            [lines, stride, width, count].map(|each| self.widened(each));
        let (last, one) = (self.register(Type::I64), self.register(Type::I64));
        self.emit_const(one, Value::I64(1))?;
        self.emit_binary(Binary::Sub, last, lines?, one)?;
        self.emit_binary(Binary::Mul, last, last, stride?)?;
        self.emit_binary(Binary::Add, last, last, width?)?;
        self.emit_binary(Binary::Sub, last, last, one)?;
        let past = self.register(Type::I32);
        self.emit_compare(Compare::GeU, past, last, count?)?;
        self.get(past);
        self.get(empty);
        self.put(&[I32_EQZ, I32_AND, IF, EMPTY, UNREACHABLE, END]);
        Ok(())
    }

    /// Writes `register` into a fresh 64-bit register, widened with zero
    /// bits, and answers the register.
    fn widened(&mut self, register: Register) -> Result<Register> {
        let to = self.register(Type::I64);
        match register.ty {
            Type::I64 => self.emit_move(to, register)?,
            _ => self.emit_convert(Convert::ExtendU, to, register)?,
        }
        Ok(to)
    }

    /// Writes `bytes` into the code of the open record.
    pub(crate) fn put(&mut self, bytes: &[u8]) {
        self.text.code.extend_from_slice(bytes);
    }

    /// Writes `value` as an unsigned number.
    fn number(&mut self, value: u64) {
        value.write(&mut self.text.code);
    }

    /// Writes `value` as a signed number.
    fn signed(&mut self, value: i64) {
        let mut rest = value;
        loop {
            let low = rest.to_le_bytes()[0] & 0x7f;
            rest >>= 7;
            let sign = low & 0x40 != 0;
            let done = (rest == 0 && !sign) || (rest == -1 && sign);
            self.put(&[if done { low } else { low | 0x80 }]);
            if done {
                return;
            }
        }
    }

    /// Writes the constant of `ty` the low bits of `bits` hold.
    pub(crate) fn literal(&mut self, ty: Type, bits: u64) {
        self.put(&[CONSTS[ordinal(ty)]]);
        match ty {
            Type::I32 => self.signed(i64::from(bits.low_half().cast_signed())),
            Type::I64 => self.signed(bits.cast_signed()),
            Type::F32 => self.put(&bits.low_half().to_le_bytes()),
            Type::F64 => self.put(&bits.to_le_bytes()),
        }
    }

    /// Answers the local of `register`, a fresh local where the record names
    /// the register first.
    fn slot(&mut self, register: Register) -> u64 {
        let ty = VALUES[ordinal(register.ty)];
        let Text { locals, slots, .. } = &mut self.text;
        *slots.entry((register.index, ty)).or_insert_with(|| {
            locals.push(ty);
            (locals.len() - 1).to_u64()
        })
    }

    /// Answers a fresh local of the value type `ty`.
    fn local(&mut self, ty: u8) -> u64 {
        self.text.locals.push(ty);
        (self.text.locals.len() - 1).to_u64()
    }

    /// Writes `op` over the index `index`.
    fn at(&mut self, op: u8, index: u64) {
        self.put(&[op]);
        self.number(index);
    }

    /// Reads `register` onto the stack.
    fn get(&mut self, register: Register) {
        let local = self.slot(register);
        self.at(LOCAL_GET, local);
    }

    /// Writes the top of the stack into `register`.
    fn set(&mut self, register: Register) {
        let local = self.slot(register);
        self.at(LOCAL_SET, local);
    }

    /// Reads `register` onto the stack as a 32-bit truth.
    fn truth(&mut self, register: Register) {
        self.get(register);
        if register.ty == Type::I64 {
            self.put(&[I64_EQZ, I32_EQZ]);
        }
    }

    /// Writes the answer of `ty` on the stack into `to`, wrapping it or
    /// extending its sign between the integer widths.
    fn settle(&mut self, ty: Type, to: Register) {
        match (ty, to.ty) {
            (Type::I32, Type::I64) => self.put(&[EXTEND_S]),
            (Type::I64, Type::I32) => self.put(&[WRAP]),
            _ => {}
        }
        self.set(to);
    }

    /// Answers the type of an address of linear memory.
    const fn pointer(&self) -> Type {
        if self.wide { Type::I64 } else { Type::I32 }
    }

    /// Writes the operation `op` on two addresses.
    fn arith(&mut self, op: [u8; 2]) {
        self.put(&[op[usize::from(self.wide)]]);
    }

    /// Reads `register` onto the stack as an address of linear memory.
    fn index(&mut self, register: Register) {
        match (self.wide, register.ty) {
            (true, Type::I32) => {
                self.get(register);
                self.put(&[EXTEND_U]);
            }
            (false, Type::I64) => self.narrow(register, u64::from(u32::MAX)),
            _ => self.get(register),
        }
    }

    /// Reads `register` onto the stack as a 32-bit value, a 64-bit value
    /// holding at most `bound`.
    fn narrow(&mut self, register: Register, bound: u64) {
        self.get(register);
        if register.ty == Type::I64 {
            self.literal(Type::I64, bound);
            self.get(register);
            self.literal(Type::I64, bound);
            self.put(&[LT_U[1], SELECT, WRAP]);
        }
    }

    /// Answers a fresh local of the address type holding `register` as an
    /// address.
    fn copy(&mut self, register: Register) -> u64 {
        self.index(register);
        self.fresh()
    }

    /// Answers a fresh local of the address type holding the local `local`.
    fn keep(&mut self, local: u64) -> u64 {
        self.at(LOCAL_GET, local);
        self.fresh()
    }

    /// Answers a fresh local of the address type holding `value`.
    fn constant(&mut self, value: u64) -> u64 {
        self.literal(self.pointer(), value);
        self.fresh()
    }

    /// Answers a fresh local of the address type holding the top of the
    /// stack.
    fn fresh(&mut self) -> u64 {
        let local = self.local(VALUES[ordinal(self.pointer())]);
        self.at(LOCAL_SET, local);
        local
    }

    /// Reads the address of `access` onto the stack and answers the offset
    /// of its memory argument; a 32-bit memory traps where the offset passes
    /// `u32::MAX`, since the sum passes every byte it spans.
    fn address(&mut self, access: Access) -> u64 {
        self.index(access.address);
        if self.wide || access.offset <= u64::from(u32::MAX) {
            return access.offset;
        }
        self.put(&[UNREACHABLE]);
        0
    }

    /// Writes the memory argument of an access of `bytes` at `offset`,
    /// aligned to its bytes.
    fn memarg(&mut self, bytes: Bytes, offset: u64) {
        self.number(u64::from(bytes.count().trailing_zeros()));
        self.number(offset);
    }

    /// Writes the load, or the store where `store` holds, of one element of
    /// `ty` at the address on the stack.
    fn element(&mut self, ty: Type, store: bool) -> Result<()> {
        let codes = self::access(ty, ty.bytes())?;
        self.put(&[codes[if store { 2 } else { 0 }]]);
        self.memarg(ty.bytes(), 0);
        Ok(())
    }

    /// Writes the vector instruction `op`.
    fn vector(&mut self, op: u8) {
        self.put(&[LANES]);
        self.number(u64::from(op));
    }

    /// Writes the load or the store `op` of one vector at the address on the
    /// stack, aligned to one byte.
    fn whole(&mut self, op: u8) {
        self.vector(op);
        self.memarg(Bytes::One, 0);
    }

    /// Writes `op` over the global `global`.
    fn global(&mut self, op: u8, global: u32) -> Result<()> {
        if global.to_usize() >= self.globals.len() {
            bail!(InvalidData, "global {global} lies past the globals")
        }
        self.at(op, u64::from(global));
        Ok(())
    }

    /// Reads `arguments` onto the stack, writes `call` and writes the answers
    /// into `results`.
    fn invoke(
        &mut self,
        arguments: &[Register],
        results: &[Register],
        call: impl FnOnce(&mut Self),
    ) {
        arguments.iter().for_each(|&each| self.get(each));
        call(self);
        results.iter().rev().for_each(|&each| self.set(each));
    }

    /// Writes the branch `op` and its depth, which leaves for `label`, or for
    /// the dispatch loop where `label` holds `None`; the close of the record
    /// writes the depth.
    fn branch(&mut self, op: u8, label: Option<Label>) {
        self.put(&[op]);
        let Text {
            code,
            segment,
            depth,
            waiting,
            ..
        } = &mut self.text;
        waiting.push((code.len(), *segment, *depth, label));
        code.extend_from_slice(&PADDED);
    }

    /// Writes a transfer to `to`, taken where `condition` holds a value other
    /// than zero, and always where it holds `None`.
    fn transfer(&mut self, condition: Option<Register>, to: Label) {
        if let Some(condition) = condition {
            self.truth(condition);
        }
        let Some(&segment) = self.text.landings.get(&to.0) else {
            let op = if condition.is_some() { BR_IF } else { BR };
            return self.branch(op, Some(to));
        };
        // an earlier label: the dispatch loop enters its segment
        if condition.is_some() {
            self.put(&[IF, EMPTY]);
            self.text.depth += 1;
        }
        self.literal(Type::I32, u64::from(segment));
        self.at(LOCAL_SET, self.text.parameters.to_u64());
        self.branch(BR, None);
        if condition.is_some() {
            self.put(&[END]);
            self.text.depth -= 1;
        }
    }

    /// Writes a loop that runs `body` while `left` holds at least `width`,
    /// and after each turn adds each step to its cursor and takes `width`
    /// from `left`.
    fn turns(
        &mut self,
        left: u64,
        width: u64,
        cursors: &[(u64, u64)],
        body: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        let ty = self.pointer();
        self.put(&[BLOCK, EMPTY, LOOP, EMPTY]);
        self.at(LOCAL_GET, left);
        self.literal(ty, width);
        self.arith(LT_U);
        self.put(&[BR_IF, 1]);
        body(self)?;
        for &(cursor, step) in cursors {
            self.at(LOCAL_GET, cursor);
            self.at(LOCAL_GET, step);
            self.arith(ADD);
            self.at(LOCAL_SET, cursor);
        }
        self.at(LOCAL_GET, left);
        self.literal(ty, width);
        self.arith(SUB);
        self.at(LOCAL_SET, left);
        self.put(&[BR, 0, END, END]);
        Ok(())
    }

    /// Writes turns of one vector of `element` each, which advance every
    /// cursor by one vector, while one vector of `left` elements remains and
    /// `guard` leaves a value other than zero on the stack.
    fn vectors(
        &mut self,
        element: Type,
        left: u64,
        cursors: &[u64],
        guard: impl FnOnce(&mut Self),
        body: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        guard(self);
        self.put(&[IF, EMPTY]);
        let step = self.constant(VECTOR);
        let cursors: Vec<_> =
            cursors.iter().map(|&each| (each, step)).collect();
        let lanes = VECTOR / u64::from(element.bytes().count());
        self.turns(left, lanes, &cursors, body)?;
        self.put(&[END]);
        Ok(())
    }

    /// Leaves `1` on the stack where each write of a vector turn stays apart
    /// from every later read of the same turn, and `0` elsewhere: each pair
    /// holds the cursor a turn writes and a cursor it reads, and a write at
    /// 1 to 15 bytes above a read reaches the read of a later element.
    fn apart(&mut self, pairs: &[(u64, u64)]) {
        let ty = self.pointer();
        self.literal(Type::I32, 1);
        for &(written, read) in pairs {
            self.at(LOCAL_GET, written);
            self.at(LOCAL_GET, read);
            self.arith(SUB);
            self.literal(ty, 1);
            self.arith(SUB);
            self.literal(ty, VECTOR - 1);
            self.arith(LT_U);
            self.put(&[I32_EQZ, I32_AND]);
        }
    }

    /// Answers a fresh local holding the end of a matrix from `start`: its
    /// `lines` lines of `line` bytes each, the last spanning `width` elements
    /// of `size` bytes.
    fn end(
        &mut self,
        start: u64,
        [lines, line]: [u64; 2],
        [width, size]: [u64; 2],
    ) -> u64 {
        let ty = self.pointer();
        self.at(LOCAL_GET, start);
        self.at(LOCAL_GET, lines);
        self.literal(ty, 1);
        self.arith(SUB);
        self.at(LOCAL_GET, line);
        self.arith(MUL);
        self.arith(ADD);
        self.at(LOCAL_GET, width);
        self.at(LOCAL_GET, size);
        self.arith(MUL);
        self.arith(ADD);
        self.fresh()
    }

    /// Leaves `1` on the stack where the span from `a` to `a_end` lies apart
    /// from the span from `b` to `b_end`, and `0` elsewhere.
    fn disjoint(&mut self, [a, a_end]: [u64; 2], [b, b_end]: [u64; 2]) {
        self.at(LOCAL_GET, a_end);
        self.at(LOCAL_GET, b);
        self.arith(LE_U);
        self.at(LOCAL_GET, b_end);
        self.at(LOCAL_GET, a);
        self.arith(LE_U);
        self.put(&[I32_OR]);
    }
}

impl Text {
    /// Writes the depth of every branch and answers the body of the
    /// function: the locals past the parameters in runs of one type, the
    /// blocks of the segments inside the dispatch loop where a transfer
    /// reaches an earlier label, and the code.
    pub(crate) fn finish(mut self, record: u32) -> Result<Vec<u8>> {
        let looped = self.waiting.iter().any(|&(.., label)| label.is_none());
        for &(at, from, depth, label) in &self.waiting {
            let up = match label {
                None => self.segment - from,
                Some(label) => {
                    let Some(&to) = self.landings.get(&label.0) else {
                        bail!(
                            InvalidData,
                            "{label:?} lies outside record {record}"
                        )
                    };
                    to - from - 1
                }
            };
            let mut rest = up + depth;
            for cell in &mut self.code[at..at + PADDED.len()] {
                *cell |= rest.to_le_bytes()[0] & 0x7f;
                rest >>= 7;
            }
        }
        let mut body = Vec::new();
        let mut runs: Vec<(u64, u8)> = Vec::new();
        for &ty in &self.locals[self.parameters..] {
            match runs.last_mut() {
                Some((count, last)) if *last == ty => *count += 1,
                _ => runs.push((1, ty)),
            }
        }
        runs.len().to_u64().write(&mut body);
        for (count, ty) in runs {
            count.write(&mut body);
            body.push(ty);
        }
        if looped {
            body.extend([LOOP, EMPTY]);
        }
        let blocks = self.segment.to_usize() + usize::from(looped);
        body.extend([BLOCK, EMPTY].repeat(blocks));
        if looped {
            // the dispatch leaves k blocks for segment k
            body.push(LOCAL_GET);
            self.parameters.to_u64().write(&mut body);
            body.push(BR_TABLE);
            let depths: Vec<u64> = (0..u64::from(self.segment)).collect();
            depths.write(&mut body);
            u64::from(self.segment).write(&mut body);
            body.push(END);
        }
        body.append(&mut self.code);
        if looped {
            body.extend([END, UNREACHABLE]);
        }
        body.push(END);
        Ok(body)
    }
}

/// Answers the instruction of 128 bits of the function of the vector set
/// `extension` names, where it applies one operation to each lane, and the
/// count of vectors it takes.
pub(crate) fn lanewise(extension: &Extension) -> Option<(u8, usize)> {
    use vector::Name::*;
    let Extension { namespace, name } = extension;
    if namespace != vector::consts::NAMESPACE {
        return None;
    }
    Some(match name.parse().ok()? {
        I8x16Abs => (0x60, 1),
        F32x4Ceil => (0x67, 1),
        F32x4Floor => (0x68, 1),
        F32x4Trunc => (0x69, 1),
        F32x4Nearest => (0x6a, 1),
        I8x16Add => (0x6e, 2),
        I8x16Sub => (0x71, 2),
        F64x2Ceil => (0x74, 1),
        F64x2Floor => (0x75, 1),
        I8x16MinS => (0x76, 2),
        I8x16MinU => (0x77, 2),
        I8x16MaxS => (0x78, 2),
        I8x16MaxU => (0x79, 2),
        F64x2Trunc => (0x7a, 1),
        I16x8Abs => (0x80, 1),
        I16x8Add => (0x8e, 2),
        I16x8Sub => (0x91, 2),
        F64x2Nearest => (0x94, 1),
        I16x8Mul => (0x95, 2),
        I16x8MinS => (0x96, 2),
        I16x8MinU => (0x97, 2),
        I16x8MaxS => (0x98, 2),
        I16x8MaxU => (0x99, 2),
        I32x4Abs => (0xa0, 1),
        I32x4Add => (0xae, 2),
        I32x4Sub => (0xb1, 2),
        I32x4Mul => (0xb5, 2),
        I32x4MinS => (0xb6, 2),
        I32x4MinU => (0xb7, 2),
        I32x4MaxS => (0xb8, 2),
        I32x4MaxU => (0xb9, 2),
        I64x2Abs => (0xc0, 1),
        I64x2Add => (0xce, 2),
        I64x2Sub => (0xd1, 2),
        I64x2Mul => (0xd5, 2),
        F32x4Abs => (0xe0, 1),
        F32x4Neg => (0xe1, 1),
        F32x4Sqrt => (0xe3, 1),
        F32x4Add => (0xe4, 2),
        F32x4Sub => (0xe5, 2),
        F32x4Mul => (0xe6, 2),
        F32x4Div => (0xe7, 2),
        F32x4Min => (0xe8, 2),
        F32x4Max => (0xe9, 2),
        F64x2Abs => (0xec, 1),
        F64x2Neg => (0xed, 1),
        F64x2Sqrt => (0xef, 1),
        F64x2Add => (0xf0, 2),
        F64x2Sub => (0xf1, 2),
        F64x2Mul => (0xf2, 2),
        F64x2Div => (0xf3, 2),
        F64x2Min => (0xf4, 2),
        F64x2Max => (0xf5, 2),
        _ => return None,
    })
}

/// Answers the function of the matrix set `extension` names.
/// One function of the extension sets this machine spells.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Spelled {
    /// A function of the matrix set.
    Matrix(matrix::Name),
    /// A product of two matrices of a wide element type of the tensor set.
    Tensor(tensor::Name),
}

pub(crate) fn accelerated(extension: &Extension) -> Option<Spelled> {
    let Extension { namespace, name } = extension;
    match namespace.as_str() {
        matrix::consts::NAMESPACE => name.parse().ok().map(Spelled::Matrix),
        tensor::consts::NAMESPACE => match name.parse().ok()? {
            name @ (tensor::Name::GemmI32
            | tensor::Name::GemmI64
            | tensor::Name::GemmF32Exact
            | tensor::Name::GemmF32WithinMicro
            | tensor::Name::GemmF32WithinMilli
            | tensor::Name::GemmF64Exact
            | tensor::Name::GemmF64WithinMicro
            | tensor::Name::GemmF64WithinMilli) => Some(Spelled::Tensor(name)),
            _ => None,
        },
        _ => None,
    }
}

/// Answers the registers of `operands`, or stops a record whose parameters
/// differ in count from those of its extension function.
fn operands<const N: usize>(operands: &[Register]) -> Result<[Register; N]> {
    match <[Register; N]>::try_from(operands) {
        Ok(operands) => Ok(operands),
        Err(_) => {
            bail!(InvalidInput, "an extension record takes {N} parameters")
        }
    }
}

/// Answers the opcodes of `ACCESSES` of `bytes` into a register of `ty`, or
/// stops where the bytes lie outside the type.
fn access(ty: Type, bytes: Bytes) -> Result<[u8; 4]> {
    let row = ACCESSES.iter().find(|row| (row.0, row.1) == (ty, bytes));
    let Some(&(.., codes)) = row else {
        bail!(InvalidData, "{} bytes lie outside {ty:?}", bytes.count())
    };
    Ok(codes)
}

/// Answers the opcode of the conversion `op` from `from` to `to`, or stops
/// where the conversion lies outside the two types.
fn conversion(op: Convert, to: Type, from: Type) -> Result<&'static [u8]> {
    let row = CONVERSIONS
        .iter()
        .find(|row| (row.0, row.1, row.2) == (op, to, from));
    let Some(&(.., code)) = row else {
        bail!(InvalidData, "{op:?} lies outside {from:?} to {to:?}")
    };
    Ok(code)
}

/// Answers the form of an atomic access of `bytes` into a register of `ty`,
/// or stops where the atomic families leave out the type.
fn form(ty: Type, bytes: Bytes) -> Result<u8> {
    if ty.float() {
        bail!(InvalidData, "atomic operations lie outside {ty:?}")
    }
    Ok(self::access(ty, bytes)?[3])
}

/// Answers the integer type of the width of `ty`.
const fn integer(ty: Type) -> Type {
    match ty {
        Type::F32 => Type::I32,
        Type::F64 => Type::I64,
        other => other,
    }
}

/// Answers the opcode of `op` over values of `ty` in `table`.
fn opcode<T: PartialEq>(
    table: &[&[(&[T], u8)]; 4],
    op: T,
    ty: Type,
) -> Option<u8> {
    table[ordinal(ty)].iter().find_map(|&(ops, first)| {
        let at = ops.iter().position(|each| *each == op)?;
        first.checked_add(u8::try_from(at).ok()?)
    })
}

/// Answers the opcode of `op` over values of `ty` in `table`, or stops where
/// `op` lies outside `ty`.
fn spelled<T: Copy + Debug + PartialEq>(
    table: &[&[(&[T], u8)]; 4],
    op: T,
    ty: Type,
) -> Result<u8> {
    let Some(code) = self::opcode(table, op, ty) else {
        bail!(InvalidData, "{op:?} lies outside {ty:?}")
    };
    Ok(code)
}
