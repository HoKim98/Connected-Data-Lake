//! Watching a stepped guest without changing what it does.
//!
//! An [`Observer`] is told every step a run retires, every record it enters
//! and leaves, and every guest byte it reads or writes. [`Observed`] is the
//! environment that tells it: it lends the environment it wraps unchanged
//! and reports on the way through, so a run under observation answers exactly
//! what the same run answers without it. A profile of dynamic steps and the
//! captures a lifted region is admitted against are both read this way.

use crate::{
    Result,
    capability::Capabilities,
    environment::{Calling, Environment, Ranged, Vectors},
};

/// What a run under observation reports.
pub trait Observer {
    /// One retired step: its record and its index in that record's body.
    fn retired(&mut self, record: u32, index: u32);

    /// The entry into one record, with its arguments in place in
    /// `environment`.
    fn entered(&mut self, record: u32, environment: &mut dyn Environment);

    /// The return out of the innermost entered record, with its answers in
    /// place in `environment`.
    fn returned(&mut self, environment: &mut dyn Environment);

    /// The bytes one read found at `at`.
    fn read(&mut self, at: u64, bytes: &[u8]);

    /// One range a write is about to fill.
    fn written(&mut self, at: u64, len: usize);

    /// One host call and the answers it gave.
    fn hosted(&mut self, ordinal: u32, arguments: &[u64], answers: &[u64]);
}

/// The environment `inner`, reporting to `observer`.
pub struct Observed<'a, E, O: ?Sized> {
    /// The environment every question is answered by.
    pub inner: &'a mut E,
    /// Where every observation goes.
    pub observer: &'a mut O,
}

impl<E: Environment, O: Observer + ?Sized> Environment for Observed<'_, E, O> {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.inner.linear()
    }

    #[inline]
    fn read_at(&mut self, ranged: Ranged) -> Option<&[u8]> {
        let bytes = self.inner.read_at(ranged)?;
        self.observer.read(ranged.at, bytes);
        Some(bytes)
    }

    #[inline]
    fn write_at(&mut self, ranged: Ranged) -> Option<&mut [u8]> {
        self.observer.written(ranged.at, ranged.len);
        self.inner.write_at(ranged)
    }

    #[inline]
    fn packet(
        &mut self,
        lookup: crate::packet::Lookup,
    ) -> Option<crate::packet::Context<'_>> {
        self.inner.packet(lookup)
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        self.inner.registers()
    }

    #[inline]
    fn floats(&mut self) -> Option<&mut [u64]> {
        self.inner.floats()
    }

    #[inline]
    fn vectors(&mut self) -> Option<Vectors<'_>> {
        self.inner.vectors()
    }

    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        self.inner.enter(record)
    }

    #[inline]
    fn offload(&mut self, record: u32, source_pc: u32) -> Result<bool> {
        self.inner.offload(record, source_pc)
    }

    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            answers,
            arguments,
            ordinal,
        } = calling;
        let written = self.inner.call(Calling {
            answers: &mut *answers,
            arguments,
            ordinal,
        })?;
        let answered = answers.get(..written).unwrap_or(&[]);
        self.observer.hosted(ordinal, arguments, answered);
        Ok(written)
    }

    #[inline]
    fn runtime_work(
        &mut self,
        opcode: ::polyasm_format::executable::Opcode,
        operand: u64,
    ) -> Result<u64> {
        let answer = self.inner.runtime_work(opcode, operand)?;
        self.observer.hosted(u32::MAX, &[operand], &[answer]);
        Ok(answer)
    }

    #[inline]
    fn retired(&mut self, record: u32, index: u32) {
        self.observer.retired(record, index);
    }

    #[inline]
    fn entered(&mut self, record: u32) {
        self.observer.entered(record, &mut *self.inner);
    }

    #[inline]
    fn returned(&mut self) {
        self.observer.returned(&mut *self.inner);
    }
}
