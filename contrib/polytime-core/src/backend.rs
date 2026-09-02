//! What a compilation asks of an execution environment.
//!
//! A [`Backend`] takes PolyASM bytecode and nothing else -- whatever produced
//! it, a [`crate::frontend::Frontend`] already did -- and abstracts the
//! environment that will run it: ahead-of-time, just-in-time, an interpreter,
//! a virtual machine. It is **hardware-neutral**, and so is every crate that
//! implements it: a backend walks PolyASM and directs the lowering, one
//! [`crate::machine::Machine`] call per step, and never spells an
//! instruction. An interpreting backend directs nothing and steps instead,
//! and takes a [`crate::environment::Environment`] rather than a machine to
//! say so.
//!
//! A backend is handed machines and not a machine. One image is meant to
//! reach every device that is present, and the unit of that choice is a
//! record, so [`Backend::place`] walks a program asking a
//! [`crate::placement::Placement`] where each body goes.

use crate::capability::Capabilities;
use crate::machine::Machine;
use ::polyasm_format::ir::Program;
use ::wasm_direct_core::error::bail;

use crate::placement::{Placed, Placement};
use crate::plugin::Plugin;
use ::alloc::boxed::Box;

use crate::Result;

/// The moment a backend is asked to make a body runnable.
///
/// This is the whole of the difference between the strategies. An eager
/// backend answers `Loaded` by opening every record and `Entered` by opening
/// none, because nothing was left to open; a lazy one answers `Loaded` with
/// nothing and `Entered` with the one record that was reached.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Reach {
    /// The program was loaded and nothing has been entered yet.
    Loaded,
    /// This record was entered and the machine has no body for it.
    Entered(u32),
}

/// Exactly what one program asks of a machine under one backend's policy.
///
/// A machine may have no heap, so it has to be built large enough before the
/// first record is opened. Neither side can answer that alone: only the
/// backend knows how many records and directives survive its own decisions,
/// and only the machine knows what a directive costs it. This is the half the
/// backend knows, and it is exact rather than an upper bound, so a caller may
/// assert on it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Extent {
    /// How many records would be opened.
    pub records: u32,
    /// How many directives would be issued across all of them.
    pub directives: u32,
    /// The most directives any one record would take.
    pub widest: u32,
}

/// An execution environment PolyASM can be reached through.
pub trait Backend<const REGISTERS: usize> {
    /// Names how this backend reaches a body -- not what it reaches it on.
    ///
    /// A backend is hardware-neutral, so it has no target to name.
    fn name(&self) -> &str;

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// A guard adds directives and a capability removes them, so the plugin
    /// and the machine's answers are both needed for this to be exact.
    ///
    /// The plugin is named over the IR a frontend produced rather than over
    /// any concrete representation, and it is taken by a type parameter so
    /// the boundary costs no vtable. This method is handed bytes and no IR,
    /// so nothing here pins `P`; a caller of this half names it. Whatever the
    /// plugin stage rewrote, it rewrote before this was called: what reaches
    /// here is already the transformed program.
    fn extent<P, G>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized;

    /// Makes whatever `reach` names runnable, and answers how many records
    /// were opened.
    fn reach<P, G, M>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized;

    /// Answers exactly what [`Self::reach_ir`] would ask of a machine.
    ///
    /// The same question as [`Self::extent`] asked of a program that is an
    /// [`Program`] rather than bytes, which is what a frontend that never
    /// encoded one hands over.
    #[inline]
    fn extent_ir<P, G>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        let Some(encoded) = program.encoded() else {
            bail!(
                Unsupported,
                "this backend reads encoded PolyASM, and was handed an IR \
                 that has no bytes"
            )
        };
        self.extent::<P, G>(encoded, reach, plugin, capabilities)
    }

    /// Makes whatever `reach` names runnable, from the IR rather than bytes.
    ///
    /// This is the method that makes the pipeline what it claims to be. A
    /// frontend answers `impl Program`; a backend walks that and nothing
    /// else; and whether the program was ever a `.poly` file is the
    /// implementor's business. The default is the whole reason
    /// [`Program::encoded`] exists: a program that still is bytes is handed
    /// to [`Self::reach`] unchanged, so a backend that has not been rewritten
    /// against the trait still serves every IR that came from a file. One
    /// that was built from an AST and never encoded is refused here rather
    /// than being silently mis-walked.
    #[inline]
    fn reach_ir<P, G, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        let Some(encoded) = program.encoded() else {
            bail!(
                Unsupported,
                "this backend reads encoded PolyASM, and was handed an IR \
                 that has no bytes"
            )
        };
        self.reach::<P, G, M>(encoded, reach, plugin, machine)
    }

    /// Makes one program runnable across several machines at once.
    ///
    /// The record is the unit of placement, not the program: `placement` is
    /// asked once per record, with what that record demands and what each
    /// machine offers, and the record is directed into whichever machine came
    /// back. `placed` is written with the answer for every record, indexed by
    /// ordinal, so the caller learns where each body went and can serve the
    /// seam between two of them.
    ///
    /// A record answered [`Placed::Interpreted`] is directed into no machine
    /// at all. That is not a refusal: an interpreter needs no machine, so it
    /// is where a record goes when nothing present can spell it, and it is
    /// what makes a placement total.
    ///
    /// `machines` is a slice of one type rather than of trait objects, and
    /// `M` is `?Sized`, so a caller holding one kind of machine is walked
    /// with no vtable at all and a caller holding several spells the slice
    /// `&mut [&mut dyn Machine<REGISTERS>]` itself. Storing several
    /// implementations together is the caller's choice, not this signature's.
    ///
    /// The default refuses. Spreading one program over several machines is a
    /// property of the walk -- what a call becomes depends on where the callee
    /// went -- so a backend that has not been written for it says so rather
    /// than quietly placing everything on the first machine.
    #[inline]
    fn place<P, G, L, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        placement: &L,
        machines: &mut [&mut M],
        placed: &mut [Placed],
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        L: Placement + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        let _ = (program, reach, plugin, placement, machines, placed);
        bail!(
            Unsupported,
            "this backend directs one machine and cannot spread a program \
             over several"
        )
    }
}

/// The backend that reaches nothing.
///
/// Stands where a backend has not been turned on, so nothing above needs a
/// `cfg` to ask whether one exists. The unit type is that backend: it is
/// already the empty program, the identity of plugin chaining, and the
/// placement that moves nothing, so naming a `NoopBackend` beside them would
/// be inventing a second spelling for what `()` already means.
impl<const REGISTERS: usize> Backend<REGISTERS> for () {
    /// Names itself `"noop"`, so a log or a report that prints the assembled
    /// backend shows that none was turned on rather than showing nothing.
    #[inline]
    fn name(&self) -> &str {
        "noop"
    }

    /// Reports a zero extent, so a caller sizing a buffer from it allocates
    /// nothing.
    ///
    /// Answering a nonzero extent would make a caller reserve room for code
    /// this backend will never write, and the reservation is the expensive
    /// part.
    #[inline]
    fn extent<P, G>(
        &self,
        _program: &[u8],
        _reach: Reach,
        _plugin: &G,
        _capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Directs nothing and reports zero bytes written.
    ///
    /// Succeeding rather than refusing keeps the absence of a backend out of
    /// the error paths: a runtime assembled without one still type-checks
    /// and still walks its program, and the refusal lands where the guest
    /// is actually entered.
    #[inline]
    fn reach<P, G, M>(
        &self,
        _program: &[u8],
        _reach: Reach,
        _plugin: &G,
        _machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        Ok(0)
    }
}

/// An exclusive borrow is the backend it borrows.
///
/// This and the boxed implementation below are what keep `dyn` a means of
/// storage rather than one of passing: a runtime that must hold unlike
/// backends together stores them as trait objects and still hands each one on
/// by generic parameter, monomorphised at the boundary.
///
/// Every method is forwarded, including the three the trait gives defaults
/// for. A borrow that inherited a default would answer differently from the
/// backend it borrows -- one that overrode `place` to spread a program over
/// several machines would refuse through the borrow and succeed without it.
impl<const REGISTERS: usize, T> Backend<REGISTERS> for &mut T
where
    T: Backend<REGISTERS> + ?Sized,
{
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn extent<P, G>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        (**self).extent::<P, G>(program, reach, plugin, capabilities)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn reach<P, G, M>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        (**self).reach::<P, G, M>(program, reach, plugin, machine)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn extent_ir<P, G>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        (**self).extent_ir::<P, G>(program, reach, plugin, capabilities)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn reach_ir<P, G, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        (**self).reach_ir::<P, G, M>(program, reach, plugin, machine)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn place<P, G, L, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        placement: &L,
        machines: &mut [&mut M],
        placed: &mut [Placed],
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        L: Placement + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        (**self).place::<P, G, L, M>(
            program, reach, plugin, placement, machines, placed,
        )
    }
}

/// An owned box is the backend it holds.
///
/// The other half of keeping `dyn` to storage, forwarding total for the same
/// reason as the borrow above.
impl<const REGISTERS: usize, T> Backend<REGISTERS> for Box<T>
where
    T: Backend<REGISTERS> + ?Sized,
{
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn extent<P, G>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        (**self).extent::<P, G>(program, reach, plugin, capabilities)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn reach<P, G, M>(
        &self,
        program: &[u8],
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        (**self).reach::<P, G, M>(program, reach, plugin, machine)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn extent_ir<P, G>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        capabilities: &Capabilities,
    ) -> Result<Extent>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
    {
        (**self).extent_ir::<P, G>(program, reach, plugin, capabilities)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn reach_ir<P, G, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        machine: &mut M,
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        (**self).reach_ir::<P, G, M>(program, reach, plugin, machine)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn place<P, G, L, M>(
        &self,
        program: &P,
        reach: Reach,
        plugin: &G,
        placement: &L,
        machines: &mut [&mut M],
        placed: &mut [Placed],
    ) -> Result<usize>
    where
        P: Program + ?Sized,
        G: Plugin<P> + ?Sized,
        L: Placement + ?Sized,
        M: Machine<REGISTERS> + ?Sized,
    {
        (**self).place::<P, G, L, M>(
            program, reach, plugin, placement, machines, placed,
        )
    }
}
