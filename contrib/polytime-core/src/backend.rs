//! What a compilation asks of an execution environment.
//!
//! A [`Backend`] takes PolyASM bytecode and nothing else (a
//! [`crate::frontend::Frontend`] produces it), and abstracts the environment
//! that will run it: ahead-of-time, just-in-time, an interpreter, a virtual
//! machine. It is **hardware-neutral**, and so is every crate that implements
//! it: a backend walks PolyASM and directs the lowering, and never spells an
//! instruction. An interpreting backend directs nothing and steps instead, and
//! takes a [`crate::environment::Environment`] to say so, and no machine.
//!
//! A backend is handed machines and not a machine. One image is meant to
//! reach every device that is present, and the unit of that choice is a
//! record, so [`Backend::compile`] walks a program asking a
//! [`crate::placement::Placement`] where each body goes and hands the record
//! to whichever member of [`Backend::Machines`] came back.
//!
//! The set is an associated type and not a slice. `&mut [&mut dyn Machine]`
//! cannot be written ([`Machine::REGISTERS`] and [`Machine::Emit`] are
//! associated items, so no machine is object-safe), and a slice of one type is
//! not a set of unlike machines at all. Naming the tuple as
//! [`Backend::Machines`] is what makes which machines a compilation holds a
//! fact about its type.
//!
//! # What a walk is asked with
//!
//! Every method that walks a program takes exactly one argument, and it is a
//! record: [`Extending`] where an extent is answered and [`Directing`] where a
//! machine is directed. The four facts stood side by side as parameters at
//! fourteen frames of this file, and two of them are borrows a reader tells
//! apart by counting: nothing but the position said which borrow was the
//! program and which was the plugin. Named, a call site spells `program:` and
//! `plugin:` or does not compile, and a fact added to a walk reaches every
//! implementation without one signature being re-typed.

use crate::{
    Result,
    capability::Capabilities,
    machine::{Machine, Machines},
    placement::Placement,
    plugin::Guard,
};
use ::alloc::boxed::Box;
use ::polyasm_format::ir::Program;
use ::wasm_direct_core::error::error;

/// The moment a backend is asked to make a body runnable.
///
/// This is the whole of the difference between the strategies. An eager
/// backend answers `Loaded` by opening every record and `Entered` by opening
/// none, because nothing is left to open; a lazy one answers `Loaded` with
/// nothing and `Entered` with the one record that is reached.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Reach {
    /// The program is loaded and nothing is entered yet.
    Loaded,
    /// This record is entered and the machine has no body for it.
    Entered(u32),
}

/// Exactly what one program asks of a machine under one backend's policy.
///
/// A machine may have no heap, so it has to be built large enough before the
/// first record is opened. Neither side can answer that alone: only the
/// backend knows how many records and directives survive its own decisions,
/// and only the machine knows what a directive costs it. This is the half the
/// backend knows, and it is exact, so a caller may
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

/// One program, asked what walking it would cost.
///
/// One argument and not four. The program and the plugin are both borrows, so
/// a call that handed them in the other order type-checked the moment either
/// type was reachable from the other, and the two that stand between them are
/// a closed name and a third borrow read by position. Named fields cannot be
/// handed over in the wrong order at all.
///
/// # Why the spelling of the program is a parameter
///
/// `S` is what the program is spelled as, and it is the whole reason this is
/// one record and not two. [`Reacher::extent`] is handed encoded bytes and
/// [`Backend::extent_ir`] is handed the IR a frontend produced. Those are the
/// same four facts about the same walk, differing in one type, so naming the
/// spelling here leaves **one** shape where two stood, and a fact added to a
/// walk is added once rather than twice in step.
pub struct Extending<'a, S: ?Sized, G: Guard + ?Sized> {
    /// The program being walked, spelled as `S`.
    pub program: &'a S,

    /// How much of that program is reached.
    pub reach: Reach,

    /// The stage that decides what is admitted.
    ///
    /// Named over the IR a frontend produced rather than over any concrete
    /// representation, and held by a type parameter so the boundary costs no
    /// vtable. The plugin stage rewrites before a walk begins: what reaches
    /// here is the transformed program.
    pub plugin: &'a G,

    /// What the machine that would receive the directives says of itself.
    ///
    /// A guard adds directives and a capability removes them, so an exact
    /// answer needs both sides and not the plugin's alone.
    pub capabilities: &'a Capabilities,
}

/// One program, directed onto one machine.
///
/// The same four facts [`Extending`] carries with the machine standing where
/// the capabilities do, because a walk that directs has the machine itself and
/// does not have to be told what it says of itself. One argument for the same
/// reason, and the spelling of the program is a parameter for the same reason:
/// [`Reacher::reach`] is handed bytes and [`Backend::reach_ir`] is handed the
/// IR, and they are one shape.
pub struct Directing<'a, S: ?Sized, G: Guard + ?Sized, M: Machine + ?Sized> {
    /// The program being walked, spelled as `S`.
    pub program: &'a S,

    /// How much of that program is made runnable.
    pub reach: Reach,

    /// The stage that decides what is admitted, consulted at every site.
    pub plugin: &'a G,

    /// The machine the directives are issued to.
    pub machine: &'a mut M,
}

/// How a body is reached, which is everything a backend answers without a
/// program.
///
/// A backend abstracts the environment a body runs in, and most of what it
/// says about that environment has nothing to do with which program is being
/// compiled: what the strategy is called, what one walk would ask of a
/// machine, how an encoded body is made runnable, and what one
/// compilation answers. Only [`Backend::compile`], [`Backend::extent_ir`] and
/// [`Backend::reach_ir`] read an [`Program`], and those three live on
/// [`Backend`] with the two associated types written against it.
///
/// This is the same split [`crate::machine::Emitter`] is, and it is here for
/// the same reason: `P` is a parameter of [`Backend`], so a method that never
/// mentions it cannot have it inferred from its own call, and every backend
/// implements [`Backend`] for every `P`.
pub trait Reacher {
    /// What one compilation answers.
    ///
    /// This is what lets ahead-of-time, just-in-time and interpretation stand
    /// under one trait: an ahead-of-time compilation answers an object, a
    /// just-in-time one answers where to enter, and an interpreter answers
    /// `()` because it compiled nothing and that is the honest answer rather
    /// than an empty artifact of some other shape.
    type Artifact;

    /// Names how this backend reaches a body, not what it reaches it on.
    ///
    /// A backend is hardware-neutral, so it has no target to name.
    fn name(&self) -> &str;

    /// Answers exactly what [`Self::reach`] would ask of a machine.
    ///
    /// A guard adds directives and a capability removes them, so the plugin
    /// and the machine's answers are both needed for this to be exact, and
    /// [`Extending`] carries both.
    fn extent<G>(&self, extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized;

    /// Makes whatever [`Directing::reach`] names runnable, and answers how
    /// many records are opened.
    fn reach<G, M>(
        &self,
        directing: Directing<'_, [u8], G, M>,
    ) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized;
}

/// One compilation, asked about one program.
///
/// Everything a backend answers without being handed a program is [`Reacher`],
/// and this is the rest: the set of machines it drives, the policy that spreads
/// a program over them, and the three methods that read an [`Program`]. The
/// split is the same one [`crate::machine::Emitter`] and
/// [`crate::machine::Machine`] are, made for the same reason, `P` is a
/// parameter of this trait, so a method that never mentions it gives inference
/// nothing to solve from, and a backend implementing this for every `P` left
/// `backend.reach(..)` ambiguous with no way for a caller to say which `P` it
/// meant.
pub trait Backend<P: Program + ?Sized = ()>: Reacher {
    /// The machines this backend drives, as one type.
    ///
    /// A tuple, whose members are each monomorphised, so which machines a
    /// compilation holds is written in its type and a combination that does
    /// not fit is a compile error, well before run time. `()` is
    /// the empty set, which is what a backend that drives none names.
    type Machines: Machines<P>;

    /// The policy that decides where each record goes.
    ///
    /// Named by the backend for the same reason the machines are: a policy
    /// answers an index into [`Self::Machines`], and the two have to be the
    /// same set for that index to mean anything.
    type Placement: Placement<P>;

    /// Compiles one whole program over one set of machines.
    ///
    /// The record is the unit of placement, not the program: `placement` is
    /// asked once per record, and the record is directed into whichever machine
    /// came back. A record the placement leaves to the interpreter is directed
    /// into no machine at all. That is not a stop, it is where a body goes
    /// when nothing present can spell it, and it is what makes a placement
    /// total.
    fn compile(
        &self,
        compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact>;

    /// Answers exactly what [`Self::reach_ir`] would ask of a machine.
    ///
    /// The same question as [`Self::extent`] asked of a program that is an
    /// [`Program`] rather than bytes, which is what a frontend that never
    /// encoded one hands over, and it is the same [`Extending`] at a different
    /// spelling.
    #[inline]
    fn extent_ir<G>(&self, extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        let Extending {
            program,
            reach,
            plugin,
            capabilities,
        } = extending;
        let encoded = program.encoded().ok_or_else(|| {
            error!(
                Unsupported,
                "this backend reads encoded PolyASM, and is handed an IR \
                 that has no bytes"
            )
        })?;
        self.extent(Extending {
            program: encoded,
            reach,
            plugin,
            capabilities,
        })
    }

    /// Makes whatever [`Directing::reach`] names runnable, from the IR rather
    /// than bytes.
    ///
    /// This is the method that makes the pipeline what it claims to be. A
    /// frontend answers `impl Program`; a backend walks that and nothing
    /// else; and whether the program is ever a `.poly` file is the
    /// implementor's business. The default is the whole reason
    /// [`Program::encoded`] exists: a program that still is bytes is handed
    /// to [`Self::reach`] unchanged, so a backend that has not been rewritten
    /// against the trait still serves every IR that came from a file. One
    /// that is built from an AST and never encoded is stopped here rather
    /// than being silently miswalked.
    #[inline]
    fn reach_ir<G, M>(&self, directing: Directing<'_, P, G, M>) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        let Directing {
            program,
            reach,
            plugin,
            machine,
        } = directing;
        let encoded = program.encoded().ok_or_else(|| {
            error!(
                Unsupported,
                "this backend reads encoded PolyASM, and is handed an IR \
                 that has no bytes"
            )
        })?;
        self.reach(Directing {
            program: encoded,
            reach,
            plugin,
            machine,
        })
    }
}

/// One whole program, over one set of machines, under one policy.
///
/// Three borrows standing side by side, of which the machines and the policy
/// are both read off [`Backend`]'s own associated types, so a call that handed
/// them the other way round was stopped only because those two types happen
/// today to differ. Named, the order is the type's.
pub struct Compiling<'a, P: Program + ?Sized, B: Backend<P> + ?Sized> {
    /// The program being compiled, whole.
    pub program: &'a P,

    /// The machines this compilation may direct into.
    pub machines: &'a B::Machines,

    /// The policy asked once per record for where that record goes.
    pub placement: &'a B::Placement,
}

/// The backend that reaches nothing.
///
/// Stands where a backend has not been turned on, so nothing above needs a
/// `cfg` to ask whether one exists. The unit type is that backend: it is
/// the empty program, the identity of plugin chaining, and the
/// placement that moves nothing, so naming a `NoopBackend` beside them would
/// be inventing a second spelling for what `()` means.
impl Reacher for () {
    /// Nothing, because nothing is compiled.
    type Artifact = ();

    /// Names itself `"noop"`, so a log or a report that prints the assembled
    /// backend shows that none is turned on rather than showing nothing.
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
    fn extent<G>(&self, _extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Directs nothing and reports zero bytes written.
    #[inline]
    fn reach<G, M>(
        &self,
        _directing: Directing<'_, [u8], G, M>,
    ) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        Ok(0)
    }
}

/// The backend that compiles nothing, for the program it is handed.
impl<P: Program + ?Sized> Backend<P> for () {
    /// No machines, because a backend that reaches nothing drives none.
    type Machines = ();
    /// The policy that moves nothing, which is the only one an empty set of
    /// machines could be asked for.
    type Placement = ();

    /// Compiles nothing and answers nothing.
    ///
    /// Succeeding rather than stopping keeps the absence of a backend out of
    /// the error paths: a runtime assembled without one still type-checks and
    /// still walks its program, and the stop lands where the guest is
    /// actually entered.
    #[inline]
    fn compile(
        &self,
        _compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact> {
        Ok(())
    }
}

/// An exclusive borrow is the backend it borrows.
///
/// This and the boxed implementation below are what keep `dyn` a means of
/// storage rather than one of passing: a runtime that must hold unlike
/// backends together stores them as trait objects and still hands each one on
/// by generic parameter, monomorphised at the boundary.
///
/// Every method is forwarded, including the two the trait gives defaults for.
/// A borrow that inherited a default would answer differently from the
/// backend it borrows.
impl<T> Reacher for &mut T
where
    T: Reacher + ?Sized,
{
    /// The borrowed backend's artifact, for the same reason.
    type Artifact = T::Artifact;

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
    fn extent<G>(&self, extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent(extending)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn reach<G, M>(&self, directing: Directing<'_, [u8], G, M>) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        (**self).reach(directing)
    }
}

/// A borrow compiles the program the backend it borrows compiles.
impl<P, T> Backend<P> for &mut T
where
    P: Program + ?Sized,
    T: Backend<P> + ?Sized,
{
    /// The borrowed backend's set, because a borrow drives what it borrows.
    type Machines = T::Machines;
    /// The borrowed backend's policy, for the same reason.
    type Placement = T::Placement;

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn compile(
        &self,
        compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact> {
        let Compiling {
            program,
            machines,
            placement,
        } = compiling;
        (**self).compile(Compiling {
            program,
            machines,
            placement,
        })
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn extent_ir<G>(&self, extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent_ir(extending)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn reach_ir<G, M>(&self, directing: Directing<'_, P, G, M>) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        (**self).reach_ir(directing)
    }
}

/// An owned box is the backend it holds.
///
/// The other half of keeping `dyn` to storage, forwarding total for the same
/// reason as the borrow above.
impl<T> Reacher for Box<T>
where
    T: Reacher + ?Sized,
{
    /// The held backend's artifact, for the same reason.
    type Artifact = T::Artifact;

    /// Forwards to the value held. The trait requires this method, so the held
    /// implementation always defines one and there is no default this could
    /// accidentally inherit.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value held. The trait requires this method, so the held
    /// implementation always defines one and there is no default this could
    /// accidentally inherit.
    #[inline]
    fn extent<G>(&self, extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent(extending)
    }

    /// Forwards to the value held. The trait requires this method, so the held
    /// implementation always defines one and there is no default this could
    /// accidentally inherit.
    #[inline]
    fn reach<G, M>(&self, directing: Directing<'_, [u8], G, M>) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        (**self).reach(directing)
    }
}

/// A box compiles the program the backend it holds compiles.
impl<P, T> Backend<P> for Box<T>
where
    P: Program + ?Sized,
    T: Backend<P> + ?Sized,
{
    /// The held backend's set, because a box drives what it holds.
    type Machines = T::Machines;
    /// The held backend's policy, for the same reason.
    type Placement = T::Placement;

    /// Forwards to the value held. The trait requires this method, so the held
    /// implementation always defines one and there is no default this could
    /// accidentally inherit.
    #[inline]
    fn compile(
        &self,
        compiling: Compiling<'_, P, Self>,
    ) -> Result<Self::Artifact> {
        let Compiling {
            program,
            machines,
            placement,
        } = compiling;
        (**self).compile(Compiling {
            program,
            machines,
            placement,
        })
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the box and
    /// the held would disagree.
    #[inline]
    fn extent_ir<G>(&self, extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent_ir(extending)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override, the box and
    /// the held would disagree.
    #[inline]
    fn reach_ir<G, M>(&self, directing: Directing<'_, P, G, M>) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        (**self).reach_ir(directing)
    }
}
