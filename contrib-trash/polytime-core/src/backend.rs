//! What a compilation asks of an execution environment.
//!
//! A [`Backend`] takes PolyASM bytecode alone (a
//! [`crate::frontend::Frontend`] produces it), and abstracts the environment
//! that runs it: ahead-of-time, just-in-time, an interpreter, a virtual
//! machine. It is **hardware-neutral**, and so is every crate that implements
//! it: a backend walks PolyASM and directs the lowering, and the machine
//! spells every instruction. An interpreting backend steps in place of
//! directing, and takes a [`crate::environment::Environment`] to say so.
//!
//! A backend is handed a set of machines. One image reaches every device that
//! is present, and the unit of that choice is a record, so
//! [`Backend::compile`] walks a program asking a
//! [`crate::placement::Placement`] where each body goes and hands the record
//! to whichever member of [`Backend::Machines`] came back.
//!
//! The set is an associated type. [`Machine::REGISTERS`] and
//! [`Machine::Emit`] are associated items, so every machine stays outside
//! object safety and `&mut [&mut dyn Machine]` stays unwritable, and a slice
//! of one type holds one kind of machine. Naming the tuple as
//! [`Backend::Machines`] makes which machines a compilation holds a fact
//! about its type.
//!
//! # What a walk is asked with
//!
//! Every method that walks a program takes exactly one argument, and it is a
//! record: [`Extending`] where an extent is answered and [`Directing`] where a
//! machine is directed. Each field carries its name, so a call site spells
//! `program:` and `plugin:` to compile, and a fact added to a walk reaches
//! every implementation through the record with every signature unchanged.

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
/// zero, because the load opened them all; a lazy one answers `Loaded` with
/// zero records and `Entered` with the one record that is reached.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Reach {
    /// The program is loaded and every record waits to be entered.
    Loaded,
    /// This record is entered and the machine holds an empty body for it.
    Entered(u32),
}

/// Exactly what one program asks of a machine under one backend's policy.
///
/// A machine runs without a heap, so it is built large enough before the
/// first record is opened. The answer takes both sides: the backend knows how
/// many records and directives survive its own decisions, and the machine
/// knows what a directive costs it. This is the half the backend knows, and
/// it is exact, so a caller asserts on it.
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
/// One argument with four named fields. The program and the plugin are both
/// borrows, and the two that stand between them are a closed name and a third
/// borrow, so each one is handed over by its name and the order of the fields
/// stays the type's.
///
/// # Why the spelling of the program is a parameter
///
/// `S` is what the program is spelled as, and it is the whole reason this is
/// one record. [`Reacher::extent`] is handed encoded bytes and
/// [`Backend::extent_ir`] is handed the IR a frontend produced. Those are the
/// same four facts about the same walk, differing in one type, so naming the
/// spelling here leaves **one** shape, and a fact added to a walk is added
/// once.
pub struct Extending<'a, S: ?Sized, G: Guard + ?Sized> {
    /// The program being walked, spelled as `S`.
    pub program: &'a S,

    /// How much of that program is reached.
    pub reach: Reach,

    /// The stage that decides what is admitted.
    ///
    /// Named over the IR a frontend produced, and held by a type parameter so
    /// the boundary costs zero vtables. The plugin stage rewrites before a
    /// walk begins: what reaches here is the transformed program.
    pub plugin: &'a G,

    /// What the machine that would receive the directives says of itself.
    ///
    /// A guard adds directives and a capability removes them, so an exact
    /// answer takes both sides.
    pub capabilities: &'a Capabilities,
}

/// One program, directed onto one machine.
///
/// The same four facts [`Extending`] carries with the machine standing where
/// the capabilities do, because a walk that directs holds the machine itself
/// and reads what it says of itself directly. One argument for the same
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

/// How a body is reached, which is everything a backend answers about a
/// program it walks as bytes.
///
/// A backend abstracts the environment a body runs in, and most of what it
/// says about that environment is independent of which program is being
/// compiled: what the strategy is called, what one walk would ask of a
/// machine, how an encoded body is made runnable, and what one compilation
/// answers. [`Backend::compile`], [`Backend::extent_ir`] and
/// [`Backend::reach_ir`] read a [`Program`], and those three live on
/// [`Backend`] with the two associated types written against it.
///
/// This is the same split [`crate::machine::Emitter`] is, and it is here for
/// the same reason: `P` is a parameter of [`Backend`], so a method that leaves
/// it unmentioned gives inference nothing to solve from its own call, and
/// every backend implements [`Backend`] for every `P`.
pub trait Reacher {
    /// What one compilation answers.
    ///
    /// This is what lets ahead-of-time, just-in-time and interpretation stand
    /// under one trait: an ahead-of-time compilation answers an object, a
    /// just-in-time one answers where to enter, and an interpreter answers
    /// `()` because stepping writes zero bytes and the unit says exactly that.
    type Artifact;

    /// Names how this backend reaches a body.
    ///
    /// A backend is hardware-neutral, so the name states a policy and the
    /// target stays with the machine.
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
/// Everything a backend answers about bytes is [`Reacher`], and this is the
/// rest: the set of machines it drives, the policy that spreads a program over
/// them, and the three methods that read a [`Program`]. The split is the same
/// one [`crate::machine::Emitter`] and [`crate::machine::Machine`] are, made
/// for the same reason: `P` is a parameter of this trait, so a method that
/// leaves it unmentioned gives inference nothing to solve from, and a backend
/// implementing this for every `P` would leave `backend.reach(..)` ambiguous
/// with every `P` open to the caller.
pub trait Backend<P: Program + ?Sized = ()>: Reacher {
    /// The machines this backend drives, as one type.
    ///
    /// A tuple, whose members are each monomorphised, so which machines a
    /// compilation holds is written in its type and a combination that misfits
    /// is a compile error, well before run time. `()` is the empty set, which
    /// is what a backend that drives zero machines names.
    type Machines: Machines<P>;

    /// The policy that decides where each record goes.
    ///
    /// Named by the backend for the same reason the machines are: a policy
    /// answers an index into [`Self::Machines`], and the two are the same set
    /// for that index to mean anything.
    type Placement: Placement<P>;

    /// Compiles one whole program over one set of machines.
    ///
    /// The record is the unit of placement: `placement` is asked once per
    /// record, and the record is directed into whichever machine came back.
    /// A record the placement leaves to the interpreter stays out of every
    /// machine, and the compilation goes on: that is where a body goes when
    /// every machine present leaves it unspelled, and it is what makes a
    /// placement total.
    ///
    /// The composed plugin arrives beside the machines, so what a guard has
    /// established about a record reaches the placement as an established
    /// attribute and what it
    /// stops is stopped at the site a walk reaches.
    fn compile<G>(
        &self,
        compiling: Compiling<'_, P, G, Self>,
    ) -> Result<Self::Artifact>
    where
        G: Guard + ?Sized;

    /// Answers exactly what [`Self::reach_ir`] would ask of a machine.
    ///
    /// The same question as [`Self::extent`] asked of a program handed over
    /// as a [`Program`], which is what a frontend hands over when it keeps the
    /// IR, and it is the same [`Extending`] at a different spelling.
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

    /// Makes whatever [`Directing::reach`] names runnable, from the IR.
    ///
    /// This is the method that makes the pipeline what it claims to be. A
    /// frontend answers `impl Program`; a backend walks that alone; and
    /// whether the program is ever a `.poly` file is the implementor's
    /// business. The default is the whole reason [`Program::encoded`] exists:
    /// a program that carries its bytes is handed to [`Self::reach`]
    /// unchanged, so a backend that reads bytes serves every IR that came
    /// from a file. A program built from an AST alone stops here with a
    /// named error, and a backend that walks the IR directly overrides this.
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
/// Four borrows with their names, of which the machines and the policy are
/// both read off [`Backend`]'s own associated types, so each is handed over
/// by its name and the order is the type's.
///
/// The machines are borrowed exclusively, because a machine that writes its
/// bytes as each directive arrives is written into by every record directed
/// at it.
pub struct Compiling<'a, P, G, B>
where
    P: Program + ?Sized,
    G: Guard + ?Sized,
    B: Backend<P> + ?Sized,
{
    /// The program being compiled, whole.
    pub program: &'a P,

    /// The composed plugin, consulted at every record and every site.
    pub plugin: &'a G,

    /// The machines this compilation directs into.
    pub machines: &'a mut B::Machines,

    /// The policy asked once per record for where that record goes.
    pub placement: &'a B::Placement,
}

/// The backend that reaches zero records.
///
/// Stands where a backend is turned off, so every layer above composes
/// without a `cfg`. The unit type is that backend: it is the empty program,
/// the identity of plugin chaining, and the placement that keeps every record
/// where it stands, so `()` is the one spelling of the empty backend.
impl Reacher for () {
    /// The unit, because the empty backend compiles zero records.
    type Artifact = ();

    /// Names itself `"noop"`, so a log or a report that prints the assembled
    /// backend shows that the empty backend is the one turned on.
    #[inline]
    fn name(&self) -> &str {
        "noop"
    }

    /// Reports a zero extent, so a caller sizing a buffer from it allocates
    /// zero bytes.
    ///
    /// A zero extent is exact here: the empty backend writes zero bytes, and
    /// every reserved byte would be the expensive part.
    #[inline]
    fn extent<G>(&self, _extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        Ok(Extent::default())
    }

    /// Directs zero records and reports zero records opened.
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

/// The backend that compiles zero records, for the program it is handed.
impl<P: Program + ?Sized> Backend<P> for () {
    /// The empty set, because the empty backend drives zero machines.
    type Machines = ();
    /// The policy that keeps every record where it stands, which is the one
    /// an empty set of machines takes.
    type Placement = ();

    /// Compiles zero records and answers the unit.
    ///
    /// Succeeding keeps the absence of a backend out of the error paths: a
    /// runtime assembled with the empty backend still type-checks and still
    /// walks its program, and the stop lands where the guest is actually
    /// entered.
    #[inline]
    fn compile<G>(
        &self,
        _compiling: Compiling<'_, P, G, Self>,
    ) -> Result<Self::Artifact>
    where
        G: Guard + ?Sized,
    {
        Ok(())
    }
}

/// An exclusive borrow is the backend it borrows.
///
/// This and the boxed implementation below are what keep `dyn` a means of
/// storage: a runtime that holds unlike backends together stores them as trait
/// objects and still hands each one on by generic parameter, monomorphised at
/// the boundary.
///
/// Every method is forwarded, including the two the trait gives defaults for,
/// so a borrow answers exactly what the backend it borrows answers.
impl<T> Reacher for &mut T
where
    T: Reacher + ?Sized,
{
    /// The borrowed backend's artifact, for the same reason.
    type Artifact = T::Artifact;

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn extent<G>(&self, extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent(extending)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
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
    /// borrowed implementation always defines one and the forwarding reaches
    /// that definition.
    #[inline]
    fn compile<G>(
        &self,
        compiling: Compiling<'_, P, G, Self>,
    ) -> Result<Self::Artifact>
    where
        G: Guard + ?Sized,
    {
        let Compiling {
            program,
            plugin,
            machines,
            placement,
        } = compiling;
        (**self).compile(Compiling {
            program,
            plugin,
            machines,
            placement,
        })
    }

    /// Forwarded in place of the default, so the borrow answers the
    /// borrowed backend's own override and the two agree.
    #[inline]
    fn extent_ir<G>(&self, extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent_ir(extending)
    }

    /// Forwarded in place of the default, so the borrow answers the
    /// borrowed backend's own override and the two agree.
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
    /// implementation always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn name(&self) -> &str {
        (**self).name()
    }

    /// Forwards to the value held. The trait requires this method, so the held
    /// implementation always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn extent<G>(&self, extending: Extending<'_, [u8], G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent(extending)
    }

    /// Forwards to the value held. The trait requires this method, so the held
    /// implementation always defines one and the forwarding reaches that
    /// definition.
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
    /// implementation always defines one and the forwarding reaches that
    /// definition.
    #[inline]
    fn compile<G>(
        &self,
        compiling: Compiling<'_, P, G, Self>,
    ) -> Result<Self::Artifact>
    where
        G: Guard + ?Sized,
    {
        let Compiling {
            program,
            plugin,
            machines,
            placement,
        } = compiling;
        (**self).compile(Compiling {
            program,
            plugin,
            machines,
            placement,
        })
    }

    /// Forwarded in place of the default, so the box answers the held
    /// backend's own override and the two agree.
    #[inline]
    fn extent_ir<G>(&self, extending: Extending<'_, P, G>) -> Result<Extent>
    where
        G: Guard + ?Sized,
    {
        (**self).extent_ir(extending)
    }

    /// Forwarded in place of the default, so the box answers the held
    /// backend's own override and the two agree.
    #[inline]
    fn reach_ir<G, M>(&self, directing: Directing<'_, P, G, M>) -> Result<usize>
    where
        G: Guard + ?Sized,
        M: Machine + ?Sized,
    {
        (**self).reach_ir(directing)
    }
}
