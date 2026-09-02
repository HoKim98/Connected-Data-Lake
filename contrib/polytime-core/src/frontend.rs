//! What a compilation asks of a source frontend.
//!
//! A [`Frontend`] turns Rust, C, or PolyASM source -- or another bytecode --
//! into a PolyASM program. That is the whole of its job, and it is the only
//! thing that produces PolyASM: a [`crate::backend::Backend`] accepts PolyASM
//! and never anything else, so where a program came from is settled before a
//! backend ever sees it.
//!
//! # Why it answers a program and not bytes
//!
//! Handing over bytes made encoding a frontend's job, and encoding is not:
//! the operand schema of every opcode, the framing of an instruction and the
//! layout of a container belong to `polyasm-format`, so a frontend that spelled
//! them would be restating an ABI it does not own.
//!
//! It also threw the program away and handed over its shadow. A plugin
//! rewrites steps, a backend walks records, a machine reads one step at a
//! time, and every one of them would have to decode the bytes back into
//! exactly the structure the frontend had just destroyed.
//! [`Program::encoded`] exists so that the one pipeline that does want bytes
//! end to end can have them without the others paying for it.

use ::alloc::boxed::Box;
use ::polyasm_format::ir::Program;

use crate::Result;

/// One source language, and the only thing that produces PolyASM.
///
/// The trait carries no type parameter for the source: a frontend accepts
/// bytes and says which language they are, so two frontends for the same
/// language differ only in their implementation and a caller can hold either.
pub trait Frontend {
    /// The representation this frontend builds.
    ///
    /// The bound is the whole contract. A frontend whose IR does not implement
    /// [`Program`] does not compile, which is the fourth principle of the
    /// design stated in the type system rather than in prose -- there is no
    /// way to write a conforming frontend that produces something the rest of
    /// the pipeline cannot read.
    ///
    /// It is the frontend's to choose and not the caller's because only the
    /// frontend knows what shape its output is cheapest to hold in: one that
    /// already has a `.poly` container answers a type that wraps the bytes,
    /// one that built a graph answers the graph. A caller that named the type
    /// would be choosing a representation for work it did not do.
    ///
    /// It is a concrete type, so nothing at this boundary is a `dyn`: a caller
    /// gets the frontend's own program and reads it through [`Program`],
    /// monomorphised.
    type Output: Program;

    /// Names the language this frontend accepts.
    ///
    /// A string rather than an enum because the set of languages is open --
    /// a frontend added out of tree names itself here without this crate
    /// having to learn about it first. `None` is the frontend that accepts no
    /// language at all, so a caller dispatching on the name never routes a
    /// source unit to a frontend that would discard it.
    fn language(&self) -> Option<&str>;

    /// Answers the PolyASM program one source unit means.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the source does not parse, or where it carries a
    /// construct this frontend has no PolyASM spelling for.
    fn translate(&self, source: &[u8]) -> Result<Self::Output>;
}

/// The frontend that accepts nothing.
///
/// Stands where no frontend has been turned on, so nothing above needs a
/// `cfg` to ask whether one exists. The unit type is that frontend, as it is
/// the empty program, the identity of plugin chaining, and the placement that
/// moves nothing.
impl Frontend for () {
    /// The program that carries nothing, which is also `()`.
    ///
    /// The two meet here: a frontend that reads nothing can only answer a
    /// program that holds nothing, and `polyasm-format` already spells that
    /// program as the unit type.
    type Output = ();

    /// Answers `None`, because a frontend that accepts no language must not
    /// claim one -- a caller matching on the name would otherwise route a
    /// source unit to a frontend that will discard it.
    #[inline]
    fn language(&self) -> Option<&str> {
        None
    }

    /// Answers the empty program rather than refusing, so that a pipeline
    /// assembled without a frontend fails where the program is run and not
    /// where it is built -- the same choice the backend that reaches nothing
    /// makes.
    #[inline]
    fn translate(&self, _source: &[u8]) -> Result<Self::Output> {
        Ok(())
    }
}

/// A shared borrow is the frontend it borrows.
///
/// Every method takes `&self`, so borrowing loses nothing. This is half of
/// what keeps `dyn` a means of storage and never one of passing: a collection
/// of unlike frontends is held as `Box<dyn ..>` and each one is still handed
/// on by generic parameter.
impl<T: Frontend + ?Sized> Frontend for &T {
    /// The borrowed frontend's own program, unchanged: a borrow adds no
    /// representation of its own.
    type Output = T::Output;

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn language(&self) -> Option<&str> {
        (**self).language()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        (**self).translate(source)
    }
}

/// An exclusive borrow is the frontend it borrows.
///
/// Present although nothing here needs `&mut`, because a caller holding one
/// must be able to pass it where a frontend is asked for; without this the
/// caller would have to reborrow shared at every call site.
impl<T: Frontend + ?Sized> Frontend for &mut T {
    /// The borrowed frontend's own program, unchanged.
    type Output = T::Output;

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn language(&self) -> Option<&str> {
        (**self).language()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        (**self).translate(source)
    }
}

/// An owned box is the frontend it holds.
///
/// The other half of keeping `dyn` to storage: `Box<dyn Frontend<Output = T>>`
/// is how a runtime holds several unlike frontends together, and this
/// implementation is what lets one be passed on afterwards without unwrapping
/// it at every boundary.
impl<T: Frontend + ?Sized> Frontend for Box<T> {
    /// The boxed frontend's own program, unchanged.
    type Output = T::Output;

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn language(&self) -> Option<&str> {
        (**self).language()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn translate(&self, source: &[u8]) -> Result<Self::Output> {
        (**self).translate(source)
    }
}
