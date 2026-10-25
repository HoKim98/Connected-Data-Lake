//! The two frontends that read C and C++, and carry PolyASM IR on into C.
//!
//! The trait they answer is [`::polytime_core::frontend::Frontend`], which is
//! where it belongs: a frontend is one of the design's roles, and a trait that
//! named its home in one implementor's crate would have every other
//! implementor either depend on this crate or restate it. The trait answers a
//! [`::polyasm_format::ir::Program`], and this file implements it with zero
//! copies of its own.
//!
//! `Self::Output` is a concrete type, so nothing at this boundary is a `dyn`: a
//! caller holding a [`CFrontend`] gets a [`Translated`] and reads it through
//! the trait's own accessors, monomorphised. `&T` and `Box<T>` implement the
//! trait too, so a caller that holds several differing frontends in one
//! collection keeps them there, and `dyn` stays a means of storage rather than
//! one of passing.
//!
//! The frontend that reads nothing is `()`, whose `Output` is the program
//! that carries nothing, which is also `()`. No `NoopFrontend` is named,
//! because the unit type means it.

use ::alloc::{string::String, vec::Vec};
use ::std::{
    io::Write,
    process::{Command, Stdio},
};

use ::polyasm_format::{Header, Section, SectionKind};
use ::polytime_core::{
    frontend::Frontend,
    ir::{Image, LinkedBytes},
};
use ::polytime_frontend_llvm::LlvmFrontend;
use ::wasm_direct_core::{
    error::{bail, error},
    result::Result,
};

use crate::consts::{LANGUAGE_C, LANGUAGE_CXX};
use crate::options::{Options, TargetOptions};

/// The program one C-family unit translates into: the LLVM frontend's, over
/// the bitcode clang writes from the unit.
type Translated = <LlvmFrontend as Frontend>::Output;

/// Which of the two languages one unit is read as.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Language {
    /// C.
    C,

    /// C++.
    Cxx,
}

impl Language {
    /// Answers the name clang's `-x` flag takes for this language.
    #[inline]
    #[must_use]
    pub(crate) const fn clang_name(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cxx => "c++",
        }
    }

    /// Answers the name this language is known by to the pipeline.
    #[inline]
    #[must_use]
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::C => LANGUAGE_C,
            Self::Cxx => LANGUAGE_CXX,
        }
    }
}

/// The C frontend: C -> PolyASM IR, and PolyASM IR -> C code.
///
/// Every field is a setting, read through the `clap` derive (each with a long
/// flag, an environment variable and a default) or through [`Default`].
#[derive(Clone, Debug, Default, ::clap::Parser)]
#[command(name = "polytime-frontend-c")]
pub struct CFrontend {
    /// How a unit is read into PolyASM IR.
    #[command(flatten)]
    options: Options,

    /// How PolyASM IR is carried on into C code.
    #[command(flatten)]
    target: TargetOptions,

    /// Where the bitcode clang writes from a unit is kept, absent where it
    /// stays in memory alone.
    ///
    /// The LLVM frontend lowers exactly these bytes, so the bitcode written
    /// here is the module that reads into the same records and directives as
    /// the unit itself.
    #[arg(id = "c-bitcode", long = "c-bitcode", env = "POLYTIME_C_BITCODE")]
    pub bitcode: Option<String>,
}

/// The C++ frontend: C++ -> PolyASM IR, and PolyASM IR -> C code.
///
/// The same settings as [`CFrontend`], which is where a command line names
/// them: [`From`] reads a C frontend's settings into the C++ one.
#[derive(Clone, Debug, Default, ::clap::Parser)]
#[command(name = "polytime-frontend-cxx")]
pub struct CxxFrontend {
    /// How a unit is read into PolyASM IR.
    #[command(flatten)]
    options: Options,

    /// How PolyASM IR is carried on into C code.
    #[command(flatten)]
    target: TargetOptions,

    /// Where the bitcode clang writes from a unit is kept, absent where it
    /// stays in memory alone.
    ///
    /// The LLVM frontend lowers exactly these bytes, so the bitcode written
    /// here is the module that reads into the same records and directives as
    /// the unit itself.
    #[arg(id = "c-bitcode", long = "c-bitcode", env = "POLYTIME_C_BITCODE")]
    pub bitcode: Option<String>,
}

impl From<CFrontend> for CxxFrontend {
    /// Reads C++ under every setting the C frontend holds.
    #[inline]
    fn from(frontend: CFrontend) -> Self {
        let CFrontend {
            options,
            target,
            bitcode,
        } = frontend;
        Self {
            options,
            target,
            bitcode,
        }
    }
}

/// One translation: the settings, the language and the unit.
struct Translating<'a> {
    /// How the unit is read into PolyASM IR.
    options: &'a Options,

    /// How PolyASM IR is carried on into C code.
    target: &'a TargetOptions,

    /// Where the bitcode clang writes from the unit is kept.
    bitcode: Option<&'a str>,

    /// Which language the unit is read as.
    language: Language,

    /// The unit itself.
    source: &'a [u8],
}

/// Reads one source buffer into a program, and carries it on into C code
/// where the target setting asks.
///
/// As a source, clang reads the unit and writes its LLVM bitcode, and the
/// LLVM frontend lowers that bitcode: a C-family unit and the bitcode clang
/// writes from it reach PolyASM IR through the one lowering that owns LLVM,
/// so both answer the same records and the same directives. The bitcode
/// setting keeps those bytes in a file, the module the LLVM frontend reads
/// into the same program. A `.poly` container is PolyASM IR already, and the
/// LLVM frontend reads it as the program it spells.
///
/// As a target, [`crate::target`] writes that PolyASM IR as C code, and the
/// answer carries the code as the container's C section beside the PolyASM
/// IR.
///
/// # Errors
///
/// Answers `Err` where clang stops at the source, where the bitcode stays
/// unwritten at the place the bitcode setting names, where the LLVM frontend
/// stops at the bitcode, or where the IR holds a row C code here leaves
/// unspelled.
#[::wasm_direct_core::tracing::instrument(
    name = "c_translate",
    level = Level::INFO,
    skip(translating),
    err(Display),
)]
fn translate(translating: Translating<'_>) -> Result<Translated> {
    let Translating {
        options,
        target,
        bitcode: kept,
        language,
        source,
    } = translating;
    let program = if source.starts_with(&::polyasm_format::POLY_MAGIC) {
        options.llvm.translate(source)?
    } else {
        let bitcode = self::bitcode(options, language, source)?;
        if let Some(path) = kept
            && let Err(cause) = ::std::fs::write(path, &bitcode)
        {
            bail!(
                InvalidInput,
                "the bitcode stays unwritten at {path}: {cause}"
            );
        }
        options.llvm.translate(&bitcode)?
    };
    if !target.target {
        return Ok(program);
    }
    self::targeted(&program)
}

/// Carries the PolyASM IR of one image into C code and answers the image
/// with the code beside its PolyASM IR, as its C section.
#[::wasm_direct_core::tracing::instrument(
    name = "c_target",
    level = Level::INFO,
    skip(program),
    err(Display),
)]
fn targeted(program: &Image) -> Result<Image> {
    let code = crate::target::translate(&crate::target::Translating {
        image: program,
    })?;
    let Some(bytes) = ::polyasm_format::ir::Program::encoded(program) else {
        bail!(
            InvalidData,
            "the image holds no container to carry C code in"
        )
    };
    let ::polytime_core::portable::container::ExecutableContainer {
        header,
        mut sections,
    } = match ::polytime_core::portable::container::decode(bytes) {
        Err(error) => {
            bail!(InvalidData, "the image holds no container: {error}")
        }
        Ok(container) => container,
    };
    sections.retain(|section| section.standardized_kind() != SectionKind::C);
    sections.push(Section::standardized(SectionKind::C, code));
    let bytes = match ::polyasm_format::container::encode_container(
        ::polyasm_format::container::Container {
            domain: &[],
            header: Header {
                source_count: 0,
                ..header
            },
            sections: &sections,
        },
    ) {
        Err(error) => {
            bail!(InvalidData, "the targeted image stops encoding: {error}")
        }
        Ok(encoded) => encoded,
    };
    Image::try_linked(LinkedBytes {
        bytes,
        heap_end: ::polytime_core::geometry::stack_base_for(
            program.pointer_width(),
        ),
    })
}

/// Answers the LLVM bitcode clang writes from one unit of `language`.
///
/// The unit goes in on standard input and the bitcode comes back on standard
/// output. The unit is written from a thread of its own, so a unit larger
/// than a pipe holds and bitcode larger than a pipe holds pass each other.
///
/// # Errors
///
/// Answers `Err` where clang starts for no unit, stops at the source or
/// takes the unit only in part.
fn bitcode(
    options: &Options,
    language: Language,
    source: &[u8],
) -> Result<Vec<u8>> {
    let arguments: Vec<String> = options.codegen_arguments(language);
    let mut child = Command::new(&options.clang)
        .args(&arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|cause| {
            error!(
                NotFound,
                "clang `{}` starts for no {} unit: {cause}",
                options.clang,
                language.name()
            )
        })?;
    let Some(mut input) = child.stdin.take() else {
        bail!(
            BrokenPipe,
            "clang `{}` holds no standard input",
            options.clang
        )
    };
    let (written, output) = ::std::thread::scope(|scope| {
        let writer = scope.spawn(move || input.write_all(source));
        let output = child.wait_with_output();
        (writer.join(), output)
    });
    let output = output.map_err(|cause| {
        error!(
            BrokenPipe,
            "clang `{}` answers no bitcode for the {} unit: {cause}",
            options.clang,
            language.name()
        )
    })?;
    if !output.status.success() {
        bail!(
            InvalidInput,
            "clang `{}` stops at the {} unit `{}` with {}: {}",
            options.clang,
            language.name(),
            options.unit_name,
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end()
        )
    }
    match written {
        Ok(Ok(())) => Ok(output.stdout),
        Ok(Err(cause)) => bail!(
            BrokenPipe,
            "clang `{}` takes the {} unit only in part: {cause}",
            options.clang,
            language.name()
        ),
        Err(_) => bail!(
            BrokenPipe,
            "the thread writing the {} unit to clang `{}` stopped",
            language.name(),
            options.clang
        ),
    }
}

/// Implements one of the two C-family frontends, `$name`, reading
/// `$language`.
#[rustc_macro_transparency = "semiopaque"]
macro frontend($name:ident, $language:expr) {
    impl Frontend for $name {
        /// The representation this frontend builds.
        ///
        /// [`Translated`], the LLVM frontend's program, because clang writes
        /// the unit as LLVM bitcode and the LLVM frontend lowers it; it
        /// satisfies [`::polyasm_format::ir::Program`], which is the whole
        /// point of the bound.
        type Output = Translated;

        /// Answers the language this instantiation is generated for, so
        /// the two frontends the macro produces stand apart at run time as
        /// well as by type.
        #[inline]
        fn language(&self) -> Option<&str> {
            Some($language.name())
        }

        /// Runs clang over the unit, lowers the bitcode it wrote, and
        /// carries the PolyASM IR on into C code where the target setting
        /// asks.
        ///
        /// The language belongs to the macro, so a C frontend reads C and a
        /// C++ frontend reads C++: the two are separate types and the
        /// choice is made when the frontend is named.
        fn translate(&self, source: &[u8]) -> Result<Translated> {
            translate(Translating {
                options: &self.options,
                target: &self.target,
                bitcode: self.bitcode.as_deref(),
                language: $language,
                source,
            })
        }
    }
}

frontend!(CFrontend, Language::C);
frontend!(CxxFrontend, Language::Cxx);
