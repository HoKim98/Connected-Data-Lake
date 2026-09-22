//! Prints the pointer width a `.poly` container's executable section answers.
//!
//! The width is not a field of the format. It is what
//! [`polyasm_format::executable::Image::pointer_width`] derives from the
//! closed syscall table, and it is also the first thing `verify` asks for, so
//! an image whose registered imports answer no width is refused before any
//! body is walked. This runs that one reading against a container on disk and
//! says which of the two answers came back, so the question a gateway settles
//! silently is one a person can put to a file.
//!
//! Every failure answers as a value and leaves through [`ExitCode`]. Nothing
//! here unwraps: a container that does not decode is the ordinary outcome
//! this exists to report, not a fault of the program reading it.

use std::{
    env,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use polyasm_format::{
    SectionKind, Spanned, decode_container, decode_sections,
    executable::{self, Image},
    syscall::PointerWidth,
};

/// What this program can answer instead of a width.
enum Refusal {
    /// No container path stood on the command line.
    NoPath,
    /// The file did not open or did not read.
    Unreadable { path: PathBuf, reason: String },
    /// The envelope, the section table or the executable did not decode.
    Undecodable { path: PathBuf, reason: String },
    /// The payload opens with domain records this crate cannot measure past.
    Domained { path: PathBuf, sources: u32 },
    /// The container carries no PolyASM executable section.
    NoExecutable { path: PathBuf },
}

impl Refusal {
    /// Returns the sentence this refusal is reported as.
    fn stated(&self) -> String {
        match self {
            Self::NoPath => {
                "usage: pointer-width <container.poly>".to_owned()
            }
            Self::Unreadable { path, reason } => {
                format!("{} does not read: {reason}", path.display())
            }
            Self::Undecodable { path, reason } => {
                format!("{} does not decode: {reason}", path.display())
            }
            Self::Domained { path, sources } => format!(
                "{} opens with {sources} domain record(s), whose byte length \
                 the envelope does not carry",
                path.display()
            ),
            Self::NoExecutable { path } => format!(
                "{} carries no PolyASM executable section",
                path.display()
            ),
        }
    }
}

/// Reads one container and answers the image its executable section holds.
fn image_of(path: &Path) -> Result<Image, Refusal> {
    let bytes = fs::read(path).map_err(|reason| Refusal::Unreadable {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    })?;
    let view =
        decode_container(&bytes).map_err(|reason| Refusal::Undecodable {
            path: path.to_path_buf(),
            reason: reason.to_string(),
        })?;
    let table = match view.spanned() {
        Spanned::Table { sections } => sections,
        Spanned::Domained { sources, .. } => {
            return Err(Refusal::Domained {
                path: path.to_path_buf(),
                sources,
            });
        }
    };
    let sections =
        decode_sections(table).map_err(|reason| Refusal::Undecodable {
            path: path.to_path_buf(),
            reason: reason.to_string(),
        })?;
    let executable = sections
        .iter()
        .find(|section| {
            section.standardized_kind() == SectionKind::PolytimeExecutable
        })
        .ok_or_else(|| Refusal::NoExecutable {
            path: path.to_path_buf(),
        })?;
    executable::decode(executable).map_err(|reason| Refusal::Undecodable {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    })
}

/// Prints every registered import beside the width the image answers.
fn report(path: &Path, image: &Image) {
    println!("container      {}", path.display());
    println!("records        {}", image.functions().len());
    println!("data objects   {}", image.data().len());
    match image.entry() {
        Some(entry) => println!("entry record   {entry}"),
        None => println!("entry record   none"),
    }
    let imports: Vec<_> = image
        .functions()
        .iter()
        .filter_map(|function| {
            function.syscall_id().map(|id| (id, function))
        })
        .collect();
    println!("syscall imports {}", imports.len());
    for (id, function) in &imports {
        let declared = polyasm_format::syscall::by_id(*id)
            .map_or("no entry in the closed table", |descriptor| {
                descriptor.name()
            });
        println!(
            "  id {id:>3}  {declared}\n           params {:?}\n           \
             returns {:?}\n           symbol {}",
            function
                .params()
                .iter()
                .map(|param| param.ty)
                .collect::<Vec<_>>(),
            function
                .returns()
                .iter()
                .map(|param| param.ty)
                .collect::<Vec<_>>(),
            function.name(),
        );
    }
    match image.pointer_width() {
        Some(PointerWidth::Bits32) => {
            println!("image_pointer_width  Bits32")
        }
        Some(PointerWidth::Bits64) => {
            println!("image_pointer_width  Bits64")
        }
        None => println!(
            "image_pointer_width  none — verify answers PolyASM wire \
             InvalidType"
        ),
    }
}

fn main() -> ExitCode {
    let Some(path) = env::args_os().nth(1).map(PathBuf::from) else {
        eprintln!("{}", Refusal::NoPath.stated());
        return ExitCode::FAILURE;
    };
    match image_of(&path) {
        Ok(image) => {
            report(&path, &image);
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            println!("container      {}", path.display());
            println!("{}", refusal.stated());
            ExitCode::FAILURE
        }
    }
}
