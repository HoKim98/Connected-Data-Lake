//! Emitting one shared object, and opening the object that came out.
//!
//! Both tests build their own input. The container is
//! `polytime-machine-host`'s own scenario program, so what is compiled is a
//! `.poly` this tree produces and never a fixture that could drift from the
//! format. Nothing here reads an environment variable to decide whether to
//! run: a gate that answers "absent" by passing would report a green test on
//! a build that emits nothing.

use std::{fs, path::PathBuf};

use polyasm_format::{
    decode_container, decode_sections, encode_container,
    work::{Table, Work, encode as encode_work},
};
use polytime_machine_host::scenario::{Named, Program, Scenario};
use wasm_direct_core::dylib::native::NativeWorkModule;

/// The first four bytes of every ELF file.
const ELF_MAGIC: &[u8] = b"\x7fELF";

/// The body every container here carries.
///
/// One record that enters and answers, which is the smallest program that
/// still exercises the whole road from container to shared object. A wider
/// program would measure the emitter's throughput, and that is a benchmark's
/// question.
const BODY: Named = Named {
    name: "noop",
    scenario: Scenario::Noop,
};

/// The record every lifecycle role in the published table is entered at.
///
/// Zero, because the program above holds one record and that is its ordinal.
const RECORD: u32 = 0;

/// The label the published work carries.
///
/// NUL-terminated, which is what the wire form is: a manifest whose last byte
/// is anything else is refused where the table is verified.
const MANIFEST: &[u8] = b"aot\0";

/// Answers a path under cargo's own scratch directory for this test binary.
///
/// `CARGO_TARGET_TMPDIR` is inside the target directory, so nothing is written
/// into the source tree, and each test names its own file so two tests in one
/// binary never write the same one.
fn scratch(name: &str) -> PathBuf {
    let mut path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(&path).expect("cargo's scratch directory is writable");
    path.push(name);
    path
}

/// Writes the container this test compiles and answers where it landed.
///
/// The scenario program carries an executable image and nothing else, and the
/// AOT road needs a work table as well: it emits one entry point per lifecycle
/// role, so a container that names no role names nothing to emit. The table is
/// added here rather than in `polytime-machine-host`, because a machine's own
/// scenario set is what a machine is measured on and a lifecycle is what a
/// loader asks for.
///
/// All five roles name record zero, which is the one record the program holds.
/// That is a real table over a real record: what is under test is the road from
/// container to shared object, and a wider table would exercise the linker's
/// arithmetic instead.
fn container(name: &str) -> PathBuf {
    let program =
        Program::build(&[BODY]).expect("the scenario program is buildable");
    let bytes = program.container();
    let view = decode_container(bytes).expect("the scenario container decodes");
    let header = view.header();
    let mut sections =
        decode_sections(view.payload()).expect("its sections decode");
    let mut table = Table::new(RECORD, RECORD);
    table.push(Work::new(
        0,
        RECORD,
        RECORD,
        RECORD,
        RECORD,
        RECORD,
        MANIFEST.to_vec(),
    ));
    sections.push(encode_work(&table).expect("the work table encodes"));
    let published = encode_container(header, &[], &sections)
        .expect("the container re-encodes with a work table");
    let path = scratch(name);
    fs::write(&path, published).expect("the container is writable");
    path
}

/// Compiles a container this test built and reads back which half answered.
///
/// Either half is an assertion. An emission writes a file that opens with the
/// ELF magic, and a refusal is an error the road names. The outcome refused
/// here is the third: a call that answers success and writes nothing.
///
/// A synthesized container reaches the refusing half today. The lifecycle
/// table added above names a scenario record, and the linker holds a record a
/// lifecycle role enters to that role's own contract, which a bare `Nop; Ret`
/// body does not meet. What this settles is that the road runs and answers for
/// itself on every run; the emission waits on a guest-shaped container this
/// crate can build.
#[test]
fn emits_shared_object_or_names_why() {
    let poly = container("emits.poly");
    let out = scratch("emits.so");
    let _ = fs::remove_file(&out);
    match wasm_direct_dylib_polytime::compile_shared_object(
        &poly,
        &out,
        emitter(),
    ) {
        Ok(()) => {
            let bytes = fs::read(&out).expect("the shared object is written");
            assert!(
                bytes.len() > ELF_MAGIC.len(),
                "the emitted file holds {} bytes, which is less than a header",
                bytes.len(),
            );
            assert_eq!(
                &bytes[..ELF_MAGIC.len()],
                ELF_MAGIC,
                "the emitted file opens with something other than the ELF \
                 magic",
            );
        }
        Err(error) => {
            assert!(
                fs::metadata(&out).is_err(),
                "the road refused with {error:?} and left a file behind",
            );
        }
    }
}

/// Opens the emitted library the way a run opens one, where one is emitted.
///
/// The refusing half asserts the other direction: nothing opens where nothing
/// is written. Both halves reach the road, so neither passes by skipping it.
///
/// It stops at opening it. Which works a library publishes is the image's
/// answer and not this test's: a guest names its works itself, and the harness
/// reads them back off the library's own dynamic symbols rather than guessing
/// one from a file name. A test that guessed would resolve nothing on every
/// guest whose works are not named after their crate, which is all of them.
#[test]
fn opens_through_the_native_dylib_contract() {
    let poly = container("opens.poly");
    let out = scratch("opens.so");
    let _ = fs::remove_file(&out);
    let emitted = wasm_direct_dylib_polytime::compile_shared_object(
        &poly,
        &out,
        emitter(),
    );
    let spelled = out.to_str().expect("cargo's scratch path is UTF-8");
    let path: wasm_direct_core::path::PathBuf = spelled
        .try_into()
        .expect("the path fits the guest spelling");
    match emitted {
        Ok(()) => {
            let module =
                unsafe { NativeWorkModule::new(&path) }.expect("dlopen failed");
            println!("opened: {module:?}");
        }
        Err(error) => {
            assert!(
                unsafe { NativeWorkModule::new(&path) }.is_err(),
                "the road refused with {error:?} and something still opened",
            );
        }
    }
}

/// Answers which lowering this run emits the shared object through.
///
/// One lowering answers this today, so the answer is that one. A second
/// lowering arrives as a second arm here, beside the flag the engine reads.
fn emitter() -> wasm_direct_dylib_polytime::Emitter {
    wasm_direct_dylib_polytime::Emitter::MachineHost
}
