//! Selects inspection images from a CNV1 namespace and prepares model inputs
//! through a WebAssembly image-processing guest.

use std::{
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::{Path, PathBuf},
    time::Instant,
};

use clap::Parser;
use wasm_direct_core::{
    RuntimeBuilder,
    dylib::{
        handle::{GuestWorkHandleExt, TypedGuestWork},
        wasmtime::{WasmWorkTemplate, WasmtimeEngineBuilder},
    },
    primitive::{Primitive, ShortPrimitive, U64Primitive},
    runtime::LocalRuntime,
};
use wasm_direct_example_web::{
    Client,
    demo::NvmeDemo,
    json::{self, Value, json},
    workspace::Workspace,
};
use wasm_direct_example_web_converged_nvme_websocket::{
    Namespace, protocol::*,
};

/// Selects a dataset and the image-processing module applied to it.
#[derive(Parser)]
struct Args {
    /// Dataset category directory holding the MVTec AD split directories and
    /// ground_truth.
    #[arg(long)]
    dataset: PathBuf,
    /// Fresh directory receiving tensors, masks, previews, and the manifest.
    #[arg(long)]
    output: PathBuf,
    /// Dataset split directory to select, or all of them.
    #[arg(long, default_value = "all")]
    split: String,
    /// Select one category such as good, broken_large, or contamination.
    #[arg(long)]
    class: Option<String>,
    /// Select at most this many images in each split and category.
    #[arg(long)]
    limit_per_class: Option<usize>,
    /// Width of each model input.
    #[arg(long, default_value_t = 224, value_parser = clap::value_parser!(u32).range(1..=2048))]
    width: u32,
    /// Height of each model input.
    #[arg(long, default_value_t = 224, value_parser = clap::value_parser!(u32).range(1..=2048))]
    height: u32,
    /// CNV1 backend executable.
    #[arg(long, env = "EXAMPLE_CNV1_RUNNER")]
    runner: Option<PathBuf>,
    /// WebAssembly module implementing CNV1.
    #[arg(long, env = "EXAMPLE_CNV1_MODULE")]
    module: Option<PathBuf>,
    /// WebAssembly module implementing PNG image preparation.
    #[arg(long, env = "EXAMPLE_IMAGE_MODULE")]
    image_module: Option<PathBuf>,
    /// Cargo executable used for required release builds.
    #[arg(long, env = "CARGO", default_value = "cargo")]
    cargo: PathBuf,
    /// Directory of shared Cargo output.
    #[arg(long, env = "CARGO_TARGET_DIR", default_value = "target")]
    target_dir: PathBuf,
    /// Directory receiving temporary example inputs.
    #[arg(long, env = "EXAMPLE_DATA_ROOT")]
    data_root: Option<PathBuf>,
    /// Retain the populated storage namespace with the output.
    #[arg(long)]
    keep_namespace: bool,
    /// Runtime driving guest socket access.
    #[command(flatten)]
    runtime: RuntimeBuilder,
    /// Engine executing the image preparation module.
    #[command(flatten)]
    engine: WasmtimeEngineBuilder,
}

/// A selected product image and its annotation.
struct Selected {
    id: String,
    path: PathBuf,
    split: String,
    class: String,
    mask: Option<PathBuf>,
}

/// One PNG stored in aligned CNV1 blocks.
struct Stored {
    lba: u64,
    blocks: u32,
    bytes: usize,
}

/// Owns the connection whose CNV1 response reader runs inside the image guest.
struct InputConnection {
    client: Client,
    nsid: u32,
    next_id: u32,
}

/// Reads stable image ordering within the requested dataset selection.
fn selected(args: &Args) -> io::Result<Vec<Selected>> {
    let mut images = Vec::new();
    let mut splits = fs::read_dir(&args.dataset)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    splits.retain(|path| path.is_dir() && !path.ends_with("ground_truth"));
    splits.sort();
    for directory in splits {
        let split = directory
            .file_name()
            .ok_or_else(|| io::Error::other("split name"))?
            .to_string_lossy()
            .into_owned();
        if args.split != "all" && args.split != split {
            continue;
        }
        let mut classes = fs::read_dir(&directory)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        classes.sort();
        for directory in classes.into_iter().filter(|path| path.is_dir()) {
            let class = directory
                .file_name()
                .ok_or_else(|| io::Error::other("category name"))?
                .to_string_lossy()
                .into_owned();
            if args.class.as_ref().is_some_and(|value| value != &class) {
                continue;
            }
            let mut paths = fs::read_dir(&directory)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<io::Result<Vec<_>>>()?;
            paths.retain(|path| {
                path.extension().is_some_and(|value| value == "png")
            });
            paths.sort();
            if let Some(limit) = args.limit_per_class {
                paths.truncate(limit);
            }
            for path in paths {
                let stem = path
                    .file_stem()
                    .ok_or_else(|| io::Error::other("image name"))?
                    .to_string_lossy()
                    .into_owned();
                let mask = args
                    .dataset
                    .join("ground_truth")
                    .join(&class)
                    .join(format!("{stem}_mask.png"));
                images.push(Selected {
                    id: format!("{split}_{class}_{stem}"),
                    path,
                    split: split.clone(),
                    class: class.clone(),
                    mask: mask.is_file().then_some(mask),
                });
            }
        }
    }
    if images.is_empty() {
        return Err(io::Error::other("selection contains zero PNG images"));
    }
    Ok(images)
}

/// Imports original PNG bytes into a fresh storage namespace.
fn store(ns: &mut Namespace, path: &Path, lba: &mut u64) -> io::Result<Stored> {
    let mut data = fs::read(path)?;
    let bytes = data.len();
    data.resize(bytes.div_ceil(4096) * 4096, 0);
    let blocks = u32::try_from(data.len() / 4096).map_err(io::Error::other)?;
    let start = *lba;
    for chunk in data.chunks(MAX_DATA) {
        let count =
            u32::try_from(chunk.len() / 4096).map_err(io::Error::other)?;
        ns.exchange(WRITE, *lba, count, chunk)?;
        *lba += u64::from(count);
    }
    Ok(Stored {
        lba: start,
        blocks,
        bytes,
    })
}

/// Lends the namespace descriptor and source range to one image guest.
fn preprocess(
    template: &WasmWorkTemplate<u32>,
    runtime: &LocalRuntime,
    source: &mut InputConnection,
    stored: &Stored,
    width: u32,
    height: u32,
    mode: u32,
) -> io::Result<(Vec<u8>, Value)> {
    let (guest_side, mut host_side) = UnixStream::pair()?;
    let length = u32::try_from(stored.bytes).map_err(io::Error::other)?;
    if length == 0 || length.div_ceil(4096) != stored.blocks {
        return Err(io::Error::other(
            "PNG source requires its complete block range",
        ));
    }
    let next_id = source
        .next_id
        .checked_add(
            stored
                .blocks
                .div_ceil(u32::from_usize_or_max(MAX_DATA / 4096)),
        )
        .ok_or_else(|| io::Error::other("CNV1 request ID range exhausted"))?;
    let metadata = [
        stored.lba,
        u64::from(stored.blocks),
        u64::from(length),
        u64::from(source.nsid),
        u64::from(source.next_id),
        u64::from(width),
        u64::from(height),
        u64::from(mode),
    ];
    std::thread::scope(|scope| {
        let transfer = scope.spawn(move || -> io::Result<_> {
            let mut ready = [0; 20];
            host_side.read_exact(&mut ready)?;
            let input_ready = Instant::now();
            let mut output = Vec::new();
            host_side.read_to_end(&mut output)?;
            Ok((output, ready, input_ready))
        });
        let outcome: wasm_direct_core::result::Result<(
            u32,
            u128,
            Instant,
            u128,
        )> = runtime.block_on(async {
            let start = Instant::now();
            let mut guest: TypedGuestWork<(i32, i32, u32), u32, _> =
                template.instantiate()?.typed()?;
            let (metadata, _) = guest.alloc(metadata)?;
            let instance_ns = start.elapsed().as_nanos();
            let start = Instant::now();
            let bytes = guest(
                source.client.as_raw_fd(),
                guest_side.as_raw_fd(),
                metadata,
            )
            .await?;
            Ok((bytes, instance_ns, start, start.elapsed().as_nanos()))
        });
        if let Err(error) = guest_side.shutdown(Shutdown::Both) {
            ::wasm_direct_core::tracing::warn!(
                "failed to shut the guest socket down: {error}"
            );
        }
        let transferred = transfer.join();
        let (bytes, instance_ns, execution_start, guest_ns) =
            outcome.map_err(io::Error::other)?;
        let (output, ready, input_ready) = transferred
            .map_err(|_| io::Error::other("image transfer thread ended"))??;
        if output.len().to_u64() != u64::from(bytes)
            || output.get(..4) != Some(b"CIMG")
            || ready[..4] != *b"CINP"
            || ready[4..8] != length.to_le_bytes()
            || ready[8..16] != (u64::from(stored.blocks) * 4096).to_le_bytes()
            || ready[16..20] != (next_id - 1).to_le_bytes()
        {
            return Err(io::Error::other(
                "guest input completion or model output differs from its range",
            ));
        }
        let input_ready_ns = input_ready
            .saturating_duration_since(execution_start)
            .as_nanos();
        source.next_id = next_id;
        Ok((
            output,
            json!({
                "guestInstantiationNs":instance_ns,"guestInputReadyNs":input_ready_ns,
                "guestExecutionNs":guest_ns,"guestInputBytes":length,
                "cnv1PayloadBytes":u64::from(stored.blocks)*4096,
                "firstRequestId":metadata[4],"lastRequestId":next_id-1,
                "hostInputStagingBytes":0,
            }),
        ))
    })
}

/// Writes a contiguous little-endian NumPy array with the guest's payload.
fn numpy(
    path: &Path,
    shape: &str,
    dtype: &str,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = format!(
        "{{'descr': '{dtype}', 'fortran_order': False, 'shape': {shape}, }}"
    );
    let padding = (64 - (10 + header.len() + 1) % 64) % 64;
    header.extend(std::iter::repeat_n(' ', padding));
    header.push('\n');
    let length = u16::try_from(header.len()).map_err(io::Error::other)?;
    let mut file = fs::File::create(path)?;
    file.write_all(b"\x93NUMPY\x01\x00")?;
    file.write_all(&length.to_le_bytes())?;
    file.write_all(header.as_bytes())?;
    file.write_all(payload)
}

/// Imports the selection, executes its guest, and exports model-ready arrays.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    #[cfg(feature = "tracing")]
    wasm_direct_core::edma::EDMABuilder::observe(
        args.runtime.edma.openark.clone(),
    );
    let images = selected(&args)?;
    let workspace = Workspace::new(
        args.cargo.clone(),
        &args.target_dir,
        args.data_root.clone(),
    );
    let image_module = match args.image_module.as_ref() {
        Some(path) => path.clone(),
        None => workspace.wasm(
            "web/converged-image",
            "wasm_direct_example_web_converged_image_guest",
        )?,
    };
    let storage_module = match args.module.as_ref() {
        Some(path) => path.clone(),
        None => NvmeDemo::module(&workspace)?,
    };
    let runner = match args.runner.as_ref() {
        Some(path) => path.clone(),
        None => NvmeDemo::runner(&workspace)?,
    };
    ::wasm_direct_core::tracing::info!(
        "{}",
        json!({
            "event":"preparation-start","dataset":args.dataset,"output":args.output,
            "processingRuntime":"Wasmtime","processingEdma":args.runtime.edma.edma_kind.to_string(),
            "processingModule":image_module,"storageModule":storage_module,
            "imageCount":images.len(),"width":args.width,"height":args.height,
        })
    );
    fs::create_dir(&args.output)?;
    for directory in ["tensors", "masks", "previews"] {
        fs::create_dir(args.output.join(directory))?;
    }
    let capacity = images
        .iter()
        .flat_map(|image| std::iter::once(&image.path).chain(image.mask.iter()))
        .try_fold(0u64, |sum, path| -> io::Result<u64> {
            Ok(sum + fs::metadata(path)?.len().div_ceil(4096) * 4096)
        })?
        .max(16 * 1024 * 1024);
    let namespace_path = args.output.join("namespace.bin");
    let backend = NvmeDemo::spawn_sized(
        &runner,
        &storage_module,
        &namespace_path,
        2,
        Some(capacity),
    )?;
    let storage_runtime: Value = json::from_slice(&fs::read(
        namespace_path.with_extension("listening.json"),
    )?)?;
    ::wasm_direct_core::tracing::info!(
        "{}",
        json!({"event":"storage-ready","runtime":storage_runtime})
    );
    let mut ns =
        Namespace::connect(&backend.address, backend.nsid, backend.block_size)?;
    let import_start = Instant::now();
    let mut lba = 0;
    let mut stored = Vec::new();
    for image in &images {
        let picture = store(&mut ns, &image.path, &mut lba)?;
        let annotation = image
            .mask
            .as_ref()
            .map(|path| store(&mut ns, path, &mut lba))
            .transpose()?;
        stored.push((picture, annotation));
    }
    ns.exchange(FLUSH, 0, 0, &[])?;
    let import_ns = import_start.elapsed().as_nanos();
    drop(ns);
    if backend.block_size != 4096 {
        return Err("image namespace requires 4096-byte blocks".into());
    }
    let mut source = InputConnection {
        client: Client::connect(
            &backend.address,
            "/nvme",
            Some("converged-nvme-v1"),
        )?,
        nsid: backend.nsid,
        next_id: 1,
    };
    let preparation = Instant::now();
    let engine = args.engine.build().map_err(io::Error::other)?;
    let module = engine
        .load_bytes::<u32>(&fs::read(&image_module)?)
        .map_err(io::Error::other)?;
    let template = module
        .get("converged-image".into(), "preprocess".into())
        .map_err(io::Error::other)?;
    let preparation_ns = preparation.elapsed().as_nanos();
    let runtime = args
        .runtime
        .clone()
        .build_local()
        .map_err(io::Error::other)?;
    let mut records = Vec::new();
    let pixels = args.width.to_usize() * args.height.to_usize();
    for (image, (picture, annotation)) in images.iter().zip(&stored) {
        let (output, stages) = preprocess(
            &template,
            &runtime,
            &mut source,
            picture,
            args.width,
            args.height,
            0,
        )?;
        if output.len() != 24 + pixels * 15 {
            return Err("image tensor has an unexpected payload length".into());
        }
        let source_width = u32::from_le_bytes(output[4..8].try_into()?);
        let source_height = u32::from_le_bytes(output[8..12].try_into()?);
        let tensor_path = format!("tensors/{}.npy", image.id);
        numpy(
            &args.output.join(&tensor_path),
            &format!("(3, {}, {})", args.height, args.width),
            "<f4",
            &output[24 + pixels * 3..],
        )?;
        let preview_path = format!("previews/{}.ppm", image.id);
        let mut preview = fs::File::create(args.output.join(&preview_path))?;
        write!(preview, "P6\n{} {}\n255\n", args.width, args.height)?;
        preview.write_all(&output[24..24 + pixels * 3])?;
        let mut mask_path = Value::Null;
        let mut mask_stages = Value::Null;
        if let Some(annotation) = annotation {
            let (output, stages) = preprocess(
                &template,
                &runtime,
                &mut source,
                annotation,
                args.width,
                args.height,
                1,
            )?;
            if output.len() != 24 + pixels {
                return Err(
                    "annotation mask has an unexpected payload length".into()
                );
            }
            let path = format!("masks/{}.npy", image.id);
            numpy(
                &args.output.join(&path),
                &format!("({}, {})", args.height, args.width),
                "|u1",
                &output[24..],
            )?;
            mask_stages = stages;
            mask_path = json!(path);
        }
        let record = json!({
            "id":image.id,"split":image.split,"class":image.class,
            "anomalous":image.class != "good","source":image.path,
            "sourceMask":image.mask,"sourceBytes":picture.bytes,
            "sourceWidth":source_width,"sourceHeight":source_height,
            "tensor":tensor_path,"preview":preview_path,"mask":mask_path,
            "storageLba":picture.lba,"storageBlocks":picture.blocks,
            "stages":stages,"maskStages":mask_stages,
        });
        ::wasm_direct_core::tracing::info!(
            "{}",
            json!({"event":"image-ready","id":image.id,"tensor":tensor_path,"sourceBytes":picture.bytes})
        );
        records.push(record);
    }
    let manifest = json!({
        "dataset":args.dataset,"selection":{"split":args.split,"class":args.class,"limitPerClass":args.limit_per_class},
        "images":records,"imageCount":records.len(),
        "shape":[3,args.height,args.width],"dtype":"float32","layout":"CHW",
        "normalization":"bilinear RGB values divided by 255; range [0,1]",
        "resize":"half-pixel centers, bilinear interpolation, clamped source coordinates",
        "annotationResize":"nearest neighbor, binary uint8 values 0 and 1",
        "processingRuntime":"Wasmtime","processingTarget":"wasm32-unknown-unknown",
        "processingModule":image_module,"processingEdma":args.runtime.edma.edma_kind.to_string(),
        "storageTransport":"CNV1 over WebSocket","storageBackend":"dedicated buffered file",
        "inputDelivery":"CNV1 READ response payload received directly into a fixed guest allocation; guest PNG decoding consumes the original image length",
        "inputOwnership":"Host owns the connected socket and source-range metadata; one guest reader owns every response through completion",
        "hostInputStagingBytes":0,
        "hostInputStagingBasis":"Code-path buffer policy for preprocessing READ input; namespace population uses storageImportNs",
        "stageScopes":{
            "guestInstantiationNs":"Wasmtime instance creation and source-range metadata allocation",
            "guestInputReadyNs":"Guest entry through host observation of the input-ready marker; includes guest allocation, CNV1 requests, frame parsing, all padded READ payload bytes, marker delivery and host scheduling",
            "guestExecutionNs":"Guest entry through CNV1 input, PNG decoding, resize, normalization and result-socket transmission",
            "timingRelation":"Input-ready observation and guest execution are overlapping measurements reported independently",
        },
        "storageAddress":backend.address,"storageCapacity":capacity,
        "storageRuntime":storage_runtime,
        "storageImportNs":import_ns,"modulePreparationNs":preparation_ns,
    });
    fs::write(
        args.output.join("manifest.json"),
        json::to_vec_pretty(&manifest)?,
    )?;
    drop(source);
    drop(backend);
    if !args.keep_namespace {
        fs::remove_file(&namespace_path)?;
    }
    ::wasm_direct_core::tracing::info!(
        "{}",
        json!({"event":"dataset-ready","images":records.len(),"manifest":args.output.join("manifest.json")})
    );
    Ok(())
}
