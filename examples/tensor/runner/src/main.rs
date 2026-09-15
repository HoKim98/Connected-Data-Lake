//! Linux no_std entrypoint for the builtin-backed tensor benchmark.
#![no_main]
#![no_std]
#![feature(generic_const_exprs)]
#![expect(incomplete_features, reason = "cross-crate tensor const expressions")]

#[allow(unused_attributes, unfulfilled_lint_expectations)]
#[path = "attention.rs"]
mod attention;
#[allow(unused_attributes, unfulfilled_lint_expectations)]
#[path = "bench.rs"]
mod benchmark;
#[cfg(feature = "example-gpu")]
#[allow(unused_attributes)]
#[path = "gpu.rs"]
mod gpu;
#[allow(unused_attributes, unfulfilled_lint_expectations)]
#[path = "import.rs"]
mod import;
#[allow(unused_attributes, unfulfilled_lint_expectations)]
#[path = "neural.rs"]
mod neural;
#[cfg(feature = "example-polytime")]
#[allow(dead_code, unused_attributes)]
#[path = "polytime.rs"]
mod polytime;
extern crate alloc;
#[allow(unused_attributes)]
#[path = "rtl.rs"]
mod rtl;
use alloc::{string::String, vec::Vec};
use core::ffi::{CStr, c_char};
use math::{decoder::Math, elementary::Portable};
pub use wasm_direct_core::math;
use wasm_direct_core::{alloc::LinuxAllocator, error::ErrorKind};
use wasm_direct_core::{path::PathBuf, result::Result};

#[global_allocator]
static ALLOCATOR: LinuxAllocator = LinuxAllocator::new();

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    wasm_direct_core::intrinsics::abort()
}

// The executable owns lang items; abort builds must not unwind into the
// runtime.
#[unsafe(no_mangle)]
extern "C" fn rust_eh_personality() -> ! {
    wasm_direct_core::intrinsics::abort()
}

async fn execute(arguments: &[&str]) -> Result<()> {
    use math::consts::*;
    let invalid =
        || wasm_direct_core::error::Error::from_kind(ErrorKind::InvalidData);
    #[cfg(feature = "example-gpu")]
    if let ["gpu", image, memory, output, device, ordinal, expected] = arguments
    {
        return gpu::run(gpu::Run {
            device: device.parse().map_err(|_| invalid())?,
            expected: expected.parse().map_err(|_| invalid())?,
            image: &PathBuf::try_from(*image)?,
            memory: &PathBuf::try_from(*memory)?,
            ordinal: ordinal.parse().map_err(|_| invalid())?,
            output: &PathBuf::try_from(*output)?,
        })
        .await;
    }
    if let ["rtl-prepare", memory, bench, hex, record, seed, expected] =
        arguments
    {
        return rtl::prepare(
            &PathBuf::try_from(*memory)?,
            &PathBuf::try_from(*bench)?,
            hex,
            record.parse().map_err(|_| invalid())?,
            seed.parse().map_err(|_| invalid())?,
            expected.parse().map_err(|_| invalid())?,
        )
        .await;
    }
    #[cfg(feature = "example-polytime")]
    if let ["polytime-inspect", image, output] = arguments {
        return polytime::inspect(
            &PathBuf::try_from(*image)?,
            &PathBuf::try_from(*output)?,
        )
        .await;
    }
    let encode_request = match arguments {
        [
            "qwen-encode-pieces",
            vocabulary,
            merges,
            result_path,
            pieces @ ..,
        ] => Some((*vocabulary, *merges, *result_path, pieces, None)),
        [
            "qwen-encode-text",
            vocabulary,
            merges,
            categories,
            result_path,
            text,
        ] => Some((
            *vocabulary,
            *merges,
            *result_path,
            core::slice::from_ref(text),
            Some(*categories),
        )),
        _ => None,
    };
    if let Some((vocabulary, merges, result_path, pieces, categories)) =
        encode_request
    {
        let categories = if let Some(path) = categories {
            let bytes =
                wasm_direct_core::fs::read(&PathBuf::try_from(path)?).await?;
            let document =
                core::str::from_utf8(&bytes).map_err(|_| invalid())?;
            let mut ranges = Vec::new();
            ranges.resize(document.lines().count(), None);
            Some(
                dynmodel::unicode::Categories::new(document, ranges)
                    .ok_or_else(invalid)?,
            )
        } else {
            None
        };
        let pieces: Vec<&str> = if let Some(categories) = &categories {
            pieces
                .iter()
                .flat_map(|piece| {
                    dynmodel::pretoken::Pieces::new(piece, |value| {
                        categories.classify(value)
                    })
                })
                .collect()
        } else {
            pieces.to_vec()
        };
        let bytes =
            wasm_direct_core::fs::read(&PathBuf::try_from(vocabulary)?).await?;
        let document = core::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let mut slots = Vec::new();
        slots.resize(QWEN_SMALL_VOCABULARY, None);
        let vocabulary = dynmodel::vocabulary::Vocabulary::new(document, slots)
            .ok_or_else(invalid)?;
        let merges_bytes =
            wasm_direct_core::fs::read(&PathBuf::try_from(merges)?).await?;
        let merges = dynmodel::merges::Merges::new(
            core::str::from_utf8(&merges_bytes).map_err(|_| invalid())?,
        )
        .ok_or_else(invalid)?;
        let mut merge_slots = Vec::new();
        let mut vocabulary_slots = Vec::new();
        vocabulary_slots.resize(vocabulary.len(), None);
        let vocabulary =
            vocabulary.index(vocabulary_slots).ok_or_else(invalid)?;
        merge_slots
            .resize(merges_bytes.split(|&byte| byte == b'\n').count(), None);
        let merges = merges.index(merge_slots).ok_or_else(invalid)?;
        let mut encoded = Vec::new();
        for piece in pieces {
            let mut workspace = Vec::new();
            workspace.resize(piece.len(), None);
            let spans = dynmodel::bpe::merge(
                piece.as_bytes(),
                &mut workspace,
                |left, right| merges.rank(left, right),
            )
            .ok_or_else(invalid)?;
            for span in spans {
                let span = span.as_ref().ok_or_else(invalid)?;
                let id = vocabulary
                    .find(&piece.as_bytes()[span.clone()])
                    .ok_or_else(invalid)?;
                encoded.extend_from_slice(
                    &u64::try_from(id).map_err(|_| invalid())?.to_le_bytes(),
                );
            }
        }
        let file = wasm_direct_core::fs::File::create(
            &PathBuf::try_from(result_path)?,
            false,
        )
        .await?;
        let result = file.write_all(&encoded[..]).await;
        file.close().await?;
        return result.map(|_| ());
    }
    if let ["qwen-decode", vocabulary, result_path, tokens @ ..] = arguments {
        let bytes =
            wasm_direct_core::fs::read(&PathBuf::try_from(*vocabulary)?)
                .await?;
        let document = core::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let mut slots = Vec::new();
        slots.resize(QWEN_SMALL_VOCABULARY, None);
        let vocabulary = dynmodel::vocabulary::Vocabulary::new(document, slots)
            .ok_or_else(invalid)?;
        let mut scratch = Vec::new();
        scratch.resize(document.len(), ZERO as u8);
        let mut decoded = Vec::new();
        for token in tokens {
            let id = token.parse().map_err(|_| invalid())?;
            let piece = vocabulary.get(id).ok_or_else(invalid)?;
            decoded.extend_from_slice(
                piece.decode_into(&mut scratch).ok_or_else(invalid)?,
            );
        }
        let file = wasm_direct_core::fs::File::create(
            &PathBuf::try_from(*result_path)?,
            false,
        )
        .await?;
        let result = file.write_all(&decoded[..]).await;
        file.close().await?;
        return result.map(|_| ());
    }
    #[cfg(feature = "example-polytime")]
    if let ["polytime", path, rest @ ..] = arguments {
        let (samples, memory) = match rest {
            [] => (ONE, None),
            [samples] => (samples.parse().map_err(|_| invalid())?, None),
            [samples, memory] => (
                samples.parse().map_err(|_| invalid())?,
                Some(PathBuf::try_from(*memory)?),
            ),
            _ => return Err(ErrorKind::InvalidInput.into()),
        };
        let path = PathBuf::try_from(*path)?;
        let measurements =
            polytime::run(&path, samples, memory.as_deref()).await?;
        if measurements.len() != BENCH_OPERATIONS * BENCH_SEEDS.len() {
            return Err(invalid());
        }
        core::hint::black_box(measurements);
        return Ok(());
    }
    #[cfg(feature = "example-polytime")]
    if let ["project", image, checkpoint] = arguments {
        let checkpoint =
            wasm_direct_core::fs::read(&PathBuf::try_from(*checkpoint)?)
                .await?;
        let input = core::array::from_fn(|i| (i + ONE) as f32);
        let payload = if checkpoint.starts_with(dynmodel::consts::GGUF_MAGIC) {
            dynmodel::gguf::Gguf::<{ dynmodel::consts::EXAMPLE_GUEST_TENSORS }, MATRIX_RANK>::new(&checkpoint)
                .ok_or_else(invalid)?.tensor::<MATRIX_RANK>("weight")
        } else {
            dynmodel::safetensors::Safetensors::new(&checkpoint)
                .and_then(|file| file.index::<{ dynmodel::consts::EXAMPLE_GUEST_TENSORS }, MATRIX_RANK>())
                .and_then(|index| index.tensor::<MATRIX_RANK>("weight"))
        }.ok_or_else(invalid)?;
        if payload.dimensions() != &[NN_CLASSES, NN_WIDTH] {
            return Err(invalid());
        }
        let mut expected = [F32_ZERO; NN_CLASSES];
        for (row, output) in expected.iter_mut().enumerate() {
            for (column, input) in input.iter().enumerate() {
                *output += *input
                    * payload
                        .weights()
                        .get(row * NN_WIDTH + column)
                        .ok_or_else(invalid)?;
            }
        }
        let actual =
            polytime::project(&PathBuf::try_from(*image)?, &checkpoint, &input)
                .await?;
        if actual != expected || actual.iter().any(|x| !x.is_finite()) {
            return Err(invalid());
        }
        core::hint::black_box(actual);
        return Ok(());
    }
    if let ["qwen-layer", checkpoint, index] = arguments {
        let index: usize = index.parse().map_err(|_| invalid())?;
        if index >= QWEN_SMALL_LAYERS {
            return Err(invalid());
        }
        let bytes =
            wasm_direct_core::fs::read(&PathBuf::try_from(*checkpoint)?)
                .await?;
        let mut source = dynmodel::safetensors::Safetensors::new(&bytes)
            .and_then(|file| file.index::<{ dynmodel::consts::EXAMPLE_TENSOR_CAPACITY }, MATRIX_RANK>())
            .ok_or_else(invalid)?;
        let layer = dynmodel::qwen3::layer::<
            QWEN_SMALL_WIDTH,
            QWEN_SMALL_HIDDEN,
            QWEN_SMALL_QUERIES,
            QWEN_SMALL_KEYS,
            QWEN_SMALL_HEAD,
            { dynmodel::consts::MODEL_NAME_BYTES },
            _,
        >(&mut source, index)
        .ok_or_else(invalid)?;
        let input = core::array::from_fn(|i| {
            (i % NN_WIDTH) as f32 / QWEN_SMALL_WIDTH as f32
        });
        let empty = math::attention::KeyValue {
            key: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
            value: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
        };
        let mut cache = math::attention::KvCache::new([empty; ONE]);
        let mut output = [F32_ZERO; QWEN_SMALL_WIDTH];
        layer
            .block()
            .ok_or_else(invalid)?
            .forward::<QUANT_BLOCK_ELEMENTS, _, _>(
                &input,
                &mut cache,
                &mut output,
                QWEN_RMS_EPSILON,
                QWEN_ROPE_BASE,
                &mut Portable,
            )
            .ok_or_else(invalid)?;
        if cache.len() != ONE || output.iter().any(|x| !x.is_finite()) {
            return Err(invalid());
        }
        #[cfg(feature = "tracing")]
        tracing::info!(index, "Qwen3 pretrained layer executed");
        #[cfg(feature = "tracing-debug")]
        tracing::debug!(?output, "Qwen3 layer output");
        core::hint::black_box(output);
        return Ok(());
    }
    let qwen_request = match arguments {
        ["qwen", checkpoint, result_path, tokens @ ..] => {
            Some((*checkpoint, *result_path, tokens, None))
        }
        ["qwen-generate", checkpoint, result_path, count, tokens @ ..] => {
            let count: usize = count.parse().map_err(|_| invalid())?;
            if count > QWEN_GENERATION_CAPACITY {
                return Err(invalid());
            }
            Some((*checkpoint, *result_path, tokens, Some(count)))
        }
        _ => None,
    };
    if let Some((checkpoint, result_path, token_text, generation)) =
        qwen_request
    {
        if token_text.is_empty() {
            return Err(invalid());
        }
        let tokens: Vec<usize> = token_text
            .iter()
            .map(|token| token.parse().map_err(|_| invalid()))
            .collect::<Result<_>>()?;
        let bytes =
            wasm_direct_core::fs::read(&PathBuf::try_from(checkpoint)?).await?;
        let mut source = dynmodel::safetensors::Safetensors::new(&bytes)
            .and_then(|file| file.index::<{ dynmodel::consts::EXAMPLE_TENSOR_CAPACITY }, MATRIX_RANK>())
            .ok_or_else(invalid)?;
        let embedding = source
            .tensor::<MATRIX_RANK>(dynmodel::consts::QWEN_EMBEDDING)
            .ok_or_else(invalid)?;
        let head =
            source.tensor::<MATRIX_RANK>(dynmodel::consts::QWEN_OUTPUT_HEAD);
        if embedding.dimensions() != &[QWEN_SMALL_VOCABULARY, QWEN_SMALL_WIDTH]
            || head
                .as_ref()
                .is_some_and(|head| head.dimensions() != embedding.dimensions())
        {
            return Err(invalid());
        }
        let head = head
            .as_ref()
            .map_or(embedding.weights(), |head| head.weights());
        let norm = source
            .tensor::<ONE>(dynmodel::consts::QWEN_FINAL_NORM)
            .ok_or_else(invalid)?;
        if norm.dimensions() != &[QWEN_SMALL_WIDTH] {
            return Err(invalid());
        }
        let mut final_norm = [F32_ZERO; QWEN_SMALL_WIDTH];
        norm.weights()
            .decode_into(&mut final_norm)
            .ok_or_else(invalid)?;
        let mut layers = Vec::new();
        for index in ZERO..QWEN_SMALL_LAYERS {
            layers.push(
                dynmodel::qwen3::layer::<
                    QWEN_SMALL_WIDTH,
                    QWEN_SMALL_HIDDEN,
                    QWEN_SMALL_QUERIES,
                    QWEN_SMALL_KEYS,
                    QWEN_SMALL_HEAD,
                    { dynmodel::consts::MODEL_NAME_BYTES },
                    _,
                >(&mut source, index)
                .ok_or_else(invalid)?,
            );
        }
        let blocks: Vec<_> = layers
            .iter()
            .map(|layer| layer.block().ok_or_else(invalid))
            .collect::<Result<_>>()?;
        let empty = math::attention::KeyValue {
            key: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
            value: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
        };
        let capacity = tokens
            .len()
            .checked_add(generation.unwrap_or(ZERO))
            .ok_or_else(invalid)?;
        let mut caches: Vec<_> = (ZERO..QWEN_SMALL_LAYERS)
            .map(|_| {
                math::attention::KvCache::new(alloc::vec![empty; capacity])
            })
            .collect();
        let mut predictions = Vec::new();
        let mut encoded = Vec::new();
        let start = wasm_direct_core::builtins::clock::wall_clock_now().await?;
        let mut step = |token| {
            math::block::Block::token::<
                QWEN_SMALL_VOCABULARY,
                QUANT_BLOCK_ELEMENTS,
                _,
                _,
                _,
                _,
            >(
                &blocks,
                embedding.weights(),
                head,
                Some(&final_norm),
                token,
                &mut caches,
                QWEN_RMS_EPSILON,
                QWEN_ROPE_BASE,
                &mut Portable,
            )
        };
        if let Some(limit) = generation {
            let generated = math::sampling::greedy::<
                QWEN_SMALL_VOCABULARY,
                QWEN_GENERATION_CAPACITY,
            >(
                &tokens, limit, Some(QWEN_STOP_TOKEN), &mut step
            )
            .ok_or_else(invalid)?;
            predictions.extend(generated.into_iter().flatten());
            for &token in &predictions {
                encoded.extend(
                    u64::try_from(token).map_err(|_| invalid())?.to_le_bytes(),
                );
            }
        } else {
            for token in tokens {
                let logits = step(token).ok_or_else(invalid)?;
                predictions
                    .push(math::sampling::argmax(&logits).ok_or_else(invalid)?);
                encoded.extend(
                    logits.iter().flat_map(|value| value.to_le_bytes()),
                );
            }
        }
        let elapsed_nanoseconds =
            wasm_direct_core::builtins::clock::wall_clock_now()
                .await?
                .as_nanosecond()
                .checked_sub(start.as_nanosecond())
                .filter(|time| *time >= ZERO as i128)
                .ok_or_else(invalid)?;
        let result_path = PathBuf::try_from(result_path)?;
        let file =
            wasm_direct_core::fs::File::create(&result_path, false).await?;
        let result = file.write_all(&encoded[..]).await;
        file.close().await?;
        result?;
        #[cfg(feature = "tracing")]
        tracing::info!(
            elapsed_nanoseconds,
            ?predictions,
            "Qwen3 full decoder executed"
        );
        core::hint::black_box((elapsed_nanoseconds, predictions));
        return Ok(());
    }
    let exp = |value| Portable.exp(value);
    if arguments.is_empty() {
        let measurements = benchmark::run().await.map_err(|_| invalid())?;
        if !measurements.iter().all(|sample| {
            sample.is_some_and(|sample| {
                !sample.name.is_empty()
                    && sample.elapsed_nanoseconds >= ZERO as i128
            })
        }) {
            return Err(invalid());
        }
        core::hint::black_box(measurements);
        let network = neural::run(None, exp).await.map_err(|_| invalid())?;
        if network.elapsed_nanoseconds < ZERO as i128
            || network.class.is_none()
            || network.logits.iter().any(|x| !x.is_finite())
        {
            return Err(invalid());
        }
        core::hint::black_box(network);
        core::hint::black_box(
            attention::run(exp).await.map_err(|_| invalid())?,
        );
    } else {
        let [checkpoint, input, external @ ..] = arguments else {
            return Err(ErrorKind::InvalidInput.into());
        };
        let checkpoint = PathBuf::try_from(*checkpoint)?;
        let input = PathBuf::try_from(*input)?;
        let files = external
            .iter()
            .map(|mapping| {
                let (name, path) =
                    mapping.split_once('=').ok_or_else(invalid)?;
                Ok((String::from(name), PathBuf::try_from(path)?))
            })
            .collect::<Result<Vec<_>>>()?;
        let files: Vec<_> = files
            .iter()
            .map(|(name, path)| (name.as_str(), &**path))
            .collect();
        let result = import::run(&checkpoint, &input, &files, exp)
            .await
            .map_err(|_| invalid())?;
        if result.elapsed_nanoseconds < ZERO as i128
            || result.logits.iter().any(|x| !x.is_finite())
        {
            return Err(invalid());
        }
        core::hint::black_box(result);
    }
    Ok(())
}

/// # Safety
/// Called by the platform startup code with its live NUL-terminated argv array.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main(argc: i32, argv: *const *const c_char) -> i32 {
    wasm_direct_core::entrypoint(|| {
        let Some(count) = usize::try_from(argc)
            .ok()
            .filter(|count| *count >= math::consts::ONE)
        else {
            return math::consts::ONE as i32;
        };
        // SAFETY: the C entrypoint contract supplies `argc` live argv pointers.
        let arguments = unsafe { core::slice::from_raw_parts(argv, count) };
        let arguments = arguments
            .iter()
            .skip(math::consts::ONE)
            .map(|&argument| {
                // SAFETY: each argv entry is a live NUL-terminated string.
                unsafe { CStr::from_ptr(argument) }.to_str()
            })
            .collect::<core::result::Result<Vec<_>, _>>();
        let Ok(arguments) = arguments else {
            return math::consts::ONE as i32;
        };
        match wasm_direct_core::try_block_on(execute(&arguments)) {
            Ok(()) => math::consts::ZERO as i32,
            Err(_) => math::consts::ONE as i32,
        }
    })
}
