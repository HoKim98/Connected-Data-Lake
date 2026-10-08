//! Transcribes a WAV file chunk by chunk and writes every closed sentence
//! with the second its heard window ends at.

use std::{
    fs::File,
    io::{self, BufWriter, Write},
    path::PathBuf,
};

use clap::Parser;
use hound::WavReader;
use wasm_direct_transcriber_rt::asr::{
    AutomaticSpeechRecognition, AutomaticSpeechRecognitionDevice,
    AutomaticSpeechRecognitionOptions,
};

/// The command line of the transcriber.
#[derive(Debug, Parser)]
struct Args {
    /// The WAV file to transcribe.
    #[arg(value_name = "PATH")]
    audio: PathBuf,

    /// The samples the recognizer takes at a time.
    #[arg(
        long,
        default_value_t = AutomaticSpeechRecognitionOptions::default_chunk_size()
    )]
    chunk_size: u64,

    /// The device whisper runs on: `cpu` or `gpu:<index>`.
    #[arg(short = 'd', long)]
    device: AutomaticSpeechRecognitionDevice,

    /// The file the transcript lands in.
    #[arg(
        short = 'o',
        long,
        value_name = "PATH",
        default_value = "/dev/stdout"
    )]
    output: PathBuf,

    /// Wraps every word in `<` and `>`.
    #[arg(short = 'v', long)]
    verbose: bool,

    /// The whisper model file.
    #[arg(short = 'm', long, value_name = "PATH")]
    whisper_model: String,
}

fn main() -> io::Result<()> {
    let Args {
        audio,
        chunk_size,
        device,
        output,
        verbose,
        whisper_model,
    } = Args::parse();

    // Create a new ASR state
    let mut state = AutomaticSpeechRecognition::builder()
        .chunk_size(chunk_size)
        .device(device)
        .whisper_model_path(whisper_model)
        .build()?;

    // Open the audio file and the transcript
    let mut samples = WavReader::open(&audio)
        .map_err(io::Error::other)?
        .into_samples::<f32>();
    let mut output = BufWriter::new(File::create(output)?);

    // Execute ASR, one chunk per step
    let chunk_size = usize::try_from(chunk_size).map_err(io::Error::other)?;
    let mut chunk = Vec::with_capacity(chunk_size);
    let mut sentence = String::new();
    loop {
        chunk.clear();
        for sample in samples.by_ref().take(chunk_size) {
            chunk.push(sample.map_err(io::Error::other)?);
        }
        if chunk.is_empty() {
            break;
        }

        // A step answers `Some` once it closes a segment
        let Some(step) = state.forward(&chunk)? else {
            continue;
        };

        // `t1` counts milliseconds
        let seconds = step.t1.div_euclid(1_000);
        let millis = step.t1.rem_euclid(1_000);

        // Write the sentence
        sentence.clear();
        for word in step.segments.iter().flat_map(|s| &s.words) {
            if verbose {
                sentence.push('<');
                sentence.push_str(&word.text);
                sentence.push('>');
            } else {
                sentence.push_str(&word.text);
            }
        }
        writeln!(output, "[{seconds:02}.{millis:03}] {sentence}")?;
    }
    output.flush()
}
