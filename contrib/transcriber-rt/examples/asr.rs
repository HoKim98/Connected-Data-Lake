use std::{
    io::{self, Write},
    path::PathBuf,
};

use clap::Parser;
use hound::WavReader;
use itertools::Itertools;
use wasm_direct_transcriber_rt::asr::{
    AutomaticSpeechRecognition, AutomaticSpeechRecognitionDevice,
};

#[derive(Debug, Parser)]
struct Args {
    #[arg(value_name = "PATH")]
    audio: PathBuf,

    /// How many samples the recognizer is handed at a time.
    ///
    /// `u64` because that is what
    /// [`AutomaticSpeechRecognitionBuilder::chunk_size`] takes; the one place
    /// that needs it as a `usize` is the iterator adapter below, and it asks
    /// for the conversion by name there.
    #[arg(long, default_value_t = 4096)]
    chunk_size: u64,

    #[arg(short = 'd', long)]
    device: AutomaticSpeechRecognitionDevice,

    #[arg(short = 'v', long)]
    verbose: bool,

    #[arg(short = 'm', long, value_name = "PATH")]
    whisper_model: String,
}

fn main() {
    let Args {
        audio,
        chunk_size,
        device,
        verbose,
        whisper_model,
    } = Parser::parse();

    // Create a new ASR state
    let mut state = AutomaticSpeechRecognition::builder()
        .chunk_size(chunk_size)
        .device(device)
        .whisper_model_path(whisper_model)
        .build()
        .unwrap();

    // Open an audio file
    let mut reader =
        WavReader::open(&audio).expect("Failed to open a wav file");

    // Execute ASR
    let mut stdout = io::stdout().lock();
    let samples_per_chunk = usize::try_from(chunk_size)
        .expect("`--chunk-size` does not fit this machine's pointer width");
    for samples in reader
        .samples::<f32>()
        .map(|result| result.unwrap())
        .chunks(samples_per_chunk)
        .into_iter()
        .map(Itertools::collect_vec)
    {
        // The recognizer answers nothing until it hears enough to close a
        // segment, and `forward` says so with `None`. A chunk that closes no
        // segment carries nothing to print.
        let Some(output) = state.forward(&samples).unwrap() else {
            continue;
        };

        // `t1` counts milliseconds. Its quotient and remainder by 1000 say
        // what a float division says, and say it exactly.
        let seconds = output.t1.div_euclid(1_000);
        let millis = output.t1.rem_euclid(1_000);

        // Print the outputs
        let sentence = output
            .segments
            .into_iter()
            .flat_map(|s| s.words)
            .map(|w| {
                let mut text = w.text;
                if verbose {
                    text.insert(0, '<');
                    text.push('>');
                }
                text
            })
            .join("");
        writeln!(stdout, "[{seconds:02}.{millis:03}] {sentence}")
            .expect("stdout takes the transcript");
    }
}
