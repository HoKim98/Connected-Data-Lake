use std::path::PathBuf;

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

    #[arg(long, default_value_t = 4096)]
    chunk_size: usize,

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
    for samples in reader
        .samples::<f32>()
        .map(|result| result.unwrap())
        .chunks(chunk_size)
        .into_iter()
        .map(Itertools::collect_vec)
    {
        let output = state.forward(&samples).unwrap();
        let t1 = (output.t1 as f32) / 1000.0;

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
        println!("[{t1:06.03}] {sentence}");
    }
}
