#![feature(vec_into_chunks)]

use std::{fs, mem::transmute};

use string_combiner::{
    msa::{
        AlignedSequence, AlignedToken, GreedyMultipleSequenceAligner,
        MultipleSequenceAlignment, Scoring, SequenceMatch,
    },
    token::AlignmentTokenMergeVisitor,
};
use wasm_direct_transcriber_rt::{
    asr::{AutomaticSpeechRecognition, AutomaticSpeechRecognitionOutput},
    segment::Word,
};
use whisper_rs::{WhisperVadContext, WhisperVadContextParams};

fn main() {
    // TODO: Refactor all

    let path_to_audio = ::std::env::args().nth(1).unwrap();
    let path_to_vad = ::std::env::args().nth(2).unwrap();
    let path_to_model = ::std::env::args().nth(3).unwrap();

    let commit_length = 5;

    let mut state = AutomaticSpeechRecognition::builder()
        .gpu(0)
        .whisper_model_path(path_to_model)
        .build()
        .unwrap();

    let mut vad = {
        let params = WhisperVadContextParams::new();
        WhisperVadContext::new(&path_to_vad, params)
            .expect("failed to create a vad")
    };

    // TODO: Add support for real-time streaming simulation

    // assume we have a buffer of audio data
    // here we'll make a fake one, floating point samples, 32 bit, 16KHz, mono
    // let audio_data = vec![0_f32; 16000 * 2];
    let audio_data =
        fs::read(path_to_audio).expect("failed to open a raw audio file");
    let audio_data: Vec<f32> =
        unsafe { transmute(audio_data.into_chunks::<{ size_of::<f32>() }>()) };

    // Start streaming
    let sample_buffer_size = 4096;
    // let sample_buffer_size = 4096 * 2;
    // let sample_buffer_size = 4096 * 4;
    // let sample_buffer_size = 16000;
    let mut segments = vec![];
    let mut committed = vec![AlignedToken {
        count: 0,
        data: Word {
            t0: 0,
            t1: 0,
            text: "[BOS]".into(),
        },
    }];
    let mut commit_ts = 0;
    for samples in audio_data.chunks(sample_buffer_size) {
        let AutomaticSpeechRecognitionOutput {
            segments: mut chunk_segments,
            t0: _,
            t1: current_ts,
        } = state.forward(samples).unwrap().unwrap();
        segments.append(&mut chunk_segments);

        segments.sort_by_key(|s| s.words.first().map(|w| w.t0));
        let mut sentence = String::new();
        let mut sentence_t1 = commit_ts;
        for epoch in 0..1 {
            let is_first = epoch == 0;
            let inputs = if is_first {
                Some(committed.clone())
            } else {
                None
            };

            let inputs: Vec<_> = inputs
                .into_iter()
                .chain(
                    segments
                        .iter()
                        .filter(|&segment| {
                            segment
                                .words
                                .first()
                                .is_some_and(|w| w.t0 >= sentence_t1)
                        })
                        // .map(|words|
                        // words.iter().cloned().map(AlignedToken::new).
                        // collect()),
                        .map(|segment| {
                            segment
                                .words
                                .iter()
                                .cloned()
                                .map(|mut word| {
                                    word.text.insert(0, '<');
                                    word.text.push('>');
                                    word
                                })
                                .map(AlignedToken::new)
                                .collect()
                        }),
                )
                .map(|value| AlignedSequence {
                    num_deleted_x: 0,
                    num_deleted_y: 0,
                    value,
                })
                .collect();

            if inputs.len() == is_first as _ {
                break;
            }

            let score = |a: &AlignedToken<Word>, b: &AlignedToken<Word>| {
                if a == b {
                    2i32
                } else {
                    -3i32
                }
            };
            let scoring = Scoring::new(-5, -1, score);

            #[allow(unused_variables)]
            fn match_fn(
                a: &AlignedSequence<Word>,
                b: &AlignedSequence<Word>,
            ) -> SequenceMatch<AlignedSequence<Word>> {
                let a_t0 = match a.value.first() {
                    Some(t) => t.data.t0,
                    None => return SequenceMatch::Unmatched,
                };
                let a_t1 = match a.value.last() {
                    Some(t) => t.data.t1,
                    None => return SequenceMatch::Unmatched,
                };
                let b_t0 = match b.value.first() {
                    Some(t) => t.data.t0,
                    None => return SequenceMatch::Unmatched,
                };
                let b_t1 = match b.value.last() {
                    Some(t) => t.data.t1,
                    None => return SequenceMatch::Unmatched,
                };
                if a_t1 <= b_t0 {
                    SequenceMatch::Custom(AlignedSequence {
                        num_deleted_x: a.num_deleted_x + b.num_deleted_x,
                        num_deleted_y: a.num_deleted_y + b.num_deleted_y,
                        value: {
                            let mut value = a.value.clone();
                            value.extend_from_slice(&b.value);
                            value
                        },
                    })
                } else if b_t1 <= a_t0 {
                    SequenceMatch::Custom(AlignedSequence {
                        num_deleted_x: a.num_deleted_x + b.num_deleted_x,
                        num_deleted_y: a.num_deleted_y + b.num_deleted_y,
                        value: {
                            let mut value = b.value.clone();
                            value.extend_from_slice(&a.value);
                            value
                        },
                    })
                } else {
                    SequenceMatch::Matched
                }
            }

            let score_fn = |s: &AlignedSequence<Word>| -> Option<usize> {
                // if s.num_deleted_x < 3 && s.num_deleted_y < 3 {
                // if true { Some(s.total_matched()) } else { None }
                if s.num_deleted_x == 0 {
                    Some(s.total_matched())
                } else {
                    None
                }
            };

            let aligner =
                GreedyMultipleSequenceAligner::new(match_fn, score_fn);
            let visitor = AlignmentTokenMergeVisitor::default();

            let merged = aligner
                .reduce_all(scoring, visitor, inputs)
                .expect("Failed to concat texts");

            // Commit the stable words
            let has_commits =
                merged.value.first().is_some_and(|t| t.data.text == "[BOS]");
            for (token_idx, token) in merged.value.iter().enumerate() {
                if epoch == 0 && !has_commits && token_idx == 0 {
                    for token in &committed {
                        sentence.push_str(&token.data.text);
                    }
                    sentence.push_str("[EOS]");
                }
                sentence.push_str(&token.data.text);
                if epoch == 0 && has_commits && token_idx + 1 == committed.len()
                {
                    sentence.push_str("[EOS]");
                }

                // {
                //     if token.data.t1 <= commit_ts + commit_length * 100 {
                //         commit_ts = token.data.t1;
                //         committed.push(token.clone());
                //     }
                // }
            }

            if let Some(t1) = merged.value.last().map(|w| w.data.t1) {
                if sentence_t1 < t1 {
                    sentence_t1 = t1;
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        // let committed: Vec<_> = committed
        //     .iter()
        //     .flat_map(|token| &token.data.text)
        //     .copied()
        //     .collect();

        // Print the segment to stdout.
        println!(
            // "{}{}",
            // String::from_utf8_lossy(&committed),
            "[{:06.03}]{sentence}",
            (current_ts as f32) / 1000.0,
        );
    }

    // // now we can run the model
    // let mut state = ctx.create_state().expect("failed to create state");
    // state
    //     .full(params, &audio_data[..])
    //     .expect("failed to run model");

    // // Iterate through the segments of the transcript.
    // for segment in state.as_iter() {
    //     // Get the transcribed text and timestamps for the current segment.
    //     let start_timestamp = segment.start_timestamp();
    //     let end_timestamp = segment.end_timestamp();

    //     let first_token_dtw_ts = segment.get_token(0).map_or(-1, |t|
    // t.token_data().t_dtw);     // Print the segment to stdout.
    //     println!(
    //         "[{} - {} ({})]: {}",
    //         start_timestamp, end_timestamp, first_token_dtw_ts, segment
    //     );

    //     // // Format the segment information as a string.
    //     // let line = format!("[{} - {}]: {}\n", start_timestamp,
    // end_timestamp, segment);

    //     // // Write the segment information to the file.
    //     // file.write_all(line.as_bytes())
    //     //     .expect("failed to write to file");
    // }
}
