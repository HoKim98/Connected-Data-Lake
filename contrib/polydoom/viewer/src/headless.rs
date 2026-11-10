//! Offscreen presentation: the same GPU palette stage renders into an RGBA8
//! texture, and chosen frames return to the host as PNG screenshots.

use std::time::Duration;

use wasm_direct_core::tracing::info;

use crate::{
    Play,
    gpu::{self, Gpu, Offscreen, Viewport},
    run::{Injector, Session, Shots, Stats},
};

/// Runs the guest and renders every new frame offscreen, writing the
/// scheduled shots and recording the summary line.
pub fn run(play: &Play) -> Result<(), String> {
    let mut injector = Injector::parse(&play.inject)?;
    let mut shots = Shots::new(play.shot_dir.clone(), play.shot_every)?;
    let instance = wgpu::Instance::default();
    let (adapter, device, queue) =
        pollster::block_on(gpu::open(&instance, None, play.fallback_adapter))?;
    info!(
        "polydoom-viewer: headless adapter {}",
        gpu::describe(&adapter)
    );
    let (width, height) = play.target_size();
    let gpu = Gpu::new(device, queue, gpu::OFFSCREEN_FORMAT);
    let offscreen = Offscreen::new(&gpu.device, width, height);
    let viewport = Viewport::fit(width, height, play.aspect_ratio());

    let mut session = Session::start(play)?;
    let mut stats = Stats::default();
    let mut last = None;
    loop {
        let exited = session.exited().is_some();
        let Some(frame) = session.frames.poll() else {
            if exited {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
            continue;
        };
        gpu.upload(&frame);
        let mut encoder = gpu.device.create_command_encoder(
            &wgpu::CommandEncoderDescriptor {
                label: Some("polydoom headless"),
            },
        );
        gpu.draw(&mut encoder, &offscreen.view, viewport);
        stats.observe(&frame);
        let shoot = shots.due(stats.rendered);
        if shoot {
            offscreen.readback.copy(&mut encoder, &offscreen.texture);
        }
        gpu.queue.submit([encoder.finish()]);
        if shoot {
            let rgb = offscreen.readback.read_rgb(&gpu.device, false)?;
            shots.save(&frame, width, height, &rgb);
        } else {
            if let Err(error) =
                gpu.device.poll(wgpu::PollType::wait_indefinitely())
            {
                ::wasm_direct_core::tracing::warn!(
                    "failed to poll the device: {error}"
                );
            }
        }
        injector.fire(frame.gametic(), &mut session.input);
        let done = play.frames > 0 && u64::from(frame.seq()) >= play.frames;
        last = Some(frame);
        if done {
            break;
        }
    }

    if let Some(frame) = &last
        && shots.dir.is_some()
        && shots.last_seq != Some(frame.seq())
    {
        let mut encoder = gpu.device.create_command_encoder(
            &wgpu::CommandEncoderDescriptor {
                label: Some("polydoom final"),
            },
        );
        gpu.draw(&mut encoder, &offscreen.view, viewport);
        offscreen.readback.copy(&mut encoder, &offscreen.texture);
        gpu.queue.submit([encoder.finish()]);
        let rgb = offscreen.readback.read_rgb(&gpu.device, false)?;
        shots.save(frame, width, height, &rgb);
    }
    session.exited();
    let summary = stats.summary(&session, &shots, "headless");
    info!("{summary}");
    Ok(())
}
