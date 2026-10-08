//! Windowed presentation through winit and a wgpu surface (AutoVsync).

use std::{io::Write, sync::Arc, time::Instant};

use wasm_direct_core::tracing::{info, warn};

use winit::{
    application::ApplicationHandler,
    dpi::PhysicalSize,
    event::{ElementState, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    keyboard::PhysicalKey,
    platform::modifier_supplement::KeyEventExtModifierSupplement,
    window::{Window, WindowId},
};

use crate::{
    Play,
    consts::window::POLL_INTERVAL,
    frame::Frame,
    gpu::{self, Gpu, Readback, Viewport},
    keys,
    run::{Injector, Session, Shots, Stats},
};

/// Why the surface path stopped: `Surface` covers window and surface
/// creation (the caller then points to the guest's own X11 client).
pub enum Failure {
    Surface(String),
    Other(String),
}

impl Failure {
    /// The failure as text.
    pub fn into_text(self) -> String {
        match self {
            Self::Surface(text) | Self::Other(text) => text,
        }
    }
}

impl From<String> for Failure {
    fn from(text: String) -> Self {
        Self::Other(text)
    }
}

/// Runs the guest and presents every new frame in a winit window, writing
/// the scheduled shots and the summary line on stdout.
pub fn run(play: &Play) -> Result<(), Failure> {
    let injector = Injector::parse(&play.inject)?;
    let shots = Shots::new(play.shot_dir.clone(), play.shot_every)?;
    let event_loop = EventLoop::new()
        .map_err(|error| Failure::Surface(format!("event loop: {error}")))?;
    let session = Session::start(play)?;
    let mut app = App {
        play,
        session,
        injector,
        shots,
        stats: Stats::default(),
        presentation: None,
        pending: None,
        pending_shot: false,
        held: Vec::new(),
        error: None,
    };
    event_loop
        .run_app(&mut app)
        .map_err(|error| format!("event loop: {error}"))?;
    if let Some(error) = app.error.take() {
        return Err(error);
    }
    app.session.exited();
    let summary = app.stats.summary(&app.session, &app.shots, "window");
    writeln!(std::io::stdout().lock(), "{summary}")
        .map_err(|error| Failure::Other(format!("stdout: {error}")))
}

/// The window's event handler.
struct App<'a> {
    play: &'a Play,
    session: Session,
    injector: Injector,
    shots: Shots,
    stats: Stats,
    presentation: Option<Presentation>,
    pending: Option<Frame>,
    pending_shot: bool,
    /// Pressed physical keys with the engine key sent at press time.
    held: Vec<(PhysicalKey, u8)>,
    error: Option<Failure>,
}

/// The window, its surface and the GPU stage drawing into it.
struct Presentation {
    window: Arc<Window>,
    instance: wgpu::Instance,
    surface: wgpu::Surface<'static>,
    configuration: wgpu::SurfaceConfiguration,
    gpu: Gpu,
    readback: Option<Readback>,
    bgra: bool,
    minimized: bool,
}

impl Presentation {
    /// Opens the surface of `window` and the GPU stage for it.
    fn new(window: Arc<Window>, play: &Play) -> Result<Self, String> {
        let instance = wgpu::Instance::default();
        let surface = instance
            .create_surface(window.clone())
            .map_err(|error| format!("surface: {error}"))?;
        let (adapter, device, queue) = pollster::block_on(gpu::open(
            &instance,
            Some(&surface),
            play.fallback_adapter,
        ))?;
        info!(
            "polydoom-viewer: window adapter {}",
            gpu::describe(&adapter)
        );
        window.set_title(&format!(
            "polydoom | CPU wasm-direct polyasm32 | GPU {}",
            gpu::describe(&adapter)
        ));
        let size = window.inner_size();
        let mut configuration = surface
            .get_default_config(&adapter, size.width.max(1), size.height.max(1))
            .ok_or_else(|| {
                "surface: adapter lists zero compatible formats".to_string()
            })?;
        configuration.present_mode = wgpu::PresentMode::AutoVsync;
        let capabilities = surface.get_capabilities(&adapter);
        if play.shot_dir.is_some()
            && capabilities.usages.contains(wgpu::TextureUsages::COPY_SRC)
        {
            configuration.usage |= wgpu::TextureUsages::COPY_SRC;
        }
        let gpu = Gpu::new(device, queue, configuration.format);
        surface.configure(&gpu.device, &configuration);
        info!(
            "polydoom-viewer: surface {}x{} {:?} usage {:?}",
            configuration.width,
            configuration.height,
            configuration.format,
            configuration.usage
        );
        let bgra = gpu::is_bgra(configuration.format);
        Ok(Self {
            window,
            instance,
            surface,
            configuration,
            gpu,
            readback: None,
            bgra,
            minimized: size.width == 0 || size.height == 0,
        })
    }

    /// Reconfigures the surface for `size`.
    fn resize(&mut self, size: PhysicalSize<u32>) {
        self.minimized = size.width == 0 || size.height == 0;
        if self.minimized {
            return;
        }
        self.configuration.width = size.width;
        self.configuration.height = size.height;
        self.surface
            .configure(&self.gpu.device, &self.configuration);
        self.readback = None;
    }

    /// Presents the current textures; returns packed RGB8 when `shoot` asks
    /// for a copy of the presented surface.
    fn draw(
        &mut self,
        aspect: f32,
        shoot: bool,
    ) -> Result<Option<(u32, u32, Vec<u8>)>, String> {
        if self.minimized {
            return Ok(None);
        }
        let (frame, reconfigure) = match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(frame) => (frame, false),
            wgpu::CurrentSurfaceTexture::Suboptimal(frame) => (frame, true),
            wgpu::CurrentSurfaceTexture::Timeout
            | wgpu::CurrentSurfaceTexture::Occluded => {
                return Ok(None);
            }
            wgpu::CurrentSurfaceTexture::Outdated => {
                self.surface
                    .configure(&self.gpu.device, &self.configuration);
                return Ok(None);
            }
            wgpu::CurrentSurfaceTexture::Lost => {
                self.surface = self
                    .instance
                    .create_surface(self.window.clone())
                    .map_err(|error| format!("surface: {error}"))?;
                self.surface
                    .configure(&self.gpu.device, &self.configuration);
                return Ok(None);
            }
            other => return Err(format!("surface acquisition: {other:?}")),
        };
        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        let mut encoder = self.gpu.device.create_command_encoder(
            &wgpu::CommandEncoderDescriptor {
                label: Some("polydoom window"),
            },
        );
        let viewport = Viewport::fit(
            self.configuration.width,
            self.configuration.height,
            aspect,
        );
        self.gpu.draw(&mut encoder, &view, viewport);
        let copy = shoot
            && self
                .configuration
                .usage
                .contains(wgpu::TextureUsages::COPY_SRC);
        if copy {
            let (width, height) =
                (self.configuration.width, self.configuration.height);
            if self.readback.as_ref().map(Readback::size)
                != Some((width, height))
            {
                self.readback =
                    Some(Readback::new(&self.gpu.device, width, height));
            }
            if let Some(readback) = &self.readback {
                readback.copy(&mut encoder, &frame.texture);
            }
        }
        self.gpu.queue.submit([encoder.finish()]);
        self.window.pre_present_notify();
        frame.present();
        if reconfigure {
            self.surface
                .configure(&self.gpu.device, &self.configuration);
        }
        match (copy, &self.readback) {
            (true, Some(readback)) => {
                let (width, height) = readback.size();
                Ok(Some((
                    width,
                    height,
                    readback.read_rgb(&self.gpu.device, self.bgra)?,
                )))
            }
            _ => Ok(None),
        }
    }
}

impl App<'_> {
    /// Leaves the event loop with `error`.
    fn fail(&mut self, event_loop: &ActiveEventLoop, error: String) {
        self.error = Some(Failure::Other(error));
        event_loop.exit();
    }

    /// Leaves the event loop with a surface `error`.
    fn fail_surface(&mut self, event_loop: &ActiveEventLoop, error: String) {
        self.error = Some(Failure::Surface(error));
        event_loop.exit();
    }

    /// Appends one key event to the guest's input ring.
    fn send(&mut self, key: u8, pressed: bool) {
        if let Err(error) = self.session.input.push(key, pressed) {
            warn!("polydoom-viewer: input write: {error}");
        }
    }

    /// Layout-aware mapping first (the key's symbol on the user's layout,
    /// modifiers stripped), physical scan code second. Releases reuse the
    /// engine key chosen at press time.
    fn key(&mut self, event: &winit::event::KeyEvent) {
        let pressed = event.state == ElementState::Pressed;
        let position = self
            .held
            .iter()
            .position(|(physical, _)| *physical == event.physical_key);
        if pressed {
            if position.is_some() {
                return;
            }
            let logical = keys::from_logical(&event.key_without_modifiers());
            let physical = match event.physical_key {
                PhysicalKey::Code(code) => keys::from_code(code),
                PhysicalKey::Unidentified(_) => None,
            };
            if let Some(key) = logical.or(physical) {
                self.held.push((event.physical_key, key));
                self.send(key, true);
            }
        } else if let Some(index) = position {
            let (_, key) = self.held.swap_remove(index);
            self.send(key, false);
        }
    }

    /// Focus loss releases every held key so nothing keeps running or firing.
    fn release_all(&mut self) {
        for (_, key) in std::mem::take(&mut self.held) {
            self.send(key, false);
        }
    }
}

impl ApplicationHandler for App<'_> {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.presentation.is_some() {
            return;
        }
        let (width, height) = self.play.target_size();
        let attributes = Window::default_attributes()
            .with_title("polydoom")
            .with_inner_size(PhysicalSize { width, height });
        let window = match event_loop.create_window(attributes) {
            Ok(window) => Arc::new(window),
            Err(error) => {
                return self
                    .fail_surface(event_loop, format!("window: {error}"));
            }
        };
        match Presentation::new(window, self.play) {
            Ok(presentation) => {
                if let Some(frame) = &self.pending {
                    presentation.gpu.upload(frame);
                }
                presentation.window.request_redraw();
                self.presentation = Some(presentation);
            }
            Err(error) => self.fail_surface(event_loop, error),
        }
    }

    fn suspended(&mut self, _event_loop: &ActiveEventLoop) {
        self.presentation = None;
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(frame) = self.session.frames.poll() {
            if let Some(presentation) = &self.presentation {
                presentation.gpu.upload(&frame);
                presentation.window.request_redraw();
            }
            self.stats.observe(&frame);
            self.pending_shot |= self.shots.due(self.stats.rendered);
            self.injector.fire(frame.gametic(), &mut self.session.input);
            let done = self.play.frames > 0
                && u64::from(frame.seq()) >= self.play.frames;
            self.pending = Some(frame);
            if done {
                self.finish(event_loop);
                return;
            }
        } else if self.session.exited().is_some() {
            self.finish(event_loop);
            return;
        }
        event_loop.set_control_flow(ControlFlow::WaitUntil(
            Instant::now() + POLL_INTERVAL,
        ));
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        window_id: WindowId,
        event: WindowEvent,
    ) {
        match event {
            WindowEvent::CloseRequested => {
                event_loop.exit();
                return;
            }
            WindowEvent::KeyboardInput { event, .. } => {
                if !event.repeat {
                    self.key(&event);
                }
                return;
            }
            WindowEvent::Focused(false) => {
                self.release_all();
                return;
            }
            _ => {}
        }
        let aspect = self.play.aspect_ratio();
        let Some(presentation) = self.presentation.as_mut() else {
            return;
        };
        if presentation.window.id() != window_id {
            return;
        }
        match event {
            WindowEvent::Resized(size) => {
                presentation.resize(size);
                presentation.window.request_redraw();
            }
            WindowEvent::Occluded(false) => {
                presentation.window.request_redraw()
            }
            WindowEvent::RedrawRequested => {
                let shoot = self.pending_shot;
                match presentation.draw(aspect, shoot) {
                    Ok(Some((width, height, rgb))) => {
                        self.pending_shot = false;
                        if let Some(frame) = &self.pending {
                            self.shots.save(frame, width, height, &rgb);
                        }
                    }
                    Ok(None) => {}
                    Err(error) => self.fail(event_loop, error),
                }
            }
            _ => {}
        }
    }
}

impl App<'_> {
    /// Draws the last frame once more (saving a closing shot when a shot
    /// directory is set) and leaves the event loop.
    fn finish(&mut self, event_loop: &ActiveEventLoop) {
        let aspect = self.play.aspect_ratio();
        let closing = self.shots.dir.is_some()
            && self.pending.as_ref().map(Frame::seq) != self.shots.last_seq;
        if let Some(presentation) = self.presentation.as_mut() {
            match presentation.draw(aspect, closing) {
                Ok(Some((width, height, rgb))) => {
                    if let Some(frame) = &self.pending {
                        self.shots.save(frame, width, height, &rgb);
                    }
                }
                Ok(None) => {}
                Err(error) => self.error = Some(Failure::Other(error)),
            }
        }
        event_loop.exit();
    }
}
