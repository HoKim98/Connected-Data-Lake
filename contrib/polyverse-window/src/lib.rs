//! Wgpu presentation driven by native events or the browser's animation loop.
//!
//! [`run`] accepts an AOT fragment artifact, including one just compiled from
//! PolyASM by a JIT. On native systems it returns after the window closes. In a
//! browser it appends a canvas and returns a [`Session`] immediately; its
//! status exposes asynchronous initialization errors and the number of
//! presented frames.

#![no_std]

extern crate alloc;

use ::alloc::{
    boxed::Box,
    rc::Rc,
    string::{String, ToString},
    sync::Arc,
};
use ::core::{
    cell::RefCell,
    future::Future,
    num::{NonZeroU32, NonZeroU64},
    pin::Pin,
    task::{Context, Poll, Waker},
};

use ::polyverse_render::{
    Draw, Engine, FragmentShader, Prepare, Renderer, wgpu,
};
use ::winit::{
    application::ApplicationHandler,
    dpi::PhysicalSize,
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    window::{Window, WindowId},
};

/// A shader artifact and the window in which it runs.
pub struct View {
    pub shader: FragmentShader,
    pub title: String,
    pub width: NonZeroU32,
    pub height: NonZeroU32,
    pub fallback_adapter: bool,
    /// An optional successful-presentation limit, useful for unattended runs.
    pub frame_limit: Option<NonZeroU64>,
}

/// An error creating or presenting a window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Adapter(String),
    Device(String),
    EventLoop(String),
    Shader(String),
    Surface(String),
    Window(String),
}

impl ::core::fmt::Display for Error {
    #[inline]
    fn fmt(
        &self,
        formatter: &mut ::core::fmt::Formatter<'_>,
    ) -> ::core::fmt::Result {
        match self {
            Self::Adapter(message) => {
                write!(formatter, "Polyverse adapter: {message}")
            }
            Self::Device(message) => {
                write!(formatter, "Polyverse device: {message}")
            }
            Self::EventLoop(message) => {
                write!(formatter, "Polyverse event loop: {message}")
            }
            Self::Shader(message) => {
                write!(formatter, "Polyverse shader: {message}")
            }
            Self::Surface(message) => {
                write!(formatter, "Polyverse surface: {message}")
            }
            Self::Window(message) => {
                write!(formatter, "Polyverse window: {message}")
            }
        }
    }
}

impl ::core::error::Error for Error {}

/// Observable presentation state, including browser initialization failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Starting,
    Running { frames: u64 },
    Closed { frames: u64 },
    Failed(Error),
}

/// A handle that remains available after browser event-loop registration.
#[derive(Clone)]
pub struct Session {
    status: Rc<RefCell<Status>>,
}

impl Session {
    #[inline]
    pub fn status(&self) -> Status {
        self.status.borrow().clone()
    }
}

/// Opens a native window or appends a browser canvas, then presents the
/// artifact.
///
/// Call this on the platform's main event-loop thread. Native platforms allow
/// one winit event loop per process; reuse the returned session status rather
/// than creating a second event loop.
pub fn run(view: View) -> Result<Session, Error> {
    let event_loop = EventLoop::new()
        .map_err(|error| Error::EventLoop(error.to_string()))?;
    let session = Session {
        status: Rc::new(RefCell::new(Status::Starting)),
    };
    let application = Application {
        view,
        session: session.clone(),
        pending: None,
        presentation: None,
        frames: 0,
    };
    cfg_select! {
        target_arch = "wasm32" => {
            use ::winit::platform::web::EventLoopExtWebSys;
            event_loop.spawn_app(application);
        }
        _ => {
            let mut application = application;
            event_loop
                .run_app(&mut application)
                .map_err(|error| Error::EventLoop(error.to_string()))?;
            if let Status::Failed(error) = session.status() {
                return Err(error);
            }
        }
    }
    Ok(session)
}

type PendingPresentation =
    Pin<Box<dyn Future<Output = Result<Presentation, Error>>>>;

struct Application {
    view: View,
    session: Session,
    pending: Option<PendingPresentation>,
    presentation: Option<Presentation>,
    frames: u64,
}

impl Application {
    fn fail(&self, event_loop: &ActiveEventLoop, error: Error) {
        ::wasm_direct_core::tracing::error!(
            %error,
            "Polyverse presentation failed",
        );
        *self.session.status.borrow_mut() = Status::Failed(error);
        event_loop.exit();
    }
}

impl ApplicationHandler for Application {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.presentation.is_some() || self.pending.is_some() {
            return;
        }
        let attributes = Window::default_attributes()
            .with_title(&self.view.title)
            .with_inner_size(PhysicalSize {
                width: self.view.width.get(),
                height: self.view.height.get(),
            });
        let window = match event_loop.create_window(cfg_select! {
            target_arch = "wasm32" => {{
                use ::winit::platform::web::WindowAttributesExtWebSys;
                attributes.with_append(true)
            }}
            _ => attributes,
        }) {
            Ok(window) => Arc::new(window),
            Err(error) => {
                self.fail(event_loop, Error::Window(error.to_string()));
                return;
            }
        };
        let initialize = Initialize {
            window,
            shader: self.view.shader.clone(),
            fallback_adapter: self.view.fallback_adapter,
        };
        self.pending = Some(Box::pin(Presentation::initialize(initialize)));
        // Browser promises are polled from the browser event loop: this short
        // initialization phase polls once per loop turn, free of an executor.
        event_loop.set_control_flow(ControlFlow::Poll);
    }

    fn suspended(&mut self, _event_loop: &ActiveEventLoop) {
        self.pending = None;
        self.presentation = None;
        *self.session.status.borrow_mut() = Status::Starting;
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        let Some(pending) = self.pending.as_mut() else {
            return;
        };
        let mut context = Context::from_waker(Waker::noop());
        let Poll::Ready(initialized) = pending.as_mut().poll(&mut context)
        else {
            return;
        };
        self.pending = None;
        match initialized {
            Ok(mut presentation) => {
                presentation.resize(presentation.window.inner_size());
                presentation.window.request_redraw();
                self.presentation = Some(presentation);
                *self.session.status.borrow_mut() = Status::Running {
                    frames: self.frames,
                };
                event_loop.set_control_flow(ControlFlow::Wait);
            }
            Err(error) => self.fail(event_loop, error),
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        window_id: WindowId,
        event: WindowEvent,
    ) {
        if matches!(event, WindowEvent::CloseRequested) {
            *self.session.status.borrow_mut() = Status::Closed {
                frames: self.frames,
            };
            event_loop.exit();
            return;
        }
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
                match presentation.draw() {
                    Ok(true) => {
                        self.frames = self.frames.saturating_add(1);
                        *self.session.status.borrow_mut() = Status::Running {
                            frames: self.frames,
                        };
                    }
                    Ok(false) => {}
                    Err(error) => {
                        self.fail(event_loop, error);
                        return;
                    }
                }
                if self
                    .view
                    .frame_limit
                    .is_some_and(|limit| self.frames >= limit.get())
                {
                    *self.session.status.borrow_mut() = Status::Closed {
                        frames: self.frames,
                    };
                    event_loop.exit();
                } else if !presentation.minimized {
                    presentation.window.request_redraw();
                }
            }
            _ => {}
        }
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        if !matches!(*self.session.status.borrow(), Status::Failed(_)) {
            *self.session.status.borrow_mut() = Status::Closed {
                frames: self.frames,
            };
        }
    }
}

struct Initialize {
    window: Arc<Window>,
    shader: FragmentShader,
    fallback_adapter: bool,
}

struct Presentation {
    instance: wgpu::Instance,
    surface: wgpu::Surface<'static>,
    configuration: wgpu::SurfaceConfiguration,
    renderer: Renderer,
    window: Arc<Window>,
    minimized: bool,
}

impl Presentation {
    async fn initialize(initialize: Initialize) -> Result<Self, Error> {
        let instance = wgpu::Instance::default();
        let surface = instance
            .create_surface(initialize.window.clone())
            .map_err(|error| Error::Surface(error.to_string()))?;
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                compatible_surface: Some(&surface),
                force_fallback_adapter: initialize.fallback_adapter,
                ..Default::default()
            })
            .await
            .map_err(|error| Error::Adapter(error.to_string()))?;
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("Polyverse window"),
                ..Default::default()
            })
            .await
            .map_err(|error| Error::Device(error.to_string()))?;
        let size = initialize.window.inner_size();
        let mut configuration = surface
            .get_default_config(&adapter, size.width.max(1), size.height.max(1))
            .ok_or_else(|| {
                Error::Surface(
                    "adapter has no compatible surface format".into(),
                )
            })?;
        configuration.present_mode = wgpu::PresentMode::AutoVsync;
        let renderer = Renderer::prepare(Prepare {
            engine: Engine { device, queue },
            shader: initialize.shader,
            format: configuration.format,
        })
        .await
        .map_err(|error| Error::Shader(::alloc::format!("{error:?}")))?;
        surface.configure(&renderer.engine().device, &configuration);
        Ok(Self {
            instance,
            surface,
            configuration,
            renderer,
            window: initialize.window,
            minimized: size.width == 0 || size.height == 0,
        })
    }

    fn resize(&mut self, size: PhysicalSize<u32>) {
        self.minimized = size.width == 0 || size.height == 0;
        if self.minimized {
            return;
        }
        self.configuration.width = size.width;
        self.configuration.height = size.height;
        self.surface
            .configure(&self.renderer.engine().device, &self.configuration);
    }

    fn draw(&mut self) -> Result<bool, Error> {
        if self.minimized {
            return Ok(false);
        }
        let (frame, reconfigure) = match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(frame) => (frame, false),
            wgpu::CurrentSurfaceTexture::Suboptimal(frame) => (frame, true),
            wgpu::CurrentSurfaceTexture::Timeout
            | wgpu::CurrentSurfaceTexture::Occluded => return Ok(false),
            wgpu::CurrentSurfaceTexture::Outdated => {
                self.surface.configure(
                    &self.renderer.engine().device,
                    &self.configuration,
                );
                return Ok(false);
            }
            wgpu::CurrentSurfaceTexture::Lost => {
                self.surface = self
                    .instance
                    .create_surface(self.window.clone())
                    .map_err(|error| Error::Surface(error.to_string()))?;
                self.surface.configure(
                    &self.renderer.engine().device,
                    &self.configuration,
                );
                return Ok(false);
            }
            wgpu::CurrentSurfaceTexture::Validation => {
                return Err(Error::Surface(
                    "surface acquisition failed wgpu's surface checks".into(),
                ));
            }
        };
        let target = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        let mut encoder = self.renderer.engine().device.create_command_encoder(
            &wgpu::CommandEncoderDescriptor {
                label: Some("Polyverse frame"),
            },
        );
        self.renderer.draw(Draw {
            encoder: &mut encoder,
            target: &target,
            clear: wgpu::Color::BLACK,
        });
        self.renderer.engine().queue.submit([encoder.finish()]);
        self.window.pre_present_notify();
        frame.present();
        if reconfigure {
            self.surface
                .configure(&self.renderer.engine().device, &self.configuration);
        }
        Ok(true)
    }
}
