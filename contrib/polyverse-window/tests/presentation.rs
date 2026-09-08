//! Runs a real X11 window and Vulkan presentation on a disposable Xvfb server.

use polyverse_render::FragmentShader;
use polyverse_window::{Status, View};

const SHADER: &str = r#"
@vertex fn polyasm_vertex(@builtin(vertex_index) index: u32) -> @builtin(position) vec4<f32> {
    let positions = array<vec2<f32>, 3>(vec2(-1.0, -1.0), vec2(3.0, -1.0), vec2(-1.0, 3.0));
    return vec4(positions[index], 0.0, 1.0);
}
@fragment fn polyasm_fragment() -> @location(0) vec4<f32> {
    return vec4(0.125, 0.5, 0.875, 1.0);
}
"#;

struct Process(std::process::Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn main() {
    if let Ok(scenario) = std::env::var("POLYVERSE_PRESENTATION_CHILD") {
        let invalid = scenario == "invalid";
        let result = polyverse_window::run(View {
            shader: FragmentShader {
                wgsl: if invalid { "invalid WGSL" } else { SHADER }.into(),
            },
            title: "Polyverse presentation verification".into(),
            width: 127.try_into().unwrap(),
            height: 71.try_into().unwrap(),
            fallback_adapter: true,
            frame_limit: Some(3.try_into().unwrap()),
        });
        if invalid {
            assert!(matches!(result, Err(polyverse_window::Error::Shader(_))));
        } else {
            assert_eq!(result.unwrap().status(), Status::Closed { frames: 3 });
        }
        return;
    }
    let mut server = Process(
        std::process::Command::new("Xvfb")
            .args([
                "-displayfd",
                "1",
                "-screen",
                "0",
                "1280x720x24",
                "-nolisten",
                "tcp",
            ])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("install Xvfb to run real window presentation checks"),
    );
    let mut display = String::new();
    use std::io::BufRead;
    std::io::BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut display)
        .unwrap();
    for scenario in ["valid", "invalid"] {
        let mut child = Process(
            std::process::Command::new(std::env::current_exe().unwrap())
                .env("DISPLAY", format!(":{}", display.trim()))
                .env("POLYVERSE_PRESENTATION_CHILD", scenario)
                .env_remove("WAYLAND_DISPLAY")
                .spawn()
                .unwrap(),
        );
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success(), "{scenario} child failed: {status}");
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{scenario} exceeded 30 seconds"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
