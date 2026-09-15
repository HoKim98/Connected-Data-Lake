const status = document.querySelector('#status');
const error = document.querySelector('#error');
const canvas = document.querySelector('canvas');
try {
  if (!navigator.gpu) throw new Error('WebGPU를 지원하는 브라우저에서 localhost 주소로 열어 주세요.');
  const settings = await (await fetch('/settings.json')).json();
  canvas.style.width = `${settings.width}px`;
  canvas.style.maxWidth = '100%';
  canvas.style.height = 'auto';
  canvas.style.aspectRatio = `${settings.width} / ${settings.height}`;
  const adapter = await navigator.gpu.requestAdapter({ forceFallbackAdapter: settings.software });
  if (!adapter) throw new Error('WebGPU 어댑터를 사용할 수 없습니다.');
  const device = await adapter.requestDevice();
  let active = true;
  device.lost.then(info => { active = false; error.textContent = `GPU 연결이 종료되었습니다: ${info.message}`; });
  device.addEventListener('uncapturederror', event => { error.textContent = event.error.message; });
  const response = await fetch('/guest.wgsl');
  if (!response.ok) throw new Error(`Guest를 불러오지 못했습니다: ${response.status}`);
  const module = device.createShaderModule({ code: await response.text() });
  const compilation = await module.getCompilationInfo();
  const failures = compilation.messages.filter(message => message.type === 'error');
  if (failures.length) throw new Error(failures.map(message => message.message).join('\n'));
  const format = navigator.gpu.getPreferredCanvasFormat();
  const context = canvas.getContext('webgpu');
  context.configure({ device, format, alphaMode: 'opaque' });
  const pipeline = await device.createRenderPipelineAsync({
    layout: 'auto',
    vertex: { module, entryPoint: 'polyasm_vertex' },
    fragment: { module, entryPoint: 'polyasm_fragment', targets: [{ format }] },
    primitive: { topology: 'triangle-list' },
  });
  let frames = 0;
  function draw() {
    if (!active) return;
    const limit = device.limits.maxTextureDimension2D;
    const width = Math.max(1, Math.min(limit, Math.round(canvas.clientWidth * devicePixelRatio)));
    if (canvas.width !== width) canvas.width = width;
    const height = Math.max(1, Math.min(limit, Math.round(canvas.clientHeight * devicePixelRatio)));
    if (canvas.height !== height) canvas.height = height;
    const encoder = device.createCommandEncoder();
    const pass = encoder.beginRenderPass({ colorAttachments: [{
      view: context.getCurrentTexture().createView(),
      clearValue: { r: 0, g: 0, b: 0, a: 1 }, loadOp: 'clear', storeOp: 'store',
    }] });
    pass.setPipeline(pipeline);
    pass.draw(3);
    pass.end();
    device.queue.submit([encoder.finish()]);
    canvas.dataset.frames = String(++frames);
    status.textContent = 'Polytime guest 실행 중';
    if (!settings.frames || frames < settings.frames) requestAnimationFrame(draw);
  }
  draw();
} catch (cause) {
  status.textContent = '실행 실패';
  error.textContent = cause.message;
}
