// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
// Rust transports the stream; this view owns decoding and user input.
import {lowLatencyAvc} from "./avc.js";
export class DataPondDesktop {
  constructor(canvas, send) {
    this.canvas = canvas;
    this.send = send;
    this.context = canvas.getContext("2d", {alpha: false, desynchronized: true});
    this.events = new AbortController();
    this.keys = new Set(); this.buttons = new Set(); this.sources = new Set();
    const options = {signal: this.events.signal};
    const point = event => {
      const area = canvas.getBoundingClientRect(), scale = Math.min(area.width / canvas.width, area.height / canvas.height);
      const width = canvas.width * scale, height = canvas.height * scale;
      const x = (event.clientX - area.left - (area.width - width) / 2) / width;
      const y = (event.clientY - area.top - (area.height - height) / 2) / height;
      if (x >= 0 && x <= 1 && y >= 0 && y <= 1) send({type: "pointer", x, y});
    };
    canvas.addEventListener("pointermove", point, options);
    canvas.addEventListener("pointerdown", event => {
      // 교시: "vscode 에 최적화된 콘솔 재구현을 사용하는 것을 원칙으로 하고"
      this.listen();
      event.preventDefault(); canvas.focus(); canvas.setPointerCapture(event.pointerId); point(event);
      this.buttons.add(event.button); send({type: "button", button: event.button, down: true});
    }, options);
    canvas.addEventListener("pointerup", event => {
      this.buttons.delete(event.button); send({type: "button", button: event.button, down: false});
      if (!this.buttons.size && canvas.hasPointerCapture(event.pointerId)) canvas.releasePointerCapture(event.pointerId);
    }, options);
    canvas.addEventListener("contextmenu", event => event.preventDefault(), options);
    canvas.addEventListener("wheel", event => {
      event.preventDefault();
      const scale = event.deltaMode === 0 ? 40 : 1;
      this.scrollX = (this.scrollX || 0) + event.deltaX / scale;
      this.scrollY = (this.scrollY || 0) + event.deltaY / scale;
      const x = Math.trunc(this.scrollX), y = Math.trunc(this.scrollY);
      if (x || y) { send({type: "scroll", x, y}); this.scrollX -= x; this.scrollY -= y; }
    }, {...options, passive: false});
    for (const type of ["keydown", "keyup"]) canvas.addEventListener(type, event => {
      if (event.isComposing) return;
      event.preventDefault(); const down = type === "keydown";
      if (down) this.listen();
      if (down) this.keys.add(event.code); else this.keys.delete(event.code);
      send({type: "key", code: event.code, down});
    }, options);
    canvas.addEventListener("compositionend", event => { if (event.data) send({type: "text", text: event.data}); }, options);
    canvas.addEventListener("blur", () => this.release(), options);
    window.addEventListener("blur", () => this.release(), options);
    canvas.addEventListener("pointercancel", () => this.release(), options);
  }
  // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
  // The decoder takes the console's configuration and its software fallback.
  async configure(data) {
    let codec = {h264: "avc1.42e01e", vp9: "vp09.00.10.08", av1: "av01.0.08M.08"}[this.options.codec];
    if (this.options.codec === "h264") for (let i = 0; i + 7 < data.length; i++) {
      const length = data[i] === 0 && data[i + 1] === 0 ? data[i + 2] === 1 ? 3 : data[i + 2] === 0 && data[i + 3] === 1 ? 4 : 0 : 0;
      if (length && (data[i + length] & 31) === 7) { codec = "avc1." + [...data.subarray(i + length + 1, i + length + 4)].map(value => value.toString(16).padStart(2, "0")).join(""); break; }
    }
    const config = {codec, optimizeForLatency: true, hardwareAcceleration: "prefer-hardware", codedWidth: this.options.width, codedHeight: this.options.height};
    let support = await VideoDecoder.isConfigSupported(config);
    if (!support.supported) { config.hardwareAcceleration = "no-preference"; support = await VideoDecoder.isConfigSupported(config); }
    this.video.configure(support.config); this.configured = true;
  }
  async receive(text, value) {
    if (text) {
      const control = JSON.parse(value);
      if (control.type === "ready") {
        this.options = control.options; this.configured = false; this.configuring = undefined;
        this.video = new VideoDecoder({output: frame => {
          try {
            if (this.canvas.width !== frame.displayWidth) this.canvas.width = frame.displayWidth;
            if (this.canvas.height !== frame.displayHeight) this.canvas.height = frame.displayHeight;
            this.context.drawImage(frame, 0, 0);
            // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
            // The stream owner keeps its video within reach of this decoded picture.
            this.send({type: "seen", time: frame.timestamp});
          } finally { frame.close(); }
        }, error: error => { this.canvas.ariaLabel = error.message; }});
        if (control.audio) {
          this.audio = new AudioDecoder({output: data => this.play(data), error: error => { this.canvas.ariaLabel = error.message; }});
          const header = new Uint8Array(19); header.set(new TextEncoder().encode("OpusHead")); header[8] = 1; header[9] = 2;
          new DataView(header.buffer).setUint32(12, 48000, true);
          this.audio.configure({codec: "opus", sampleRate: 48000, numberOfChannels: 2, description: header});
        }
      }
      return;
    }
    const bytes = new Uint8Array(value);
    if (!this.options || bytes.length < 10) return;
    const timestamp = Number(new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(2, true)), data = bytes.subarray(10);
    if (bytes[0] === 1) {
      const key = bytes[1] === 1;
      if (!this.configured) {
        if (!this.configuring) { if (!key) return; this.configuring = this.configure(data); }
        await this.configuring;
      }
      this.video.decode(new EncodedVideoChunk({type: key ? "key" : "delta", timestamp,
        data: key && this.options.codec === "h264" ? lowLatencyAvc(data) : data}));
    } else if (bytes[0] === 2 && this.audio) this.audio.decode(new EncodedAudioChunk({type: "key", timestamp, data}));
  }
  // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
  listen() {
    if (this.audio) {
      this.audioContext ??= new AudioContext({latencyHint: "interactive"});
      void this.audioContext.resume();
    }
  }
  play(data) {
    const context = this.audioContext;
    try {
      if (context?.state !== "running") return;
      const buffer = context.createBuffer(data.numberOfChannels, data.numberOfFrames, data.sampleRate);
      for (let channel = 0; channel < data.numberOfChannels; channel++) data.copyTo(buffer.getChannelData(channel), {planeIndex: channel, format: "f32-planar"});
      const source = context.createBufferSource(); source.buffer = buffer; source.connect(context.destination);
      this.sources.add(source); source.onended = () => { source.disconnect(); this.sources.delete(source); };
      this.nextAudio = Math.max(this.nextAudio || 0, context.currentTime); source.start(this.nextAudio); this.nextAudio += buffer.duration;
    } finally { data.close(); }
  }
  release() {
    for (const code of this.keys) this.send({type: "key", code, down: false});
    for (const button of this.buttons) this.send({type: "button", button, down: false});
    this.keys.clear(); this.buttons.clear();
  }
  close() {
    this.release(); this.events.abort();
    if (this.video && this.video.state !== "closed") this.video.close();
    if (this.audio && this.audio.state !== "closed") this.audio.close();
    for (const source of this.sources) source.stop();
    void this.audioContext?.close();
  }
}
