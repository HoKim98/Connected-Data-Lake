// 교시: "영어 사용을 원칙으로 한다."
// 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
import {lowLatencyAvc} from '/assets/avc.js';
const buttonMasks=[1,4,2,8,16];
const heartbeatMilliseconds=3000;
// 교시: "기존디자인그대로쓰라고" The screen of today's controller: AVC or VP8 frames
// on /v1/desktop/<key>, input as POINTER, BUTTON and KEY records, the key
// codes of the Linux input subsystem (input-event-codes.h) from 1 on.
// 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로" The clipboard
// as CLIPBOARD_GET and CLIPBOARD_SET (UTF-8 text) records once the controller
// names it in its text message clipboard-ready, each answered in a text
// message of the original control form.
// The sound of the screen once the viewer sends HEAR 1 after sound-ready:
// each binary message that opens with SOUND carries one Opus packet of 10 ms.
const POINTER=0,BUTTON=1,KEY=2,CLIPBOARD_GET=3,CLIPBOARD_SET=4,HEAR=5,SOUND=2,BUTTONS=[1,2,3],WHEEL_UP=4,WHEEL_DOWN=5;
const KEYS=["Escape","Digit1","Digit2","Digit3","Digit4","Digit5","Digit6","Digit7","Digit8","Digit9","Digit0","Minus","Equal","Backspace","Tab",
  "KeyQ","KeyW","KeyE","KeyR","KeyT","KeyY","KeyU","KeyI","KeyO","KeyP","BracketLeft","BracketRight","Enter","ControlLeft","KeyA",
  "KeyS","KeyD","KeyF","KeyG","KeyH","KeyJ","KeyK","KeyL","Semicolon","Quote","Backquote","ShiftLeft","Backslash","KeyZ","KeyX","KeyC",
  "KeyV","KeyB","KeyN","KeyM","Comma","Period","Slash","ShiftRight","NumpadMultiply","AltLeft","Space","CapsLock","F1","F2","F3","F4",
  "F5","F6","F7","F8","F9","F10"];
const CODES={...Object.fromEntries(KEYS.map((code,index)=>[code,index+1])),F11:87,F12:88,ControlRight:97,AltRight:100,Home:102,ArrowUp:103,
  PageUp:104,ArrowLeft:105,ArrowRight:106,End:107,ArrowDown:108,PageDown:109,Insert:110,Delete:111,MetaLeft:125,MetaRight:126,ContextMenu:127};
export class DesktopSession {
  constructor({request,token,notify,onState,platform,sharedClipboard,bridge}) { Object.assign(this,{request,token,notify,onState,platform,sharedClipboard,bridge});this.down=new Set();this.buttons=new Set();this.pointer=null;this.received=[];this.frameCount=0;this.bytes=0;this.audioSources=new Set();this.lifetime=0;this.generation=0;this.closing=Promise.resolve();this.closed=true; }
  async connect(controller,options,canvas) {
    const closing=this.disconnect(false),lifetime=this.lifetime;await closing;
    if(lifetime!==this.lifetime)return;
    this.canvas=canvas;
    this.bitmapContext=typeof createImageBitmap==='function'?canvas.getContext('bitmaprenderer',{alpha:false}):null;
    this.context=this.bitmapContext||canvas.getContext('2d',{alpha:false});
    this.options={...options};this.captureOptions={...options};this.audioEnabled=options.audio;this.controller=controller;this.closed=false;this.hasFrame=false;this.failures=0;this.recovering=false;
    this.screenResize=new ResizeObserver(()=>{this.resizeFrame=true;});
    this.screenResize.observe(canvas.parentElement);
    return this.open();
  }
  async open() {
    if(this.closed)return;
    const generation=++this.generation,controller=this.controller,options=this.captureOptions;this.started=performance.now();this.ready=null;this.sample=null;this.frameCount=0;this.lastPing=0;this.bytes=0;this.displayed=false;this.arrivals=new Map();this.processing=[];this.droppedFrames=0;this.waitingKey=false;this.configuring=null;
    this.receivedFrames=0;this.decodedFrames=0;this.renderSamples=[];this.refreshSamples=[];
    this.previousTick=undefined;this.previousPaint=undefined;this.resizeFrame=true;
    this.renderJob=requestAnimationFrame(time=>this.renderTick(time,generation));
    // 교시: "원격 데스크톱이든, 파일시스템 조회든, 무엇이든 로컬 컨트롤러와 HTTP 프로토콜 상에서 통신하는 것을 원칙으로 한다."
    const effective={...options};
    const failed=error=>{if(generation===this.generation&&!this.closed)this.fail(error);};
    if(this.bridge)return this.openBridge(generation,failed);
    try {
    if(!('VideoDecoder' in window))throw Object.assign(Error('This browser lacks WebCodecs. Open the console in a current desktop browser.'),{retryable:false});
    // 교시: "내가 보는 화면에선 모든 기능이 정상 작동하고, 모두 즉각 반응하고, 모든 창이 즉시 띄워지고, 모든 기능이 바로 수행되고"
    // Audio plays from the page activation; the picture starts at once.
    if(options.audio){this.audioContext=new AudioContext({latencyHint:'interactive',sampleRate:48000});this.audioContext.resume();this.nextAudio=0;}
    if(this.closed||generation!==this.generation)return;
    // A lost HTTP reply must resume the same durable request. A new capture
    // gets a new identifier only after that request has returned its session.
    const pending=this.pendingSession ||= {id:Array.from(crypto.getRandomValues(new Uint8Array(32)),value=>value.toString(16).padStart(2,'0')).join(''),controller};
    const opening=this.request('/v1/desktop/sessions','POST',{controller,options:effective,requestId:pending.id});
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // A replaced request still owns its eventual capture until native stop
    // completes. Its request identifier is not the returned session identifier.
    pending.work=opening.then(session=>{if(this.closed||generation!==this.generation)return this.stopSession(controller,session.session);},()=>{});
    const session=await opening;
    if(this.pendingSession===pending)this.pendingSession=null;
    if(this.closed||generation!==this.generation){await pending.work;return;}
    if(session.closed){failed(Error('desktop-session-refresh'));return;}
    this.session=session.session;
    const ws=this.socket=new WebSocket(session.url);ws.binaryType='arraybuffer';
    ws.onopen=()=>{
      if(this.closed||generation!==this.generation)return;
      try{
        ws.send(JSON.stringify({role:'viewer',session:session.session,token:this.token()}));
        this.ping=setInterval(()=>{
          if(this.closed||generation!==this.generation)return;
          // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
          // Frame delivery and transport liveness have separate lifetimes.
          // Keep the open socket through package deployment and decoder work.
          try{this.heartbeat();}catch(error){failed(error);}
        },heartbeatMilliseconds);
      }catch(error){failed(error);}
    };
    ws.onmessage=event=>{if(generation!==this.generation)return;try{this.heartbeat();if(typeof event.data==='string'){this.control(JSON.parse(event.data)).catch(failed);}else{this.media(new Uint8Array(event.data)).catch(failed);}}catch(error){failed(error);}};
    ws.onerror=()=>failed(Error('desktop-transport-error'));ws.onclose=()=>failed(Error('desktop-transport-closed'));
    this.bind(this.canvas);this.onState({state:this.hasFrame?'reconnecting':'connecting',displayed:this.hasFrame});
    }catch(error){
      if(generation!==this.generation||this.closed)return;
      failed(error);
    }
  }
  heartbeat(){
    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게 하는 것을 포함한다."
    // Incoming video keeps the session alive when a background tab throttles
    // its interval callbacks. The interval also covers a quiet connection.
    const now=performance.now();if(now-this.lastPing<heartbeatMilliseconds)return;
    this.lastPing=now;this.send({type:'ping',time:Date.now()});
  }
  openBridge(generation,failed){
    const legacy=this.captureOptions.codec==='jpeg';
    if(!legacy&&!('VideoDecoder' in window)){
      failed(Object.assign(Error('This browser lacks WebCodecs. Open the console in a current desktop browser.'),{retryable:false}));
      return;
    }
    const ws=this.socket=new WebSocket(this.bridge(this.controller,this.captureOptions));ws.binaryType='arraybuffer';this.clipboardBridge=false;this.soundBridge=false;this.folder=undefined;
    this.bridgeSequence=undefined;this.bridgeTime=0;this.videoConfig=null;this.waitingKey=true;
    let decodingJpeg=false;
    ws.onmessage=async event=>{
      if(generation!==this.generation)return;
      try{
        if(typeof event.data==='string'){
          const value=JSON.parse(event.data);
          if(value.type==='clipboard-ready'){this.clipboardBridge=true;if(this.ready)this.startClipboard();}
          else if(value.type==='sound-ready'){this.soundBridge=true;if(this.captureOptions.audio)this.hearBridge(generation);}
          else if(value.type==='folder')this.folder=value.path;
          else await this.control(value);
          return;
        }
        const bytes=new Uint8Array(event.data);
        if(bytes[0]===SOUND&&this.audio?.state==='configured'){
          this.audio.decode(new EncodedAudioChunk({type:'key',timestamp:this.soundTime+=10000,data:bytes.subarray(1)}));
        }else if(bytes[0]===1&&bytes.length>7){
          if(!this.video){
            if(!('VideoDecoder' in window))throw Object.assign(Error('This browser lacks WebCodecs. Open the console in a current desktop browser.'),{retryable:false});
            this.video=new VideoDecoder({
              output:frame=>{try{this.displayBridge(frame,this.videoConfig?.codec==='vp8'?'vp8':'h264',generation);}catch(error){failed(error);}},
              error:failed,
            });
          }
          this.bridgeVideo(bytes);
        }else if(legacy&&bytes[0]===0xff&&bytes[1]===0xd8){
          this.receivedFrames++;
          if(decodingJpeg)return;
          const received=performance.now();
          decodingJpeg=true;this.bytes+=bytes.length;
          try{
            const bitmap=await createImageBitmap(new Blob([bytes],{type:'image/jpeg'}));
            if(generation===this.generation)this.recordDecode(received);
            this.displayBridge(bitmap,'jpeg',generation);
          }finally{decodingJpeg=false;}
        }
      }catch(error){failed(error);}
    };
    ws.onerror=()=>failed(Error('desktop-transport-error'));ws.onclose=()=>failed(Error('desktop-transport-closed'));
    this.bind(this.canvas);this.onState({state:this.hasFrame?'reconnecting':'connecting',displayed:this.hasFrame});
  }
  displayBridge(frame,codec,generation){
    if(generation!==this.generation||this.closed){frame.close();return;}
    const first=!this.ready;
    this.ready ??= {options:{codec,fps:this.captureOptions.fps},capabilities:{},encoder:'auto'};
    this.ready.options.width=frame.displayWidth ?? frame.width;this.ready.options.height=frame.displayHeight ?? frame.height;
    this.display(frame);
    if(first&&this.clipboardBridge)this.startClipboard();
  }
  bridgeVideo(bytes){
    this.receivedFrames++;
    const received=performance.now(),codec=bytes[1],key=bytes[2]===1;
    const sequence=new DataView(bytes.buffer).getUint32(3,true);
    const gap=this.bridgeSequence!==undefined&&sequence!==((this.bridgeSequence+1)>>>0);
    this.bridgeSequence=sequence;
    this.bytes+=bytes.length;
    // Allow a short burst to drain. Reset when a reference is missing, the
    // decoder queue fills, or pending work stays queued past 50 ms.
    const oldest=this.arrivals.values().next().value;
    const overdue=oldest!==undefined&&received-oldest>=50;
    const queued=this.video.decodeQueueSize;
    const backlog=queued>=8||(overdue&&(queued>=3||this.arrivals.size>=8));
    if(this.video.state==='configured'&&(gap||backlog)){
      this.video.reset();this.arrivals.clear();this.waitingKey=true;
    }
    if(this.waitingKey&&!key){this.droppedFrames++;return;}
    const payload=bytes.subarray(7);
    if(this.video.state==='unconfigured'){
      const name=codec===1?'vp8':codec===2?avcCodec(payload):undefined;
      if(!name)return;
      this.videoConfig={codec:name,optimizeForLatency:true};
      this.video.configure(this.videoConfig);
    }
    this.waitingKey=false;
    const timestamp=this.bridgeTime+=16667;
    this.arrivals.set(timestamp,received);
    this.video.decode(new EncodedVideoChunk({type:key?'key':'delta',timestamp,data:key&&codec===2?lowLatencyAvc(payload):payload}));
  }
  statistics(){
    if(!this.displayed)return;
    const now=performance.now(),previous=this.sample;
    const seconds=Math.max(.001,(now-previous.time)/1000);
    const percentile=(samples,p)=>samples.length?[...samples].sort((a,b)=>a-b)[Math.ceil(samples.length*p)-1]:undefined;
    const slow=this.renderSamples.filter(sample=>sample.interval!==undefined).map(sample=>sample.interval).sort((a,b)=>b-a);
    const low=slow.slice(0,Math.ceil(slow.length*.01));
    const refresh=percentile(this.refreshSamples,.5);
    this.onState({
      state:'statistics',latency:this.latency,processingMs:percentile(this.processing,.95),
      drawMs:percentile(this.renderSamples.map(sample=>sample.draw),.95),
      refreshFps:refresh?1000/refresh:undefined,refreshP95Ms:percentile(this.refreshSamples,.95),
      fps1pctLow:low.length?1000*low.length/low.reduce((total,interval)=>total+interval,0):undefined,
      droppedFrames:this.droppedFrames,receivedFps:(this.receivedFrames-previous.received)/seconds,
      decodedFps:(this.decodedFrames-previous.decoded)/seconds,
      fps:Math.round((this.frameCount-previous.frames)/seconds),mbps:((this.bytes-previous.bytes)*8/seconds/1e6).toFixed(1),
    });
    this.resetSample(now);
  }
  resetSample(time){
    this.sample={time,frames:this.frameCount,bytes:this.bytes,received:this.receivedFrames,decoded:this.decodedFrames};
    this.renderSamples=[];this.refreshSamples=[];this.processing=[];
  }
  recordDecode(received){
    if(this.processing.length<480)this.processing.push(performance.now()-received);
  }
  // The decoder of the ready message of the original for the sound of the
  // bridge, then HEAR 1 to the controller.
  hearBridge(generation){
    if(this.audio||!('AudioDecoder' in window)||this.socket?.readyState!==WebSocket.OPEN)return;
    if(!this.audioContext){this.audioContext=new AudioContext({latencyHint:'interactive',sampleRate:48000});this.audioContext.resume();this.nextAudio=0;}
    this.soundTime=0;
    this.audio=new AudioDecoder({output:data=>{if(generation!==this.generation){data.close();return;}try{this.playAudio(data);}catch(error){this.fail(error);}},error:error=>{if(generation===this.generation)this.notify(error.message,true);}});
    const header=new Uint8Array(19);header.set(new TextEncoder().encode('OpusHead'));header[8]=1;header[9]=2;new DataView(header.buffer).setUint32(12,48000,true);
    this.audio.configure({codec:'opus',sampleRate:48000,numberOfChannels:2,description:header});
    this.socket.send(Uint8Array.from([HEAR,1]));
  }
  sendBridge(value){
    if(value.type==='clipboard-get'||value.type==='clipboard-set'){
      if(!this.clipboardBridge||this.socket?.readyState!==WebSocket.OPEN)return;
      const text=new TextEncoder().encode(value.type==='clipboard-set'?value.text:''),record=new Uint8Array(text.length+1);
      record[0]=value.type==='clipboard-set'?CLIPBOARD_SET:CLIPBOARD_GET;record.set(text,1);this.socket.send(record);return;
    }
    const word=(ratio,size)=>{const number=Math.floor(Math.max(0,Math.min(65535,size-1,ratio*size)));return [number>>8,number&255];};
    const records=value.type==='pointer'&&this.displayed?[[POINTER,...word(value.x,this.ready.options.width),...word(value.y,this.ready.options.height)]]
      :value.type==='button'&&BUTTONS[value.button]?[[BUTTON,BUTTONS[value.button],value.down?1:0]]
      :value.type==='key'&&CODES[value.code]?[[KEY,CODES[value.code],value.down?1:0]]
      :value.type==='scroll'&&value.y?[[BUTTON,value.y<0?WHEEL_UP:WHEEL_DOWN,1],[BUTTON,value.y<0?WHEEL_UP:WHEEL_DOWN,0]]:[];
    for(const record of records)if(this.socket?.readyState===WebSocket.OPEN)this.socket.send(Uint8Array.from(record));
  }
  send(value){
    if(this.bridge)return this.sendBridge(value);
    if(this.socket?.readyState===WebSocket.OPEN){if(this.socket.bufferedAmount>4*1024*1024)throw Error('The send queue is full. Check the network.');this.socket.send(JSON.stringify(value));}
  }
  async control(value){
    if(value.type==='ready'){
      if(this.ready)throw Error('Duplicate screen connection details. Connect again.');
      this.ready=value;this.commandAbort?.abort();this.startClipboard();
      const generation=this.generation,frame=frame=>{if(generation!==this.generation){frame.close?.();return;}try{this.display(frame);}catch(error){this.fail(error);}},fail=error=>{if(generation===this.generation)this.fail(error);};
      this.video=new VideoDecoder({output:frame,error:fail});
      if(value.audio && this.audioContext && 'AudioDecoder' in window){
        this.audio=new AudioDecoder({output:data=>{if(generation!==this.generation){data.close();return;}try{this.playAudio(data);}catch(error){this.fail(error);}},error:error=>{if(generation===this.generation)this.notify(error.message,true);}});
        const header=new Uint8Array(19);header.set(new TextEncoder().encode('OpusHead'));header[8]=1;header[9]=2;new DataView(header.buffer).setUint32(12,48000,true);
        this.audio.configure({codec:'opus',sampleRate:48000,numberOfChannels:2,description:header});
      }
    }else if(value.type==='pong'){this.latency=Math.max(0,Date.now()-value.time);
    }else if(value.type==='clipboard'){await this.receiveClipboard(value.text,value.version);
    }else if(value.type==='clipboard-files'){await this.receiveClipboardFiles(value.offer,value.version);
    }else if(value.type==='clipboard-set'){this.clipboardAcknowledged(value.version);
    }else if(value.type==='clipboard-error'){if(this.clipboard){
      if(value.code==='busy'){
        if(value.operation==='get')this.clipboard.requested=0;
        else if(value.operation==='set'&&this.clipboard.sending)this.clipboard.sending.retry=true;
      }else{this.clipboard.requested=0;this.clipboard.sending=null;this.clipboardWarning('The remote clipboard is unavailable. Check the device sign-in and clipboard permission.');}
    }
    }else if(value.type==='ended'||value.type==='reset'){this.fail(Error('desktop-session-refresh'));
    }else if(value.type==='error'){const message=({encoder:'The selected encoder failed to start. Check the device GPU driver and encoder settings.',capture:'Screen capture failed. Check the device screen recording permission and monitor connection.',input:'Keyboard and mouse control failed to start. Check the device accessibility permission.',audio:'Audio capture failed. Check the device audio device and permission.',stream:'Check the device screen connection.'})[value.code] || value.message || 'Check the screen connection.';if(value.fatal)this.fail(Object.assign(Error(message),{retryable:!['encoder','capture','input','audio'].includes(value.code)}));else this.notify(message,true);}
  }
  display(frame){
    if(this.closed||!this.ready){frame.close?.();return;}
    this.decodedFrames++;
    const timestamp=frame.timestamp;
    const arrived=this.arrivals.get(timestamp);
    if(arrived!==undefined)this.recordDecode(arrived);
    for(const pending of this.arrivals.keys())if(pending<=timestamp)this.arrivals.delete(pending);
    if(this.bitmapContext&&typeof frame.displayWidth==='number'){
      this.pendingFrame?.close();
      this.pendingFrame=frame;
      if(!this.convertingFrame)this.convertFrame(this.generation);
    }else{
      this.queueFrame(frame);
    }
    // 교시: "모든 기능이 정상 작동하고, 모두 즉각 반응하고"
    // The stream owner keeps its video within reach of this decoded picture.
    this.send({type:'seen',time:timestamp});
  }
  queueFrame(frame){
    this.frame?.close();
    this.frame=frame;
    this.unpaintedFrame=true;
  }
  async convertFrame(generation){
    this.convertingFrame=true;
    try{
      // Keep one conversion in flight and retain only the latest waiting frame.
      while(this.pendingFrame&&generation===this.generation){
        const frame=this.pendingFrame;
        this.pendingFrame=null;
        let bitmap;
        try{bitmap=await createImageBitmap(frame);}
        finally{frame.close();}
        if(generation!==this.generation){bitmap.close();return;}
        this.queueFrame(bitmap);
      }
    }catch(error){
      if(generation===this.generation)this.fail(error);
    }finally{
      if(generation===this.generation)this.convertingFrame=false;
    }
  }
  renderTick(time,generation){
    if(this.closed||generation!==this.generation)return;
    try{
      if(this.sample&&this.previousTick!==undefined)this.refreshSamples.push(time-this.previousTick);
      this.previousTick=time;
      if(this.unpaintedFrame||this.resizeFrame){
        const start=performance.now();
        if(this.paintFrame()&&this.unpaintedFrame){
          this.renderSamples.push({interval:this.previousPaint===undefined?undefined:time-this.previousPaint,draw:performance.now()-start});
          this.previousPaint=time;this.unpaintedFrame=false;this.hasFrame=true;this.frameCount++;
          this.connected();
        }
      }
      if(this.sample&&performance.now()-this.sample.time>=1000)this.statistics();
      if(generation===this.generation)this.renderJob=requestAnimationFrame(next=>this.renderTick(next,generation));
    }catch(error){this.fail(error);}
  }
  paintFrame(){
    if(!this.ready||(!this.frame&&!this.hasFrame))return false;
    const canvas=this.canvas,screen=canvas.parentElement;
    const width=this.frame?.displayWidth ?? this.frame?.width ?? canvas.width;
    const height=this.frame?.displayHeight ?? this.frame?.height ?? canvas.height;
    if(this.resizeFrame||canvas.width!==width||canvas.height!==height){
      const scale=Math.min(screen.clientWidth/width,screen.clientHeight/height);
      if(!scale)return false;
      canvas.style.width=`${width*scale}px`;
      canvas.style.height=`${height*scale}px`;
      if(canvas.width!==width)canvas.width=width;
      if(canvas.height!==height)canvas.height=height;
      this.resizeFrame=false;
    }
    if(!this.unpaintedFrame)return false;
    if(this.bitmapContext){
      this.bitmapContext.transferFromImageBitmap(this.frame);
      this.frame=null;
    }else{
      this.context.drawImage(this.frame,0,0);
      this.frame.close();
      this.frame=null;
    }
    return true;
  }
  connected(){
    if(!this.closed&&!this.displayed&&this.frameCount){
      this.displayed=true;this.failures=0;this.resetSample(performance.now());this.onState({state:'connected',...this.ready});
    }
  }
  async configureVideo(bytes){
    const generation=this.generation,decoder=this.video;
    const codec=this.ready.options.codec;let name=codec==='vp9'?'vp09.00.10.08':codec==='av1'?'av01.0.08M.08':'avc1.42E01E';
    if(codec==='h264')name=avcCodec(bytes)||name;
    const config={codec:name,optimizeForLatency:true,hardwareAcceleration:'prefer-hardware',codedWidth:this.ready.options.width,codedHeight:this.ready.options.height};
    let support=await VideoDecoder.isConfigSupported(config);if(!support.supported){config.hardwareAcceleration='no-preference';support=await VideoDecoder.isConfigSupported(config);}if(!support.supported)throw Object.assign(Error('The browser cannot decode the selected codec. Choose another codec.'),{retryable:false});
    if(this.closed||generation!==this.generation||decoder!==this.video)return;this.videoConfig=support.config;decoder.configure(this.videoConfig);this.videoConfigured=true;
  }
  async media(bytes){
    const generation=this.generation;
    if(bytes.length<10||!this.ready||this.closed)return;this.bytes+=bytes.length;const timestamp=Number(new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength).getBigUint64(2,true)),payload=bytes.subarray(10);
    if(bytes[0]===1){
      this.receivedFrames++;
      const received=performance.now(),key=bytes[1]===1;
      if(!this.videoConfigured){
        if(!this.configuring){if(!key)return;this.configuring=this.configureVideo(payload);}
        await this.configuring;
      }
      if(!this.videoConfigured||this.closed||generation!==this.generation)return;
      // A late decoder must restart at a keyframe; dropping arbitrary deltas
      // would corrupt its references. Bound queued decode work to 50 ms.
      if(this.video.decodeQueueSize>Math.max(2,Math.ceil(this.ready.options.fps/20))){
        this.video.reset();this.video.configure(this.videoConfig);this.waitingKey=true;
        this.arrivals.clear();
      }
      if(this.waitingKey&&!key){this.droppedFrames++;return;}
      this.waitingKey=false;this.arrivals.set(timestamp,received);
      const data=key&&this.ready.options.codec==='h264'?lowLatencyAvc(payload):payload;
      this.video.decode(new EncodedVideoChunk({type:key?'key':'delta',timestamp,data}));
    }else if(bytes[0]===2&&this.audio?.state==='configured')this.audio.decode(new EncodedAudioChunk({type:'key',timestamp,data:payload}));
  }
  bind(canvas){
    this.abort=new AbortController();const options={signal:this.abort.signal};canvas.tabIndex=0;
    canvas.addEventListener('pointermove',event=>{
      if(!this.options.input||(this.pointer!==null&&this.pointer!==event.pointerId))return;
      if(document.pointerLockElement!==canvas){const point=this.coordinates(event);if(point)this.send(point);}
      // Chorded button transitions arrive as pointermove, including while
      // the pointer is locked. Only the pointer that began here owns them.
      if(this.pointer===event.pointerId)this.syncButtons(event.buttons);
    },options);
    document.addEventListener('mousemove',event=>{
      if(!this.options.input||document.pointerLockElement!==canvas)return;
      this.relativeX=(this.relativeX||0)+event.movementX;this.relativeY=(this.relativeY||0)+event.movementY;
      const x=Math.max(-32767,Math.min(32767,Math.trunc(this.relativeX))),y=Math.max(-32767,Math.min(32767,Math.trunc(this.relativeY)));
      this.relativeX-=x;this.relativeY-=y;if(x||y)this.send({type:'relative-pointer',x,y});
    },options);
    document.addEventListener('pointerlockchange',()=>{const locked=document.pointerLockElement===canvas;this.relativeX=0;this.relativeY=0;if(!locked)this.release();this.onState({state:'pointer-lock',locked});},options);
    canvas.addEventListener('pointerdown',event=>{if(!this.options.input||(this.pointer!==null&&this.pointer!==event.pointerId))return;const locked=document.pointerLockElement===canvas,point=locked?null:this.coordinates(event);if(!locked&&!point)return;event.preventDefault();canvas.focus();this.pointer=event.pointerId;if(!locked){canvas.setPointerCapture(event.pointerId);this.send(point);}this.syncButtons(event.buttons);},options);
    canvas.addEventListener('pointerup',event=>{if(this.options.input&&this.pointer===event.pointerId){event.preventDefault();this.releasePointer();}},options);
    // Normal button release also loses capture. It must not release keys.
    for(const type of ['pointercancel','lostpointercapture'])canvas.addEventListener(type,event=>{if(this.pointer===event.pointerId)this.releasePointer();},options);
    canvas.addEventListener('contextmenu',e=>e.preventDefault(),options);
    // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
    // WheelEvent carries fractional pixels, lines, or pages. Preserve each
    // axis remainder so a stream of small touchpad deltas reaches native input.
    // https://www.w3.org/TR/pointerevents4/#interface-wheelevent
    canvas.addEventListener('wheel',event=>{
      if(!this.options.input)return;event.preventDefault();
      const line=event.deltaMode===WheelEvent.DOM_DELTA_LINE,page=event.deltaMode===WheelEvent.DOM_DELTA_PAGE;
      this.scrollX=(this.scrollX||0)+event.deltaX*(line?1:page?canvas.clientWidth/40:1/40);
      this.scrollY=(this.scrollY||0)+event.deltaY*(line?1:page?canvas.clientHeight/40:1/40);
      while(Math.abs(this.scrollX)>=1||Math.abs(this.scrollY)>=1){
        const x=Math.max(-1000,Math.min(1000,Math.trunc(this.scrollX))),y=Math.max(-1000,Math.min(1000,Math.trunc(this.scrollY)));
        this.send({type:'scroll',x,y});this.scrollX-=x;this.scrollY-=y;
      }
    },{...options,passive:false});
    for(const type of ['keydown','keyup'])canvas.addEventListener(type,event=>{
      if(!this.options.input||event.isComposing)return;
      if(event.code==='Escape'&&document.pointerLockElement===canvas){if(type==='keydown')this.unlockPointer();return;}
      // Let the browser deliver its paste event, including file clipboard
      // items, before injecting the remote paste shortcut.
      if((event.ctrlKey||event.metaKey)&&event.code==='KeyV'){
        if(type==='keydown'&&!event.repeat&&this.clipboard?.nativeFiles){clearTimeout(this.pasteTimer);this.pasteTimer=setTimeout(()=>this.pasteNative().catch(error=>this.notify(error.message,true)),150);}
        return;
      }
      // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
      // UI Events repeats keydown while a key is held; each event reaches
      // native input while the set retains one key for release.
      // https://www.w3.org/TR/uievents/#dom-keyboardevent-repeat
      event.preventDefault();const down=type==='keydown';
      if(down)this.down.add(event.code);else this.down.delete(event.code);
      this.send({type:'key',code:event.code,down});
      if(down&&(event.ctrlKey||event.metaKey)&&['KeyC','KeyX'].includes(event.code))setTimeout(()=>this.requestClipboard(),100);
    },options);
    canvas.addEventListener('paste',event=>{
      if(!this.options.input||!this.ready||this.closed)return;
      clearTimeout(this.pasteTimer);
      event.preventDefault();const files=[...(event.clipboardData?.files || [])];
      const entries=[...(event.clipboardData?.items || [])].map(item=>item.webkitGetAsEntry?.()).filter(Boolean);
      const text=event.clipboardData?.types.includes('text/plain')?event.clipboardData.getData('text/plain'):undefined;
      this.pasteContents(files,entries,text).catch(error=>this.notify(error.message,true));
    },options);
    canvas.addEventListener('focus',()=>this.syncClipboard(true),options);
    canvas.addEventListener('pointerdown',()=>this.syncClipboard(true),options);
    window.addEventListener('focus',()=>this.syncClipboard(true),options);
    document.addEventListener('visibilitychange',()=>{if(!document.hidden)this.syncClipboard(true);},options);
    document.addEventListener('copy',()=>setTimeout(()=>this.syncClipboard(true),0),options);
    navigator.clipboard?.addEventListener?.('clipboardchange',()=>this.syncClipboard(),options);
    canvas.addEventListener('compositionend',event=>{if(this.options.input&&event.data)this.send({type:'text',text:event.data});},options);
    canvas.addEventListener('blur',()=>{this.release();this.unlockPointer();},options);window.addEventListener('blur',()=>{this.release();this.unlockPointer();},options);document.addEventListener('visibilitychange',()=>{if(document.hidden){this.release();this.unlockPointer();}},options);
  }
  coordinates(event){
    if(!this.displayed)return null;
    const {left,top,width,height}=this.canvas.getBoundingClientRect();
    if(!width||!height)return null;
    const x=(event.clientX-left)/width,y=(event.clientY-top)/height;
    return x>=0&&x<=1&&y>=0&&y<=1?{type:'pointer',x,y}:null;
  }
  async lockPointer(){
    if(this.closed||!this.options.input||!this.ready?.capabilities?.relativePointer)return;
    if(!this.canvas.requestPointerLock)throw Error('This browser lacks mouse lock.');
    this.canvas.focus();
    try{await this.canvas.requestPointerLock({unadjustedMovement:true});}
    catch(error){if(error.name!=='NotSupportedError')throw Error('Mouse lock failed. Return to the screen and press again.');await this.canvas.requestPointerLock();}
  }
  unlockPointer(){if(typeof document!=='undefined'&&document.pointerLockElement===this.canvas)document.exitPointerLock();}
  async setInput(enabled){
    this.release();if(!enabled)this.unlockPointer();this.options.input=enabled;
    if(enabled&&!this.captureOptions.input){this.captureOptions.input=true;await this.restartCapture();}
  }
  // 교시: "원격 데스크톱 기능을 추가하라, KVM, 오디오 지원"
  // Enabling a source omitted at capture start requires a new native session.
  // Keep its last picture while the current user selection takes effect.
  // 교시: "컨트롤러의 모든 기능은 브라우저에서 클릭이나 반응 시 0.1초 안에 응답해야 한다는 영구적 조건"
  async configure(options){
    const capture=this.captureOptions;
    const changed=['monitor','width','height','fps','bitrateKbps','codec','encoder'].some(key=>options[key]!==capture[key])
      || options.input&&!capture.input
      || options.audio&&(!capture.audio||options.audioSource!==capture.audioSource);
    if(changed){this.options={...options};this.captureOptions={...options};this.audioEnabled=options.audio;return this.restartCapture();}
    const work=[];
    if(options.input!==this.options.input)work.push(this.setInput(options.input));
    if(options.audio!==this.options.audio)work.push(this.setAudio(options.audio));
    this.options={...options};
    await Promise.all(work);
    if(this.ready)this.onState({state:'connected',...this.ready});
  }
  async restartCapture(){
    if(this.closed)return;
    const lifetime=++this.lifetime;this.recovering=true;clearTimeout(this.retryTimer);this.cancelPending();
    this.onState({state:'reconnecting',displayed:this.hasFrame});
    await this.closeTransport();
    if(this.closed||lifetime!==this.lifetime)return;
    this.recovering=false;return this.open();
  }
  clearAudio(){
    for(const source of this.audioSources){source.onended=null;try{source.stop();}catch{}source.disconnect();}
    this.audioSources.clear();this.nextAudio=0;
    this.audioClock=this.audioContext?.getOutputTimestamp?.().performanceTime || 0;
  }
  playAudio(data){
    try{
      if(this.closed||!this.audioEnabled||!this.audioContext)return;
      const context=this.audioContext,now=context.currentTime;
      // Keep one continuous audio clock across packet bursts. Cancelling
      // queued sources at 80 ms cuts otherwise valid sound on every burst.
      // Only a long backlog is stale enough to restart playout.
      if(this.nextAudio>now+.5)this.clearAudio();
      // A resumed context can report a frozen clock while the output device
      // starts. Begin with current audio when that device advances.
      if(!this.nextAudio){
        const output=context.getOutputTimestamp?.();
        if(output&&output.performanceTime<=(this.audioClock || 0))return;
      }
      // Prebuffer only when starting. A packet at the clock boundary
      // continues immediately instead of inserting another 40 ms gap.
      this.nextAudio=this.nextAudio?Math.max(this.nextAudio,now):now+.04;
      const buffer=context.createBuffer(data.numberOfChannels,data.numberOfFrames,data.sampleRate);
      for(let i=0;i<data.numberOfChannels;i++)data.copyTo(buffer.getChannelData(i),{planeIndex:i,format:'f32-planar'});
      const source=context.createBufferSource();source.buffer=buffer;source.connect(context.destination);
      this.audioSources.add(source);source.onended=()=>{source.disconnect();this.audioSources.delete(source);};
      source.start(this.nextAudio);this.nextAudio+=buffer.duration;
    }finally{data.close();}
  }
  async setAudio(enabled){
    this.audioEnabled=enabled;this.options.audio=enabled;this.clearAudio();
    if(this.bridge&&this.soundBridge&&this.audio&&this.socket?.readyState===WebSocket.OPEN)this.socket.send(Uint8Array.from([HEAR,enabled?1:0]));
    if(enabled&&!this.captureOptions.audio){this.captureOptions.audio=true;await this.restartCapture();return;}
    if(this.audioContext){if(enabled)await this.audioContext.resume();else await this.audioContext.suspend();}
  }
  syncButtons(mask){
    for(let button=0;button<buttonMasks.length;button++){
      const down=!!(mask&buttonMasks[button]);if(this.buttons.has(button)===down)continue;
      if(down)this.buttons.add(button);else this.buttons.delete(button);
      this.send({type:'button',button,down});
    }
  }
  releasePointer(){
    this.syncButtons(0);const pointer=this.pointer;this.pointer=null;
    if(pointer!==null&&this.canvas?.hasPointerCapture(pointer))this.canvas.releasePointerCapture(pointer);
  }
  release(){if(this.socket?.readyState===WebSocket.OPEN)this.send({type:'release'});this.down.clear();this.buttons.clear();this.releasePointer();this.scrollX=0;this.scrollY=0;}
  startClipboard(){
    // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
    // The local browser already shares the controller's native clipboard.
    // Rewriting its text would discard formats owned by another application.
    if(this.sharedClipboard)return;
    this.clipboard={local:undefined,remote:undefined,pending:undefined,requested:0,sending:null,reading:false,writing:false,allowed:false,warned:false,generation:this.generation};
    clearInterval(this.clipboardTimer);
    this.clipboardTimer=setInterval(()=>this.syncClipboard(),650);
    const state=this.clipboard;
    navigator.permissions?.query({name:'clipboard-read'}).then(permission=>{
      if(this.clipboard!==state||this.closed)return;
      const changed=()=>{state.allowed=permission.state==='granted';this.syncClipboard();};
      permission.addEventListener('change',changed,{signal:this.abort.signal});changed();
    }).catch(()=>{});
    this.syncClipboard(true);
  }
  clipboardWarning(message='Allow clipboard access in the browser site settings for automatic clipboard sync. Pasting on the screen keeps working.'){
    if(!this.clipboard||this.clipboard.warned||this.closed)return;
    this.clipboard.warned=true;this.notify(message,true);
  }
  requestClipboard(){
    const state=this.clipboard;if(!state||this.closed||!this.ready||state.sending||state.transferring||state.pendingFileVersion)return;
    if(state.requested&&Date.now()-state.requested<5000)return;
    state.requested=Date.now();this.send({type:'clipboard-get'});
  }
  async syncClipboard(gesture=false){
    const state=this.clipboard;if(!state||this.closed||!this.ready||state.transferring||state.syncing)return;
    state.syncing=true;
    try{
      // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
      // Busy native clipboard access keeps the text and paste intent until
      // acknowledgement; the next normal synchronization pass retries it.
      if(this.options.input&&state.sending?.retry){this.send({type:'clipboard-set',text:state.sending.text});state.sending.retry=false;}
      if(this.options.input&&!state.sending){
        const native=await this.onState({state:'clipboard-local',version:state.localVersion});
        if(this.closed||state!==this.clipboard||state.transferring)return;
        state.nativeAvailable=!!native;
        if(native&&native.version!==state.localVersion){
          if(native.offer){
            state.nativeFiles=true;state.files=true;state.pending=undefined;
            state.transferring=true;state.readyFileVersion=undefined;state.pendingFileVersion=native.version;
            // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
            // A native completion settles this version; a newer copy cancels it.
            try{
              const mirrored=await this.onState({state:'clipboard-send',offer:native.offer});
              if(mirrored){state.localVersion=native.version;state.pendingFileVersion=undefined;if(mirrored.version){state.remoteVersion=mirrored.version;state.readyFileVersion=native.version;}}
            }
            catch(error){this.clipboardWarning(error.message);}
            finally{state.transferring=false;}
          }else{
            state.localVersion=native.version;state.nativeFiles=false;state.readyFileVersion=undefined;state.pendingFileVersion=undefined;
            if(typeof native.text==='string'&&(native.text!==state.remote||state.files))this.sendClipboard(native.text);
          }
        }
      }
      // Native controller access remains active across tabs and windows.
      // Only the browser Clipboard API requires a focused document.
      if(!document.hidden&&document.hasFocus()&&!state.nativeAvailable&&!state.reading&&!state.sending&&(state.allowed||gesture)&&navigator.clipboard?.readText){
        state.reading=true;
        try{
          const text=await navigator.clipboard.readText();
          if(this.closed||state!==this.clipboard||state.transferring)return;
          state.allowed=true;
          if(state.files&&state.local===undefined)state.local=text;
          else if(text!==state.local){state.local=text;if(text!==state.remote)this.sendClipboard(text);}
        }catch{if(gesture)this.clipboardWarning();}
        finally{state.reading=false;}
      }
      if(state.pending!==undefined&&!state.sending)await this.writeClipboard();
    }catch(error){this.clipboardWarning(error.message);}
    finally{state.syncing=false;}
    this.requestClipboard();
  }
  async pasteNative(){
    const state=this.clipboard;
    while(state===this.clipboard&&!this.closed&&(state.transferring||state.syncing||state.sending))await new Promise(resolve=>setTimeout(resolve,10));
    if(state!==this.clipboard||this.closed)return false;
    if(state.nativeFiles&&state.readyFileVersion!==state.localVersion)state.localVersion=undefined;
    await this.syncClipboard(true);
    while(state===this.clipboard&&!this.closed&&state.sending)await new Promise(resolve=>setTimeout(resolve,10));
    if(state===this.clipboard&&!this.closed&&state.nativeFiles&&state.readyFileVersion===state.localVersion){this.pasteRemote();return true;}
    return false;
  }
  async pasteContents(files,entries,text){
    // 교시: "클립보드 (파일 송수신 포함)"
    if(this.sharedClipboard){this.pasteRemote();return;}
    if(this.clipboard?.nativeAvailable&&(await this.pasteNative()||this.clipboard?.nativeFiles))return;
    if(files.length||entries.length)await this.pasteFiles(files,entries);
    else if(typeof text==='string')this.sendClipboard(text,true);
  }
  sendClipboard(text,paste=false){
    const state=this.clipboard;if(!state||this.closed||!this.options.input)return;
    if(state.transferring){this.notify('Paste again after the file transfer completes.',true);return;}
    if(new TextEncoder().encode(text).length>1024*1024){this.notify('Clipboard text syncs up to 1 MiB.',true);return;}
    if(state.sending){state.next={text,paste};return;}
    state.files=false;state.nativeFiles=false;state.readyFileVersion=undefined;state.pendingFileVersion=undefined;state.offer=null;this.onState({state:'clipboard-text'});state.local=text;state.pending=undefined;state.sending={text,paste};
    this.send({type:'clipboard-set',text});
  }
  pasteRemote(){
    if(this.closed||!this.options.input)return;
    const modifier=this.platform==='macos'?'MetaLeft':'ControlLeft',held=this.down.has(modifier);
    const modifiers=[...this.down].filter(code=>code!==modifier&&/^(Control|Alt|Shift|Meta)(Left|Right)$/.test(code));
    // Use the remote platform's paste shortcut, then restore any other held
    // modifiers. Ordinary keys and pointer buttons keep their current state.
    for(const code of modifiers)this.send({type:'key',code,down:false});
    for(const [code,down] of [[modifier,true],['KeyV',true],['KeyV',false],[modifier,false]])if(code!==modifier||!held)this.send({type:'key',code,down});
    for(const code of modifiers)this.send({type:'key',code,down:true});
  }
  async pasteFiles(files,entries=[]){
    const state=this.clipboard;if(!state||this.closed)return;
    if(state.transferring)throw Error('Paste again after the file transfer completes.');
    state.transferring=true;state.next=null;state.pending=undefined;
    try{
      const deadline=Date.now()+5000;
      while((state.sending||state.reading||state.writing||state.requested)&&!this.closed&&state===this.clipboard){if(Date.now()>deadline)throw Error('Check the clipboard connection and paste again.');await new Promise(resolve=>setTimeout(resolve,10));}
      if(this.closed||state!==this.clipboard)return;
      try{state.local=await navigator.clipboard.readText();}catch{state.local=undefined;}
      const copied=await this.onState({state:'upload',files,entries,clipboard:true});
      if(this.closed||state!==this.clipboard)return;
      state.remoteVersion=copied?.version;state.files=true;this.pasteRemote();
    }finally{state.transferring=false;}
  }
  clipboardAcknowledged(version){
    const state=this.clipboard;if(!state?.sending||this.closed)return;
    const {text,paste}=state.sending;state.remote=text;state.remoteVersion=version;state.sending=null;
    if(paste)this.pasteRemote();
    if(state.next){const next=state.next;state.next=null;this.sendClipboard(next.text,next.paste);}
  }
  async receiveClipboardFiles(offer,version){
    const state=this.clipboard;if(!state||this.closed)return;state.requested=0;
    if(!offer?.id||state.sending||state.transferring||state.pendingFileVersion)return;
    this.onState({state:'clipboard-reference',offer});
    if(version&&version===state.remoteVersion)return;
    if(state.offer===offer.id){state.remoteVersion=version;this.onState({state:'clipboard-expiry',offer});return;}
    state.files=true;state.pending=undefined;
    if(!version&&offer.incoming)return;
    state.transferring=true;
    try{
      const mirrored=await this.onState({state:'clipboard-files',offer});
      if(this.closed||state!==this.clipboard)return;
      // 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로"
      // A failed transfer remains eligible for the next native offer.
      if(!mirrored)return;
      state.remoteVersion=version;state.offer=offer.id;
      if(!mirrored.version)return;
      state.localVersion=mirrored.version;state.readyFileVersion=mirrored.version;state.nativeAvailable=true;state.nativeFiles=true;
      try{state.local=await navigator.clipboard.readText();}catch{state.local=undefined;}
    }catch(error){this.clipboardWarning(error.message);}
    finally{state.transferring=false;}
  }
  async receiveClipboard(text,version){
    const state=this.clipboard;if(!state||this.closed)return;state.requested=0;
    if(typeof text!=='string'||state.sending||state.transferring||state.pendingFileVersion)return;
    if(version?version===state.remoteVersion:text===state.remote&&!state.files)return;
    state.remoteVersion=version;
    state.files=false;state.nativeFiles=false;state.readyFileVersion=undefined;state.offer=null;this.onState({state:'clipboard-text'});
    state.remote=text;state.pending=text;await this.writeClipboard();
  }
  async writeClipboard(){
    const state=this.clipboard;
    if(!state||state.pending===undefined||state.writing||state.sending||state.reading||state.transferring||this.closed)return;
    const text=state.pending;state.writing=true;
    try{
      const native=await this.onState({state:'clipboard-write',text,version:state.localVersion});
      if(native){state.localVersion=native.version;state.nativeAvailable=true;state.nativeFiles=false;}
      else if(document.hidden||!document.hasFocus())return;
      else if(navigator.clipboard?.writeText)await navigator.clipboard.writeText(text);
      else{this.clipboardWarning();return;}
      if(this.closed||state!==this.clipboard)return;
      state.local=text;if(state.pending===text)state.pending=undefined;
    }catch(error){if(error.status===0xe04){state.pending=undefined;return;}this.clipboardWarning(error.message);}finally{state.writing=false;}
  }
  fail(error){
    if(this.closed||this.recovering)return;
    // 교시: "오류 등 중요 진단 정보만 포함해야 한다."
    console.warn('Remote screen reconnecting',error.message);
    this.recovering=true;
    const lifetime=this.lifetime;
    if(error.retryable===false||[400,404,422].includes(error.status))this.cancelPending();
    const closing=this.closeTransport();
    this.onState({state:'reconnecting',displayed:this.hasFrame});
    // One recovery owns cleanup and the next attempt. Duplicate close/error
    // events cannot open competing capture sessions or revive a closed view.
    const delay=this.failures++?Math.min(3000,250*2**Math.min(this.failures-2,4)):0;
    closing.then(()=>{
      if(this.closed||lifetime!==this.lifetime)return;
      this.retryTimer=setTimeout(()=>{if(this.closed||lifetime!==this.lifetime)return;this.recovering=false;this.open();},delay);
    });
  }
  stopSession(controller,session){
    return session?this.request(`/v1/desktop/sessions/${session}`,'DELETE',{controller}).catch(()=>{}):Promise.resolve();
  }
  cancelPending(){
    const pending=this.pendingSession;this.pendingSession=null;
    if(pending)this.closing=Promise.allSettled([this.closing,pending.work]);
  }
  closeTransport(){
    ++this.generation;clearInterval(this.ping);clearInterval(this.clipboardTimer);clearTimeout(this.pasteTimer);
    cancelAnimationFrame(this.renderJob);this.unpaintedFrame=false;
    this.pendingFrame?.close();this.pendingFrame=null;this.convertingFrame=false;
    this.frame?.close();this.frame=null;
    this.abort?.abort();this.abort=null;
    try{this.release();}catch{this.down.clear();this.buttons.clear();this.pointer=null;}
    this.unlockPointer();this.clipboard=null;
    const socket=this.socket,session=this.session,context=this.audioContext;
    this.socket=null;this.session=null;this.audioContext=null;
    if(socket?.readyState===WebSocket.OPEN){try{socket.send(JSON.stringify({type:'stop'}));}catch{}}
    if(socket){socket.onopen=socket.onmessage=socket.onerror=socket.onclose=null;if(socket.readyState<2)socket.close();}
    const stopped=this.stopSession(this.controller,session);
    if(this.video&&this.video.state!=='closed')this.video.close();this.video=null;this.videoConfigured=false;this.configuring=null;this.arrivals?.clear();
    if(this.audio&&this.audio.state!=='closed')this.audio.close();this.audio=null;this.clearAudio();this.ready=null;
    // 교시: "작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
    // Release the native capture before the next session opens its encoder.
    this.closing=Promise.allSettled([this.closing,stopped,context?.close()]);
    return this.closing;
  }
  async disconnect(notify=true){
    ++this.lifetime;this.closed=true;clearTimeout(this.retryTimer);this.cancelPending();
    this.screenResize?.disconnect();
    this.screenResize=null;
    const closing=this.closeTransport();
    if(notify)this.onState({state:'ended',displayed:this.hasFrame});
    await closing;
  }
}

function avcCodec(bytes){
  for(let i=2;i+4<bytes.length;i++){
    if(bytes[i-2]===0&&bytes[i-1]===0&&bytes[i]===1&&(bytes[i+1]&31)===7){
      return 'avc1.'+Array.from(bytes.subarray(i+2,i+5),byte=>byte.toString(16).padStart(2,'0')).join('');
    }
  }
}
