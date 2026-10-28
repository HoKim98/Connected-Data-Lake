// 교시: "영어 사용을 원칙으로 한다."
// GStreamer offer/answer messages use the authenticated desktop connection.
// ICE selects the media path; the browser verifies the peer's DTLS fingerprint.
export class DesktopPeer {
  constructor({iceServers=[],send,frame,fail,audio=()=>{},control=()=>{},inputReady=()=>{}}) {
    Object.assign(this,{send,frame,fail,audio,control,onInputReady:inputReady});this.closed=false;this.queue=Promise.resolve();this.candidates=[];
    const peer=this.peer=new RTCPeerConnection({iceServers,bundlePolicy:'max-bundle'});
    peer.onicecandidate=event=>{if(!this.closed&&event.candidate)this.send({ice:{candidate:event.candidate.candidate,sdpMLineIndex:event.candidate.sdpMLineIndex}});};
    peer.ontrack=event=>{this.track(event).catch(error=>{if(!this.closed)this.fail(error);});};
    peer.ondatachannel=({channel})=>{
      if(this.closed||channel.label!=='controller-input-v1'){channel.close();return;}
      if(this.input||!channel.ordered||channel.maxRetransmits!==null||channel.maxPacketLifeTime!==null){channel.close();this.fail(Error('The device input connection is invalid.'));return;}
      this.input=channel;
      channel.onopen=()=>{if(!this.closed){this.inputReady=true;this.onInputReady();}};
      channel.onmessage=event=>{if(this.closed)return;try{if(typeof event.data!=='string'||event.data.length>65536)throw Error('The device input response is invalid.');this.control(JSON.parse(event.data));}catch(error){this.fail(error);}};
      channel.onclosing=channel.onclose=()=>{this.inputReady=false;if(!this.closed)this.fail(Error('desktop-input-channel-closed'));};
      channel.onerror=()=>{if(!this.closed)this.fail(Error('Check the device input connection.'));};
    };
    peer.onconnectionstatechange=()=>{
      clearTimeout(this.reconnect);
      if(peer.connectionState==='failed')this.fail(Error('The direct device connection failed. Check the network connection.'));
      else if(peer.connectionState==='disconnected')this.reconnect=setTimeout(()=>{if(!this.closed)this.fail(Error('The direct device connection dropped.'));},5000);
    };
  }
  sendInput(value) {
    if(this.closed||!this.inputReady)return false;
    if(this.input?.readyState!=='open'){this.fail(Error('desktop-input-channel-closed'));return false;}
    const text=JSON.stringify(value);
    if(new TextEncoder().encode(text).length>65536||this.input.bufferedAmount>65536){this.fail(Error('desktop-input-channel-backpressure'));return false;}
    try{this.input.send(text);return true;}catch(error){this.fail(error);return false;}
  }
  signal(message) {
    this.queue=this.queue.then(async()=>{
      if(this.closed)return;
      if(message.sdp){
        if(message.sdp.type!=='offer'||this.peer.remoteDescription)throw Error('The screen connection details are invalid.');
        await this.peer.setRemoteDescription(message.sdp);if(this.closed)return;
        for(const candidate of this.candidates)await this.peer.addIceCandidate(candidate);
        this.candidates=[];
        const answer=await this.peer.createAnswer();if(this.closed)return;
        await this.peer.setLocalDescription(answer);if(this.closed)return;
        this.send({sdp:{type:'answer',sdp:this.peer.localDescription.sdp}});
      }else if(message.ice){
        if(this.peer.remoteDescription)await this.peer.addIceCandidate(message.ice);
        else {if(this.candidates.length>=128)throw Error('Too many screen connection candidates.');this.candidates.push(message.ice);}
      }else throw Error('The screen connection details are invalid.');
    });
    return this.queue;
  }
  async track({track,receiver}) {
    if(this.closed){track.stop();return;}
    if('jitterBufferTarget' in receiver)receiver.jitterBufferTarget=0;
    if('playoutDelayHint' in receiver)receiver.playoutDelayHint=0;
    if(track.kind==='audio'){
      if(this.audioTrack)throw Error('Duplicate audio stream.');
      this.audioTrack=track;await this.audio(track);return;
    }
    if(track.kind!=='video'){track.stop();return;}
    if(this.videoTrack)throw Error('Duplicate screen stream.');
    this.videoTrack=track;
    if('MediaStreamTrackProcessor' in window){
      const reader=this.reader=new MediaStreamTrackProcessor({track,maxBufferSize:1}).readable.getReader();
      try{while(!this.closed){const {value,done}=await reader.read();if(done)break;if(this.closed)value.close();else this.frame(value);}}
      finally{reader.releaseLock();}
    }else{
      const video=this.video=document.createElement('video');video.muted=true;video.autoplay=true;video.playsInline=true;video.srcObject=new MediaStream([track]);
      await video.play();
      // WebRTC's video element already owns the decoded frame. Drawing it
      // directly also works when the browser does not expose WebCodecs.
      const paint=()=>{if(this.closed)return;this.frame(video);this.paint=video.requestVideoFrameCallback(paint);};
      this.paint=video.requestVideoFrameCallback(paint);
    }
  }
  async statistics() {
    if(this.closed)return {};
    const report=await this.peer.getStats();let bytes=0,rtt,processingMs;
    for(const item of report.values()){
      if(item.type==='inbound-rtp'&&(item.kind==='video'||item.kind==='audio'))bytes+=item.bytesReceived||0;
      if(item.type==='inbound-rtp'&&item.kind==='video'){
        const previous=this.previous||{},count=(item.jitterBufferEmittedCount||0)-(previous.jitterBufferEmittedCount||0),frames=(item.framesDecoded||0)-(previous.framesDecoded||0);
        const jitter=item.jitterBufferDelay-(previous.jitterBufferDelay||0),decode=item.totalDecodeTime-(previous.totalDecodeTime||0);
        if(count>0&&frames>0&&Number.isFinite(jitter)&&jitter>=0&&Number.isFinite(decode)&&decode>=0)processingMs=Math.round((jitter/count+decode/frames)*1000);
        this.previous=item;
      }
      if(item.type==='transport'&&item.selectedCandidatePairId){const pair=report.get(item.selectedCandidatePairId);if(Number.isFinite(pair?.currentRoundTripTime))rtt=Math.round(pair.currentRoundTripTime*1000);}
    }
    return {bytes,rtt,processingMs};
  }
  async close() {
    if(this.closed)return;this.closed=true;clearTimeout(this.reconnect);
    this.peer.onconnectionstatechange=null;this.peer.ontrack=null;this.peer.onicecandidate=null;this.peer.ondatachannel=null;
    this.inputReady=false;
    if(this.input){this.input.onopen=null;this.input.onmessage=null;this.input.onclosing=null;this.input.onclose=null;this.input.onerror=null;this.input.close();this.input=null;}
    this.peer.close();this.videoTrack?.stop();this.audioTrack?.stop();
    if(this.reader)await this.reader.cancel().catch(()=>{});
    if(this.video){this.video.cancelVideoFrameCallback(this.paint);this.video.pause();this.video.srcObject=null;}
  }
}
