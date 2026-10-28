// 교시: "영어 사용을 원칙으로 한다."
// 교시: "브라우저에서 실행 시, 즉 \"원격으로 실행\" 옵션을 비활성화하면
// 동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
export const FILE_WORK_CHUNK=65536;
const DECODE_START=2, DECODE=3, DECODE_END=4, DECODE_HEADER=4;
const BZIP_START=7, BZIP=8, BZIP_END=9;
const XZ_START=10, XZ=11, XZ_END=12;
const DECODERS={gzip:[DECODE_START,DECODE,DECODE_END],bzip2:[BZIP_START,BZIP,BZIP_END],xz:[XZ_START,XZ,XZ_END]};
const ZIP_START=5, ZIP_STEP=6, ZIP_HEADER=16, ZIP_READ=0, ZIP_WRITE=1, ZIP_DONE=2;
export class FileWork {
  constructor() {this.worker=new Worker(new URL('./file-work-worker.js',import.meta.url),{type:'module'});}
  compress(bytes) {return this.run('gzip',bytes);}
  copy(bytes) {return this.run('copy',bytes);}
  // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
  async *decompress(bytes,format='gzip') {
    if(!this.decoding){this.decoding=DECODERS[format];await this.run('decode',new Uint8Array(),this.decoding[0]);}
    let offset=0;
    for(;;) {
      const result=await this.run('decode',bytes.subarray(offset),this.decoding[1]);
      const count=new DataView(result.buffer,result.byteOffset,DECODE_HEADER).getUint32(0,true);
      if(count>bytes.length-offset)throw Error('The archive range read is inconsistent.');
      offset+=count;
      const output=result.subarray(DECODE_HEADER);
      if(count===0&&output.length===0){if(offset!==bytes.length)throw Error('The archive content is unreadable.');return;}
      if(output.length)yield output;
    }
  }
  finishDecompression() {return this.run('decode',new Uint8Array(),this.decoding[2]);}
  // 교시: "동일한 바이트코드가 wasm32/64 으로 변환해 실행해야 한다."
  async *unzip(size,read) {
    const input=new Uint8Array(8);new DataView(input.buffer).setBigUint64(0,BigInt(size),true);
    let answer=await this.run('decode',input,ZIP_START);
    for(;;) {
      const header=new DataView(answer.buffer,answer.byteOffset,ZIP_HEADER),offset=Number(header.getBigUint64(0,true)),length=header.getUint32(8,true),kind=header.getUint32(12,true);
      if(kind===ZIP_DONE)return;
      if(kind===ZIP_READ) {
        if(!Number.isSafeInteger(offset)||length===0||length>FILE_WORK_CHUNK||offset+length>size)throw Error('The archive read range is inconsistent.');
        const bytes=await read(offset,length);if(bytes.length!==length)throw Error('The archive content is unreadable.');
        answer=await this.run('decode',bytes,ZIP_STEP);
      } else if(kind===ZIP_WRITE) {
        if(answer.length!==ZIP_HEADER+length)throw Error('The archive extraction result is inconsistent.');
        yield answer.subarray(ZIP_HEADER);answer=await this.run('decode',new Uint8Array(),ZIP_STEP);
      } else throw Error('The archive action result is unreadable.');
    }
  }
  run(operation,bytes,code) {
    return new Promise((resolve,reject)=>{
      const message=event=>{cleanup();event.data.error?reject(Error(event.data.error)):resolve(new Uint8Array(event.data.bytes));};
      const error=event=>{cleanup();reject(Error(event.message));};
      const cleanup=()=>{this.worker.removeEventListener('message',message);this.worker.removeEventListener('error',error);};
      this.worker.addEventListener('message',message);this.worker.addEventListener('error',error);
      const input=bytes.slice();this.worker.postMessage({operation,code,bytes:input.buffer},[input.buffer]);
    });
  }
  close() {this.worker.terminate();}
}
