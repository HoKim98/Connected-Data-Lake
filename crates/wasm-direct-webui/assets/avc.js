// H.264 8.2.1.3 and Annex E: progressive POC type 2 pictures are already
// in output order. Signal this when an encoder omits the VUI restriction;
// otherwise hardware decoders may retain a full decoded-picture buffer.
function sequence(nal) {
  if(nal.length<5 || nal.length>4096 || (nal[0]&0x9f)!==7)return nal;
  const bytes=[];
  for(let i=1,zeros=0;i<nal.length;i++) {
    const byte=nal[i];
    if(zeros===2 && byte===3) {
      if(i+1===nal.length || nal[i+1]>3)return nal;
      zeros=0;continue;
    }
    bytes.push(byte);zeros=byte===0?zeros+1:0;
  }
  let offset=0;
  const read=count=>{
    if(count>32 || offset+count>bytes.length*8)throw Error('Truncated AVC sequence');
    let value=0;
    for(let i=0;i<count;i++,offset++)value=value*2+((bytes[offset>>3]>>(7-(offset&7)))&1);
    return value;
  };
  const unsigned=()=>{
    let count=0;
    while(!read(1))if(++count>31)throw Error('Invalid AVC integer');
    return 2**count-1+read(count);
  };
  const signed=()=>{const value=unsigned();return value&1?(value+1)/2:-value/2;};
  try {
    const profile=read(8);read(16);
    if(unsigned()>31)return nal;
    if([100,110,122,244,44,83,86,118,128,138,139,134,135].includes(profile)) {
      const chroma=unsigned();if(chroma>3)return nal;
      if(chroma===3)read(1);
      if(unsigned()>6 || unsigned()>6)return nal;
      read(1);
      if(read(1))for(let index=0;index<(chroma===3?12:8);index++)if(read(1)) {
        let last=8,next=8;
        for(let i=0;i<(index<6?16:64);i++) {
          if(next) {
            const delta=signed();if(delta< -128 || delta>127)return nal;
            next=(last+delta+256)%256;
          }
          if(next)last=next;
        }
      }
    } else if(![66,77,88].includes(profile))return nal;
    if(unsigned()>12 || unsigned()!==2)return nal;
    const references=unsigned();if(references>16)return nal;
    read(1);unsigned();unsigned();
    if(!read(1))return nal;
    read(1);if(read(1))for(let i=0;i<4;i++)unsigned();
    let prefix=offset,fields='100000000';
    if(read(1)) {
      if(read(1) && read(8)===255)read(32);
      if(read(1))read(1);
      if(read(1)){read(3);read(1);if(read(1))read(24);}
      if(read(1)){unsigned();unsigned();}
      if(read(1)){read(32);read(32);read(1);}
      const hrd=()=>{
        const present=read(1);
        if(present) {
          const count=unsigned()+1;if(count>32)throw Error('Invalid AVC HRD');
          read(8);for(let i=0;i<count;i++){unsigned();unsigned();read(1);}read(20);
        }
        return present;
      };
      const nalHrd=hrd(),vclHrd=hrd();if(nalHrd||vclHrd)read(1);
      read(1);prefix=offset;fields='';
      // Preserve every explicit encoder restriction, including reordering.
      if(read(1))return nal;
    }
    if(!read(1))return nal;
    while(offset<bytes.length*8)if(read(1))return nal;
    const integer=value=>{const binary=(value+1).toString(2);return '0'.repeat(binary.length-1)+binary;};
    let bits=bytes.map(byte=>byte.toString(2).padStart(8,'0')).join('').slice(0,prefix);
    bits+=fields+'11'+[0,0,15,15,0,references].map(integer).join('')+'1';
    bits=bits.padEnd(Math.ceil(bits.length/8)*8,'0');
    const output=[nal[0]];let zeros=0;
    for(let i=0;i<bits.length;i+=8) {
      const byte=parseInt(bits.slice(i,i+8),2);
      if(zeros===2 && byte<=3){output.push(3);zeros=0;}
      output.push(byte);zeros=byte===0?zeros+1:0;
    }
    return new Uint8Array(output);
  } catch {
    // Leave malformed or unfamiliar parameter sets to the codec validator.
    return nal;
  }
}

export function lowLatencyAvc(data) {
  const starts=[];
  for(let i=0;i+3<data.length;i++)if(data[i]===0 && data[i+1]===0) {
    const count=data[i+2]===1?3:data[i+2]===0&&data[i+3]===1?4:0;
    if(count){starts.push([i,i+count]);i+=count-1;}
  }
  const changes=[];let length=data.length;
  for(let i=0;i<starts.length;i++) {
    const begin=starts[i][1],end=starts[i+1]?.[0]??data.length;
    if((data[begin]&31)!==7)continue;
    const nal=data.subarray(begin,end),next=sequence(nal);
    if(next!==nal){changes.push({begin,end,next});length+=next.length-nal.length;}
  }
  if(!changes.length)return data;
  const output=new Uint8Array(length);let source=0,target=0;
  for(const {begin,end,next} of changes) {
    output.set(data.subarray(source,begin),target);target+=begin-source;
    output.set(next,target);target+=next.length;source=end;
  }
  output.set(data.subarray(source),target);
  return output;
}
