import { BLOCK, OP, packet, decode } from './protocol.mjs';
const output = document.querySelector('pre');
const log = value => { output.textContent += `${JSON.stringify(value)}\n`; };
const client = crypto.randomUUID();
const ws = new WebSocket(`ws://${location.host}/blocks?client=${client}`);
ws.binaryType = 'arraybuffer';
let id = 0;
const pending = new Map();
function request(op, lba = 0n, count = 0, payload) {
  const requestId = ++id;
  log({ event: 'client-send', client, trace: `${client}:${requestId}`, request: requestId, clock: 'browser-performance-ms', time: performance.now() });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(requestId); reject(new Error('request timeout')); }, 10000);
    pending.set(requestId, { resolve, reject, timer });
    ws.send(packet(op, requestId, lba, count, payload));
  });
}
ws.onmessage = event => {
  const r = decode(new Uint8Array(event.data));
  const p = pending.get(r.id);
  log({ event: 'client-received', client, trace: `${client}:${r.id}`, request: r.id, status: r.status, bytes: r.payload.length,
    clock: 'browser-performance-ms', time: performance.now() });
  if (p) { clearTimeout(p.timer); pending.delete(r.id); r.status ? p.reject(new Error('request rejected')) : p.resolve(r); }
};
ws.onopen = async () => {
  for (const b of document.querySelectorAll('button')) b.disabled = false;
  try { const r = await request(OP.INFO); log({ blocks: new DataView(r.payload.buffer, r.payload.byteOffset).getBigUint64(0, true).toString(), blockBytes: BLOCK }); }
  catch (e) { log({ error: e.message }); }
};
ws.onclose = () => {
  for (const b of document.querySelectorAll('button')) b.disabled = true;
  for (const p of pending.values()) { clearTimeout(p.timer); p.reject(new Error('connection closed')); }
  pending.clear(); log({ event: 'closed' });
};
ws.onerror = () => log({ error: 'connection failed' });
document.querySelector('#read').onclick = async () => {
  try { const r = await request(OP.READ, BigInt(document.querySelector('input').value), 1); log({ first32Bytes: [...r.payload.slice(0, 32)] }); }
  catch (e) { log({ error: e.message }); }
};
document.querySelector('#write').onclick = async () => {
  try {
    const lba = BigInt(document.querySelector('input').value);
    const bytes = Uint8Array.from({ length: BLOCK }, (_, i) => i % 251);
    await request(OP.WRITE, lba, 1, bytes); await request(OP.FLUSH);
    const r = await request(OP.READ, lba, 1);
    if (!r.payload.every((v, i) => v === bytes[i])) throw new Error('readback differs');
    log({ verified: true, lba: String(lba), bytes: BLOCK });
  } catch (e) { log({ error: e.message }); }
};
