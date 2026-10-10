const el = id => document.getElementById(id);
const session = crypto.randomUUID();
let ws, nextId = 0;
const pending = new Map();
const log = e => { el('output').textContent += JSON.stringify({ session, clock: 'browser-performance-ms', time: performance.now(), ...e }) + '\n'; };
function u32(value) { const n = Number(value); if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) throw new Error('invalid uint32'); return n; }
function encode(op, id, nsid, lba, blocks, data = new Uint8Array()) {
  if (lba < 0n || lba > 0xffffffffffffffffn || data.length > 1048576) throw new Error('request range exceeded');
  const b = new Uint8Array(32 + data.length), v = new DataView(b.buffer);
  b.set([67, 78, 86, 49]); b[4] = op; v.setUint32(8, id, true); v.setUint32(12, nsid, true);
  v.setBigUint64(16, lba, true); v.setUint32(24, blocks, true); v.setUint32(28, data.length, true); b.set(data, 32); return b;
}
function request(op, nsid, lba, blocks, data) {
  if (ws?.readyState !== WebSocket.OPEN) return Promise.reject(new Error('connect first'));
  const id = ++nextId; if (id > 0xffffffff) return Promise.reject(new Error('request IDs exhausted; reconnect'));
  const bytes = encode(op, id, nsid, lba, blocks, data);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('request timeout')); }, 15000);
    pending.set(id, { resolve, reject, timer });
    log({ event: 'client-send', request: id, op, nsid, lba: String(lba), blocks });
    ws.send(bytes);
  });
}
function closePending(reason) { for (const p of pending.values()) { clearTimeout(p.timer); p.reject(new Error(reason)); } pending.clear(); }
function enabled(open) { for (const id of ['read', 'write', 'disconnect']) el(id).disabled = !open; el('connect').disabled = open; }
el('connect').onclick = () => {
  try {
    if (ws && ws.readyState < WebSocket.CLOSING) throw new Error('connection already active');
    const url = new URL(el('endpoint').value); if (!['ws:', 'wss:'].includes(url.protocol)) throw new Error('WebSocket URL required');
    nextId = 0; ws = new WebSocket(url, 'converged-nvme-v1'); ws.binaryType = 'arraybuffer';
    ws.onopen = () => { enabled(true); el('status').textContent = '연결됨'; log({ event: 'connected', endpoint: url.href }); };
    ws.onclose = () => { enabled(false); el('status').textContent = '연결 종료'; closePending('connection closed'); log({ event: 'closed' }); };
    ws.onerror = () => { el('status').textContent = '연결 오류'; log({ event: 'connection-error' }); };
    ws.onmessage = e => {
      const b = new Uint8Array(e.data), v = new DataView(b.buffer), id = v.getUint32(8, true), p = pending.get(id);
      log({ event: 'client-received', request: id, status: b[5], bytes: b.length - 32 });
      if (!p) return;
      pending.delete(id); clearTimeout(p.timer);
      if (b[5]) p.reject(new Error('backend status=' + b[5])); else p.resolve(b.slice(32));
    };
  } catch (error) { log({ error: error.message }); }
};
el('disconnect').onclick = () => ws?.close();
el('read').onclick = async () => {
  try {
    const data = await request(2, u32(el('nsid').value), BigInt(el('lba').value), u32(el('blocks').value));
    log({ read: true, bytes: data.length, first16Bytes: [...data.slice(0, 16)] });
  } catch (error) { log({ error: error.message }); }
};
el('write').onclick = async () => {
  try {
    const nsid = u32(el('nsid').value), lba = BigInt(el('lba').value), blocks = u32(el('blocks').value), size = u32(el('blocksize').value);
    if (!size || !blocks || size * blocks > 1048576) throw new Error('a pattern write spans 1 byte to 1 MiB');
    const data = Uint8Array.from({ length: size * blocks }, (_, i) => i % 251);
    await request(1, nsid, lba, blocks, data); await request(0, nsid, 0n, 0);
    log({ written: true, flushed: true, bytes: data.length, lba: String(lba) });
  } catch (error) { log({ error: error.message }); }
};
