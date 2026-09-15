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
  if (ws?.readyState !== WebSocket.OPEN) return Promise.reject(new Error('not connected'));
  const id = ++nextId; if (id > 0xffffffff) return Promise.reject(new Error('request IDs exhausted; reconnect'));
  const bytes = encode(op, id, nsid, lba, blocks, data);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('request timeout')); }, 15000);
    pending.set(id, { op, nsid, lba, blocks, resolve, reject, timer });
    log({ event: 'client-send', request: id, op, nsid, lba: String(lba), blocks });
    ws.send(bytes);
  });
}
function closePending(reason) { for (const p of pending.values()) { clearTimeout(p.timer); p.reject(new Error(reason)); } pending.clear(); }
function enabled(open) { for (const id of ['read', 'check', 'disconnect']) el(id).disabled = !open; el('connect').disabled = open; }
el('connect').onclick = () => {
  try {
    if (ws && ws.readyState < WebSocket.CLOSING) throw new Error('connection already active');
    const url = new URL(el('endpoint').value); if (!['ws:', 'wss:'].includes(url.protocol)) throw new Error('WebSocket URL required');
    nextId = 0; ws = new WebSocket(url, 'converged-nvme-v1'); ws.binaryType = 'arraybuffer';
    ws.onopen = () => { enabled(true); el('status').textContent = '연결됨'; log({ event: 'connected', endpoint: url.href }); };
    ws.onclose = () => { enabled(false); el('status').textContent = '연결 종료'; closePending('connection closed'); log({ event: 'closed' }); };
    ws.onerror = () => { el('status').textContent = '연결 오류'; log({ event: 'connection-error' }); };
    ws.onmessage = async e => {
      try {
        const b = new Uint8Array(e.data); if (b.length < 32 || b.slice(0, 4).join() !== '67,78,86,49') throw new Error('invalid response header');
        const v = new DataView(b.buffer), id = v.getUint32(8, true), p = pending.get(id), length = v.getUint32(28, true);
        if (!p || b[6] || b[7] || b[4] !== p.op || v.getUint32(12, true) !== p.nsid || v.getBigUint64(16, true) !== p.lba || v.getUint32(24, true) !== p.blocks || length !== b.length - 32 || b[5] > 5) throw new Error('unrelated or malformed completion');
        pending.delete(id); clearTimeout(p.timer); log({ event: 'client-received', request: id, status: b[5], bytes: length });
        if (b[5]) p.reject(new Error('backend rejected request, status=' + b[5])); else p.resolve(b.slice(32));
      } catch (error) { closePending(error.message); log({ error: error.message }); ws.close(1002); }
    };
  } catch (error) { log({ error: error.message }); }
};
el('disconnect').onclick = () => ws?.close();
el('read').onclick = async () => {
  try { const data = await request(2, u32(el('nsid').value), BigInt(el('lba').value), u32(el('blocks').value));
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data));
    log({ read: true, bytes: data.length, sha256: [...digest].map(n => n.toString(16).padStart(2, '0')).join('') });
  } catch (error) { log({ error: error.message }); }
};
el('check').onclick = async () => {
  try {
    const nsid = u32(el('nsid').value), lba = BigInt(el('lba').value), blocks = u32(el('blocks').value), size = u32(el('blocksize').value);
    if (!size || !blocks || size * blocks > 1048576) throw new Error('fixture check exceeds 1 MiB');
    const data = Uint8Array.from({ length: size * blocks }, (_, i) => i % 251);
    await request(1, nsid, lba, blocks, data); await request(0, nsid, 0n, 0);
    const result = await request(2, nsid, lba, blocks);
    if (result.length !== data.length || !result.every((v, i) => v === data[i])) throw new Error('readback mismatch');
    log({ verified: true, bytes: result.length, lba: String(lba) });
  } catch (error) { log({ error: error.message }); }
};
