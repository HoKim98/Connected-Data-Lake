// All integers are little endian. This is an application block protocol,
// not NVMe command capsules or an NVMe namespace implementation.
export const BLOCK = 4096, HEADER = 24, MAX_BLOCKS = 16;
export const OP = Object.freeze({ INFO: 0, READ: 1, WRITE: 2, FLUSH: 3 });
export function packet(op, id, lba = 0n, count = 0, payload = new Uint8Array(), status = 0) {
  const bytes = new Uint8Array(HEADER + payload.length);
  bytes.set([67, 68, 76, 66, 1, op]);
  const v = new DataView(bytes.buffer);
  v.setUint16(6, status, true); v.setUint32(8, id, true);
  v.setUint32(12, count, true); v.setBigUint64(16, BigInt(lba), true);
  bytes.set(payload, HEADER);
  return bytes;
}
export function decode(bytes) {
  if (bytes.byteLength < HEADER) throw new Error('short header');
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (v.getUint32(0, true) !== 0x424c4443 || v.getUint8(4) !== 1) throw new Error('bad magic/version');
  return { op: v.getUint8(5), status: v.getUint16(6, true), id: v.getUint32(8, true),
    count: v.getUint32(12, true), lba: v.getBigUint64(16, true), payload: bytes.subarray(HEADER) };
}
export function validateRequest(r, capacity) {
  if (r.status !== 0 || !Object.values(OP).includes(r.op)) throw new Error('invalid request');
  if (r.op === OP.INFO || r.op === OP.FLUSH) {
    if (r.count || r.lba || r.payload.length) throw new Error('unexpected parameters');
    return;
  }
  if (!r.count || r.count > MAX_BLOCKS || r.lba + BigInt(r.count) > capacity) throw new Error('block range');
  if (r.payload.length !== (r.op === OP.WRITE ? r.count * BLOCK : 0)) throw new Error('payload length');
}
