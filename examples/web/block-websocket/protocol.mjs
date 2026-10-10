// Every integer is little endian. CDLB is an application block protocol of
// its own, with a 24-byte header ahead of the block payload.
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
  if (bytes.byteLength < HEADER) throw new Error('a CDLB reply carries a 24-byte header');
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return { op: v.getUint8(5), status: v.getUint16(6, true), id: v.getUint32(8, true),
    count: v.getUint32(12, true), lba: v.getBigUint64(16, true), payload: bytes.subarray(HEADER) };
}
