import crypto from 'node:crypto';

export function canonicalize(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('canonicalize: integer-only schema');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  if (t === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
  }
  throw new Error('canonicalize: unsupported type ' + t);
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function hashCanonical(value) {
  return sha256Hex(Buffer.from(canonicalize(value), 'utf8'));
}

export function b64(buf) {
  return Buffer.from(buf).toString('base64');
}

export function unb64(text) {
  return Buffer.from(text, 'base64');
}

export function deepClone(value) {
  return JSON.parse(JSON.stringify(value));
}

export function signEd25519(privatePem, dataStr) {
  return crypto.sign(null, Buffer.from(dataStr, 'utf8'), privatePem);
}

export function verifyEd25519(publicPemOrRaw, dataStr, sigBuf) {
  const key = crypto.createPublicKey(publicPemOrRaw);
  return crypto.verify(null, Buffer.from(dataStr, 'utf8'), key, sigBuf);
}
