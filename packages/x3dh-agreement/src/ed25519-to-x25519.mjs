import { createHash } from 'node:crypto';

const FIELD_PRIME = (1n << 255n) - 19n;
const ED25519_SUBGROUP_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
const EDWARDS_D = mod(-121665n * invert(121666n));
const SQRT_MINUS_ONE = modPow(2n, (FIELD_PRIME - 1n) / 4n);

function as32ByteBuffer(value, label) {
  if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) {
    throw new TypeError(`${label} must be a 32-byte Buffer or Uint8Array`);
  }
  const bytes = Buffer.from(value);
  if (bytes.length !== 32) {
    throw new RangeError(`${label} must be exactly 32 bytes`);
  }
  return bytes;
}

function mod(value) {
  const reduced = value % FIELD_PRIME;
  return reduced < 0n ? reduced + FIELD_PRIME : reduced;
}

function modPow(base, exponent) {
  let value = 1n;
  let factor = mod(base);
  let remaining = exponent;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) {
      value = mod(value * factor);
    }
    factor = mod(factor * factor);
    remaining >>= 1n;
  }
  return value;
}

function invert(value) {
  const reduced = mod(value);
  if (reduced === 0n) {
    throw invalidPublicKey();
  }
  return modPow(reduced, FIELD_PRIME - 2n);
}

function littleEndianToBigInt(bytes) {
  let value = 0n;
  for (let index = bytes.length - 1; index >= 0; index -= 1) {
    value = (value << 8n) | BigInt(bytes[index]);
  }
  return value;
}

function bigIntToLittleEndian(value) {
  const bytes = Buffer.alloc(32);
  let remaining = value;
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return bytes;
}

function invalidPublicKey() {
  const error = new Error('Ed25519 public key is not a convertible canonical point');
  error.code = 'ERR_ED25519_PUBLIC_KEY_INVALID';
  return error;
}

function extendedPoint({ x, y }) {
  return {
    x,
    y,
    z: 1n,
    t: mod(x * y),
  };
}

function addExtended(left, right) {
  const a = mod((left.y - left.x) * (right.y - right.x));
  const b = mod((left.y + left.x) * (right.y + right.x));
  const c = mod(2n * EDWARDS_D * left.t * right.t);
  const d = mod(2n * left.z * right.z);
  const e = mod(b - a);
  const f = mod(d - c);
  const g = mod(d + c);
  const h = mod(b + a);
  return {
    x: mod(e * f),
    y: mod(g * h),
    z: mod(f * g),
    t: mod(e * h),
  };
}

function scalarMultiply(point, scalar) {
  let result = { x: 0n, y: 1n, z: 1n, t: 0n };
  let addend = extendedPoint(point);
  let remaining = scalar;
  while (remaining > 0n) {
    if ((remaining & 1n) === 1n) {
      result = addExtended(result, addend);
    }
    addend = addExtended(addend, addend);
    remaining >>= 1n;
  }
  return result;
}

function isIdentity(point) {
  return point.x === 0n && point.y === point.z;
}

function isSmallOrder(point) {
  return isIdentity(scalarMultiply(point, 8n));
}

function isMainSubgroup(point) {
  return isIdentity(scalarMultiply(point, ED25519_SUBGROUP_ORDER));
}

function decodeCanonicalEdwardsPoint(publicKey) {
  const encoded = Buffer.from(publicKey);
  const xSign = encoded[31] >>> 7;
  encoded[31] &= 0x7f;
  const y = littleEndianToBigInt(encoded);
  if (y >= FIELD_PRIME) {
    throw invalidPublicKey();
  }

  const ySquared = mod(y * y);
  const xSquared = mod((ySquared - 1n) * invert(EDWARDS_D * ySquared + 1n));
  let x = modPow(xSquared, (FIELD_PRIME + 3n) / 8n);
  if (mod(x * x) !== xSquared) {
    x = mod(x * SQRT_MINUS_ONE);
  }
  if (mod(x * x) !== xSquared) {
    throw invalidPublicKey();
  }
  if (Number(x & 1n) !== xSign) {
    x = mod(-x);
  }
  if (x === 0n && xSign === 1) {
    throw invalidPublicKey();
  }

  const point = { x, y };
  if (isSmallOrder(point) || !isMainSubgroup(point)) {
    throw invalidPublicKey();
  }
  return point;
}

export function ed25519SeedToX25519Private(seed) {
  const scalar = createHash('sha512')
    .update(as32ByteBuffer(seed, 'seed'))
    .digest()
    .subarray(0, 32);
  scalar[0] &= 248;
  scalar[31] &= 127;
  scalar[31] |= 64;
  return scalar;
}

export function ed25519PublicKeyToX25519(publicKey) {
  const { y } = decodeCanonicalEdwardsPoint(as32ByteBuffer(publicKey, 'publicKey'));
  const denominator = mod(1n - y);
  if (denominator === 0n) {
    throw invalidPublicKey();
  }
  return bigIntToLittleEndian(mod((1n + y) * invert(denominator)));
}
