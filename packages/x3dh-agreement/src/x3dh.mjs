import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  timingSafeEqual,
} from 'node:crypto';

const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ZERO_32 = Buffer.alloc(32);
const X3DH_PREFIX = Buffer.alloc(32, 0xff);
const X3DH_SALT = Buffer.alloc(32);
const X3DH_INFO = Buffer.from('epo:x3dh-root:v2', 'utf8');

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

function privateKeyFromRaw(privateKey) {
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, as32ByteBuffer(privateKey, 'privateKey')]),
    format: 'der',
    type: 'pkcs8',
  });
}

function publicKeyFromRaw(publicKey) {
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, as32ByteBuffer(publicKey, 'publicKey')]),
    format: 'der',
    type: 'spki',
  });
}

function allZeroDhError(cause) {
  const error = new Error('X25519 operation produced an invalid all-zero shared secret');
  error.code = 'ERR_X3DH_ALL_ZERO_DH';
  error.cause = cause;
  return error;
}

export function x25519SharedSecret(privateKey, publicKey) {
  let sharedSecret;
  try {
    sharedSecret = Buffer.from(diffieHellman({
      privateKey: privateKeyFromRaw(privateKey),
      publicKey: publicKeyFromRaw(publicKey),
    }));
  } catch (error) {
    throw allZeroDhError(error);
  }

  if (timingSafeEqual(sharedSecret, ZERO_32)) {
    throw allZeroDhError();
  }
  return sharedSecret;
}

export function publicKeyFromPrivate(privateKey) {
  const publicDer = createPublicKey(privateKeyFromRaw(privateKey)).export({
    format: 'der',
    type: 'spki',
  });
  return Buffer.from(publicDer).subarray(-32);
}

function deriveRootKey(dhOutputs) {
  if (!Array.isArray(dhOutputs) || (dhOutputs.length !== 3 && dhOutputs.length !== 4)) {
    throw new RangeError('X3DH requires exactly three or four DH outputs');
  }

  const ikm = Buffer.concat([
    X3DH_PREFIX,
    ...dhOutputs.map((output, index) => as32ByteBuffer(output, `DH${index + 1}`)),
  ]);
  return Buffer.from(hkdfSync('sha256', ikm, X3DH_SALT, X3DH_INFO, 32));
}

function orderedResult(dhOutputs) {
  return { dhOutputs, rootKey: deriveRootKey(dhOutputs) };
}

export function deriveInitiatorX3dh({
  identityPrivate,
  ephemeralPrivate,
  responderIdentityPublic,
  responderSpkPublic,
  responderOpkPublic,
}) {
  const dhOutputs = [
    x25519SharedSecret(identityPrivate, responderSpkPublic),
    x25519SharedSecret(ephemeralPrivate, responderIdentityPublic),
    x25519SharedSecret(ephemeralPrivate, responderSpkPublic),
  ];
  if (responderOpkPublic !== undefined) {
    dhOutputs.push(x25519SharedSecret(ephemeralPrivate, responderOpkPublic));
  }
  return orderedResult(dhOutputs);
}

export function deriveResponderX3dh({
  identityPrivate,
  spkPrivate,
  opkPrivate,
  initiatorIdentityPublic,
  initiatorEphemeralPublic,
}) {
  const dhOutputs = [
    x25519SharedSecret(spkPrivate, initiatorIdentityPublic),
    x25519SharedSecret(identityPrivate, initiatorEphemeralPublic),
    x25519SharedSecret(spkPrivate, initiatorEphemeralPublic),
  ];
  if (opkPrivate !== undefined) {
    dhOutputs.push(x25519SharedSecret(opkPrivate, initiatorEphemeralPublic));
  }
  return orderedResult(dhOutputs);
}
