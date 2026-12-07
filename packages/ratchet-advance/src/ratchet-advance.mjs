import {
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  timingSafeEqual,
} from 'node:crypto';

const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ROOT_INFO = Buffer.from('epo:dr-root:v1', 'utf8');
const ZERO_32 = Buffer.alloc(32);
const MAX_U32 = 0xffff_ffff;

function as32ByteBuffer(value, name) {
  if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be raw bytes`);
  }
  if (value.byteLength !== 32) {
    throw new RangeError(`${name} must be exactly 32 bytes`);
  }
  return Buffer.from(value);
}

function asOptional32ByteBuffer(value, name) {
  return value === null ? null : as32ByteBuffer(value, name);
}

function privateKeyObject(rawPrivateKey) {
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, rawPrivateKey]),
    format: 'der',
    type: 'pkcs8',
  });
}

function publicKeyObject(rawPublicKey) {
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, rawPublicKey]),
    format: 'der',
    type: 'spki',
  });
}

function publicKeyFromPrivate(rawPrivateKey) {
  const publicDer = createPublicKey(privateKeyObject(rawPrivateKey)).export({
    format: 'der',
    type: 'spki',
  });
  return Buffer.from(publicDer).subarray(-32);
}

function asX25519KeyPair(value, name) {
  if (value === null || typeof value !== 'object') {
    throw new TypeError(`${name} must be an X25519 key pair`);
  }
  const privateKey = as32ByteBuffer(value.privateKey, `${name}.privateKey`);
  const publicKey = as32ByteBuffer(value.publicKey, `${name}.publicKey`);
  if (!timingSafeEqual(publicKeyFromPrivate(privateKey), publicKey)) {
    throw new RangeError(`${name}.publicKey does not match its private key`);
  }
  return { privateKey, publicKey };
}

function asCounter(value, name) {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_U32) {
    throw new RangeError(`${name} must be a u32 integer`);
  }
  return value;
}

function asRatchetState(value) {
  if (value === null || typeof value !== 'object') {
    throw new TypeError('state must be a ratchet state object');
  }
  return {
    RK: as32ByteBuffer(value.RK, 'state.RK'),
    DHs: asX25519KeyPair(value.DHs, 'state.DHs'),
    DHr: as32ByteBuffer(value.DHr, 'state.DHr'),
    CKs: asOptional32ByteBuffer(value.CKs, 'state.CKs'),
    CKr: asOptional32ByteBuffer(value.CKr, 'state.CKr'),
    Ns: asCounter(value.Ns, 'state.Ns'),
    Nr: asCounter(value.Nr, 'state.Nr'),
    PN: asCounter(value.PN, 'state.PN'),
  };
}

function allZeroDhError() {
  const error = new Error('X25519 produced an all-zero shared secret');
  error.code = 'EC_RATCHET_ALL_ZERO_DH';
  return error;
}

function x25519(localPrivateKey, remotePublicKey) {
  let output;
  try {
    output = Buffer.from(diffieHellman({
      privateKey: privateKeyObject(localPrivateKey),
      publicKey: publicKeyObject(remotePublicKey),
    }));
  } catch (error) {
    if (error?.code === 'ERR_OSSL_FAILED_DURING_DERIVATION') {
      throw allZeroDhError();
    }
    throw error;
  }
  if (timingSafeEqual(output, ZERO_32)) {
    throw allZeroDhError();
  }
  return output;
}

function deriveRootChainStep(rootKey, dhOutput) {
  const output = Buffer.from(
    hkdfSync('sha256', dhOutput, rootKey, ROOT_INFO, 64),
  );
  return {
    rootKey: output.subarray(0, 32),
    chainKey: output.subarray(32, 64),
  };
}

export function advanceDhRatchet({
  state,
  remoteDhPublic,
  nextLocalDhKeyPair,
}) {
  const current = asRatchetState(state);
  const nextRemote = as32ByteBuffer(remoteDhPublic, 'remoteDhPublic');
  const nextLocal = asX25519KeyPair(nextLocalDhKeyPair, 'nextLocalDhKeyPair');

  if (timingSafeEqual(nextRemote, current.DHr)) {
    throw new RangeError('remoteDhPublic must differ from state.DHr');
  }

  const previousNr = current.Nr;
  const receivingStep = deriveRootChainStep(
    current.RK,
    x25519(current.DHs.privateKey, nextRemote),
  );
  const sendingStep = deriveRootChainStep(
    receivingStep.rootKey,
    x25519(nextLocal.privateKey, nextRemote),
  );

  return {
    previousNr,
    state: {
      RK: sendingStep.rootKey,
      DHs: nextLocal,
      DHr: nextRemote,
      CKs: sendingStep.chainKey,
      CKr: receivingStep.chainKey,
      PN: current.Ns,
      Ns: 0,
      Nr: 0,
    },
  };
}
