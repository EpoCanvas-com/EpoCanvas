import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  timingSafeEqual,
} from 'node:crypto';

const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const ZERO_32 = Buffer.alloc(32);
const ROOT_INFO = Buffer.from('epo:dr-root:v1', 'utf8');
const MESSAGE_KEY_LABEL = Buffer.from([0x01]);
const NEXT_CHAIN_KEY_LABEL = Buffer.from([0x02]);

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

function publicKeyFromPrivate(privateKey) {
  const publicDer = createPublicKey(privateKeyFromRaw(privateKey)).export({
    format: 'der',
    type: 'spki',
  });
  return Buffer.from(publicDer).subarray(-32);
}

function asX25519KeyPair(value, label) {
  if (value === null || typeof value !== 'object') {
    throw new TypeError(`${label} must contain X25519 privateKey and publicKey`);
  }

  const privateKey = as32ByteBuffer(value.privateKey, `${label}.privateKey`);
  const publicKey = as32ByteBuffer(value.publicKey, `${label}.publicKey`);
  if (!timingSafeEqual(publicKeyFromPrivate(privateKey), publicKey)) {
    throw new RangeError(`${label} publicKey does not match privateKey`);
  }
  return { privateKey, publicKey };
}

function allZeroDhError(cause) {
  const error = new Error('X25519 operation produced an invalid all-zero shared secret');
  error.code = 'EC_RATCHET_ALL_ZERO_DH';
  error.cause = cause;
  return error;
}

function x25519SharedSecret(privateKey, publicKey) {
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

function initialState({ RK, DHs, DHr, CKs, CKr }) {
  return {
    RK: Buffer.from(RK),
    DHs: {
      privateKey: Buffer.from(DHs.privateKey),
      publicKey: Buffer.from(DHs.publicKey),
    },
    DHr: DHr === null ? null : Buffer.from(DHr),
    CKs: CKs === null ? null : Buffer.from(CKs),
    CKr: CKr === null ? null : Buffer.from(CKr),
    Ns: 0,
    Nr: 0,
    PN: 0,
  };
}

function assertInitialResponderState(state) {
  if (state === null || typeof state !== 'object') {
    throw new TypeError('responderState must be an initial responder state');
  }
  if (state.DHr !== null || state.CKs !== null || state.CKr !== null) {
    throw new RangeError('responderState must not contain chains or a remote key before initial receive');
  }
  if (state.Ns !== 0 || state.Nr !== 0 || state.PN !== 0) {
    throw new RangeError('responderState counters must be zero before initial receive');
  }
}

export function deriveRootChainStep(rootKey, dhOutput) {
  const RK = as32ByteBuffer(rootKey, 'rootKey');
  const dhOut = as32ByteBuffer(dhOutput, 'dhOutput');
  if (timingSafeEqual(dhOut, ZERO_32)) {
    throw allZeroDhError();
  }

  const output = Buffer.from(hkdfSync('sha256', dhOut, RK, ROOT_INFO, 64));
  return {
    rootKey: output.subarray(0, 32),
    chainKey: output.subarray(32, 64),
  };
}

export function deriveChainStep(chainKey) {
  const CK = as32ByteBuffer(chainKey, 'chainKey');
  return {
    nextChainKey: createHmac('sha256', CK).update(NEXT_CHAIN_KEY_LABEL).digest(),
    messageKey: createHmac('sha256', CK).update(MESSAGE_KEY_LABEL).digest(),
  };
}

export function initializeInitiator({
  rootKey,
  responderSpkPublic,
  initiatorDhKeyPair,
}) {
  const DHs = asX25519KeyPair(initiatorDhKeyPair, 'initiatorDhKeyPair');
  const DHr = as32ByteBuffer(responderSpkPublic, 'responderSpkPublic');
  const rootTransition = deriveRootChainStep(
    rootKey,
    x25519SharedSecret(DHs.privateKey, DHr),
  );
  return initialState({
    RK: rootTransition.rootKey,
    DHs,
    DHr,
    CKs: rootTransition.chainKey,
    CKr: null,
  });
}

export function initializeResponder({ rootKey, responderSpkKeyPair }) {
  return initialState({
    RK: as32ByteBuffer(rootKey, 'rootKey'),
    DHs: asX25519KeyPair(responderSpkKeyPair, 'responderSpkKeyPair'),
    DHr: null,
    CKs: null,
    CKr: null,
  });
}

export function completeResponderInitialReceive({
  responderState,
  initiatorDhPublic,
  responderNextDhKeyPair,
}) {
  assertInitialResponderState(responderState);
  const RK = as32ByteBuffer(responderState.RK, 'responderState.RK');
  const initialDHs = asX25519KeyPair(responderState.DHs, 'responderState.DHs');
  const DHr = as32ByteBuffer(initiatorDhPublic, 'initiatorDhPublic');
  const nextDHs = asX25519KeyPair(responderNextDhKeyPair, 'responderNextDhKeyPair');
  const receiveTransition = deriveRootChainStep(
    RK,
    x25519SharedSecret(initialDHs.privateKey, DHr),
  );
  const sendTransition = deriveRootChainStep(
    receiveTransition.rootKey,
    x25519SharedSecret(nextDHs.privateKey, DHr),
  );

  return initialState({
    RK: sendTransition.rootKey,
    DHs: nextDHs,
    DHr,
    CKs: sendTransition.chainKey,
    CKr: receiveTransition.chainKey,
  });
}
