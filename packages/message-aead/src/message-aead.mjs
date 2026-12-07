import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  timingSafeEqual,
} from 'node:crypto';

import { deriveChainStep } from '../../ratchet-init/src/ratchet-init.mjs';

const MAX_U16 = 0xffff;
const MAX_U32 = 0xffff_ffff;
const HEADER_LENGTH = 41;
const TAG_LENGTH = 16;
const DR_AAD_PREFIX = Buffer.from('ECCP-DR-AAD-v1', 'utf8');
const X3DH_AAD_PREFIX = Buffer.from('ECCP-X3DH-AD-v2', 'utf8');
const MESSAGE_AEAD_INFO = Buffer.from('epo:dr-message-aead:v1', 'utf8');
const X3DH_AAD_LENGTH = X3DH_AAD_PREFIX.length + (32 * 3);

function asBytes(value, name) {
  if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Buffer or Uint8Array`);
  }
  return Buffer.from(value);
}

function asSizedBytes(value, length, name) {
  const bytes = asBytes(value, name);
  if (bytes.length !== length) {
    throw new RangeError(`${name} must be exactly ${length} bytes`);
  }
  return bytes;
}

function asU32(value, name) {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_U32) {
    throw new RangeError(`${name} must be a u32 integer`);
  }
  return value;
}

function encodeU16(value) {
  const output = Buffer.alloc(2);
  output.writeUInt16BE(value);
  return output;
}

function encodeU32(value) {
  const output = Buffer.alloc(4);
  output.writeUInt32BE(value);
  return output;
}

function encodeLengthPrefixedUtf8(value, name) {
  if (typeof value !== 'string') {
    throw new TypeError(`${name} must be a string`);
  }
  const bytes = Buffer.from(value, 'utf8');
  if (bytes.length > MAX_U16) {
    throw new RangeError(`${name} UTF-8 encoding exceeds u16 length`);
  }
  return Buffer.concat([encodeU16(bytes.length), bytes]);
}

function headerInvalid(message) {
  const error = new Error(message);
  error.code = 'EC_RATCHET_HEADER_INVALID';
  return error;
}

function validateEncodedMessageContext(value) {
  const bytes = asBytes(value, 'messageContext');
  let offset = 0;

  function consumeUtf8Field() {
    if (offset + 2 > bytes.length) {
      throw new RangeError('messageContext has a truncated UTF-8 length');
    }
    const length = bytes.readUInt16BE(offset);
    offset += 2;
    if (offset + length > bytes.length) {
      throw new RangeError('messageContext has a truncated UTF-8 field');
    }
    offset += length;
  }

  consumeUtf8Field();
  if (offset + 32 > bytes.length) {
    throw new RangeError('messageContext has a truncated dpsId');
  }
  offset += 32;
  consumeUtf8Field();
  consumeUtf8Field();
  consumeUtf8Field();
  if (offset !== bytes.length) {
    throw new RangeError('messageContext has trailing bytes');
  }
  return bytes;
}

function validateX3dhAssociatedData(value) {
  const bytes = asSizedBytes(value, X3DH_AAD_LENGTH, 'adX3dh');
  if (!timingSafeEqual(bytes.subarray(0, X3DH_AAD_PREFIX.length), X3DH_AAD_PREFIX)) {
    throw new RangeError('adX3dh must use the ECCP X3DH associated-data prefix');
  }
  return bytes;
}

function deriveAeadInputs({ chainKey, header, messageContext, adX3dh }) {
  const chainKeyBytes = asSizedBytes(chainKey, 32, 'chainKey');
  const encodedHeader = encodeDrHeader(header);
  const encodedContext = encodeMessageContext(messageContext);
  const associatedX3dh = validateX3dhAssociatedData(adX3dh);
  const chainStep = deriveChainStep(chainKeyBytes);
  const messageContextHash = createHash('sha256').update(encodedContext).digest();
  const salt = createHash('sha256')
    .update(encodedHeader)
    .update(messageContextHash)
    .digest();
  const material = Buffer.from(hkdfSync(
    'sha256',
    chainStep.messageKey,
    salt,
    MESSAGE_AEAD_INFO,
    44,
  ));
  const aad = Buffer.concat([
    DR_AAD_PREFIX,
    associatedX3dh,
    encodedHeader,
    messageContextHash,
  ]);
  return {
    aad,
    chainKeyBytes,
    chainStep,
    encodedContext,
    encodedHeader,
    material,
    messageContextHash,
    salt,
  };
}

function zeroize(values) {
  for (const value of values) {
    value?.fill(0);
  }
}

export function encodeDrHeader(header) {
  if (Buffer.isBuffer(header) || header instanceof Uint8Array) {
    const encoded = asBytes(header, 'header');
    if (encoded.length !== HEADER_LENGTH || encoded[0] !== 0x01) {
      throw headerInvalid('encoded Double Ratchet header must be version 1 and exactly 41 bytes');
    }
    return encoded;
  }
  if (header === null || typeof header !== 'object') {
    throw headerInvalid('Double Ratchet header must be an object or raw bytes');
  }
  if (header.version !== 0x01) {
    throw headerInvalid('Double Ratchet header version must be 1');
  }

  let dh;
  let pn;
  let n;
  try {
    dh = asSizedBytes(header.dh, 32, 'header.dh');
    pn = asU32(header.pn, 'header.pn');
    n = asU32(header.n, 'header.n');
  } catch (error) {
    throw headerInvalid(error.message);
  }
  return Buffer.concat([
    Buffer.of(0x01),
    dh,
    encodeU32(pn),
    encodeU32(n),
  ]);
}

export function encodeMessageContext(messageContext) {
  if (Buffer.isBuffer(messageContext) || messageContext instanceof Uint8Array) {
    return validateEncodedMessageContext(messageContext);
  }
  if (messageContext === null || typeof messageContext !== 'object') {
    throw new TypeError('messageContext must be an object or raw bytes');
  }
  return Buffer.concat([
    encodeLengthPrefixedUtf8(
      messageContext.conversationId,
      'messageContext.conversationId',
    ),
    asSizedBytes(messageContext.dpsId, 32, 'messageContext.dpsId'),
    encodeLengthPrefixedUtf8(
      messageContext.senderDeviceId,
      'messageContext.senderDeviceId',
    ),
    encodeLengthPrefixedUtf8(
      messageContext.targetDeviceId,
      'messageContext.targetDeviceId',
    ),
    encodeLengthPrefixedUtf8(
      messageContext.messageId,
      'messageContext.messageId',
    ),
  ]);
}

export function buildX3dhAssociatedData(context) {
  if (context === null || typeof context !== 'object') {
    throw new TypeError('X3DH context must be an object');
  }
  const dpsContext = Buffer.concat([
    encodeLengthPrefixedUtf8(context.conversationId, 'context.conversationId'),
    asSizedBytes(context.dpsId, 32, 'context.dpsId'),
    encodeLengthPrefixedUtf8(context.initiatorDeviceId, 'context.initiatorDeviceId'),
    encodeLengthPrefixedUtf8(context.responderDeviceId, 'context.responderDeviceId'),
  ]);
  const dpsContextHash = createHash('sha256').update(dpsContext).digest();
  return Buffer.concat([
    X3DH_AAD_PREFIX,
    asSizedBytes(
      context.initiatorIdentityPublic,
      32,
      'context.initiatorIdentityPublic',
    ),
    asSizedBytes(
      context.responderIdentityPublic,
      32,
      'context.responderIdentityPublic',
    ),
    dpsContextHash,
  ]);
}

export function encryptRatchetMessage(options) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('options must be an object');
  }
  const plaintext = asBytes(options.plaintext, 'plaintext');
  const derived = deriveAeadInputs(options);
  let ciphertext;
  let tag;
  try {
    const cipher = createCipheriv(
      'aes-256-gcm',
      derived.material.subarray(0, 32),
      derived.material.subarray(32, 44),
    );
    cipher.setAAD(derived.aad);
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    tag = cipher.getAuthTag();
    return {
      header: Buffer.from(derived.encodedHeader),
      messageContext: Buffer.from(derived.encodedContext),
      ciphertext: Buffer.from(ciphertext),
      tag: Buffer.from(tag),
      nextChainKey: Buffer.from(derived.chainStep.nextChainKey),
    };
  } finally {
    zeroize([
      plaintext,
      derived.aad,
      derived.chainKeyBytes,
      derived.chainStep.messageKey,
      derived.chainStep.nextChainKey,
      derived.material,
      derived.messageContextHash,
      derived.salt,
      ciphertext,
      tag,
    ]);
  }
}

export function decryptRatchetMessage(options) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('options must be an object');
  }
  const ciphertext = asBytes(options.ciphertext, 'ciphertext');
  const tag = asSizedBytes(options.tag, TAG_LENGTH, 'tag');
  const derived = deriveAeadInputs(options);
  let plaintext;
  try {
    const decipher = createDecipheriv(
      'aes-256-gcm',
      derived.material.subarray(0, 32),
      derived.material.subarray(32, 44),
    );
    decipher.setAAD(derived.aad);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return {
      ok: true,
      plaintext: Buffer.from(plaintext),
      nextChainKey: Buffer.from(derived.chainStep.nextChainKey),
    };
  } catch {
    return {
      ok: false,
      error: 'EC_RATCHET_AEAD_AUTH_FAILED',
    };
  } finally {
    zeroize([
      ciphertext,
      tag,
      derived.aad,
      derived.chainKeyBytes,
      derived.chainStep.messageKey,
      derived.chainStep.nextChainKey,
      derived.material,
      derived.messageContextHash,
      derived.salt,
      plaintext,
    ]);
  }
}
