import { createHmac } from 'node:crypto';

const MESSAGE_KEY_LABEL = Buffer.of(0x01);
const NEXT_CHAIN_KEY_LABEL = Buffer.of(0x02);
const MAX_U32 = 0xffff_ffff;

export const MAX_SKIP = 1000;

function as32ByteBuffer(value, name) {
  if (!Buffer.isBuffer(value) && !(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be raw bytes`);
  }
  if (value.byteLength !== 32) {
    throw new RangeError(`${name} must be exactly 32 bytes`);
  }
  return Buffer.from(value);
}

function asU32(value, name) {
  if (!Number.isSafeInteger(value) || value < 0 || value > MAX_U32) {
    throw new RangeError(`${name} must be a u32 integer`);
  }
  return value;
}

function asSkipCount(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError('skipCount must be a non-negative integer');
  }
  if (value > MAX_SKIP) {
    throw new RangeError(
      'skipCount exceeds max_skip=1000; caller must enter ratchet_reset_required',
    );
  }
  return value;
}

export function deriveSkippedMessageKeys(options) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('options must be an object');
  }

  let currentChainKey = as32ByteBuffer(options.chainKey, 'chainKey');
  const startMessageNumber = asU32(
    options.startMessageNumber,
    'startMessageNumber',
  );
  const skipCount = asSkipCount(options.skipCount);

  if (
    skipCount > 0
    && startMessageNumber > MAX_U32 - (skipCount - 1)
  ) {
    throw new RangeError('derived message number exceeds u32');
  }

  const skippedKeys = [];
  for (let offset = 0; offset < skipCount; offset += 1) {
    const messageKey = createHmac('sha256', currentChainKey)
      .update(MESSAGE_KEY_LABEL)
      .digest();
    const nextChainKey = createHmac('sha256', currentChainKey)
      .update(NEXT_CHAIN_KEY_LABEL)
      .digest();

    skippedKeys.push({
      messageNumber: startMessageNumber + offset,
      messageKey,
    });
    currentChainKey = nextChainKey;
  }

  return {
    skippedKeys,
    finalChainKey: currentChainKey,
  };
}
