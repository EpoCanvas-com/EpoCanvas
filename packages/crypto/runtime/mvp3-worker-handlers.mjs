import {
  createPrivateKey,
  createHash,
  createHmac,
  generateKeyPairSync,
  randomUUID,
  sign,
} from 'node:crypto';

import {
  deriveInitiatorX3dh,
  deriveResponderX3dh,
} from '../../../packages/x3dh-agreement/src/x3dh.mjs';
import {
  ed25519PublicKeyToX25519,
  ed25519SeedToX25519Private,
} from '../../../packages/x3dh-agreement/src/ed25519-to-x25519.mjs';
import {
  completeResponderInitialReceive,
  initializeInitiator,
  initializeResponder,
} from '../../../packages/ratchet-init/src/ratchet-init.mjs';
import { advanceDhRatchet } from '../../../packages/ratchet-advance/src/ratchet-advance.mjs';
import { deriveSkippedMessageKeys } from '../../../packages/ratchet-skip/src/ratchet-skip.mjs';
import {
  decryptRatchetMessage,
  encryptRatchetMessage,
  buildX3dhAssociatedData,
} from '../../../packages/message-aead/src/message-aead.mjs';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPK_TAG = Buffer.from('ECCP-SPK-v1', 'utf8');

function rawPrivateKey(keyObject) {
  return Buffer.from(keyObject.export({ format: 'der', type: 'pkcs8' })).subarray(-32);
}

function rawPublicKey(keyObject) {
  return Buffer.from(keyObject.export({ format: 'der', type: 'spki' })).subarray(-32);
}

function rawKeyPair(kind) {
  const pair = generateKeyPairSync(kind);
  return {
    privateKey: rawPrivateKey(pair.privateKey),
    publicKey: rawPublicKey(pair.publicKey),
  };
}

function identityPrivateKey(seed) {
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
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

function encodeU64(value) {
  const output = Buffer.alloc(8);
  output.writeBigUInt64BE(BigInt(value));
  return output;
}

function encodeUtf8(value) {
  const bytes = Buffer.from(value, 'utf8');
  return Buffer.concat([encodeU16(bytes.length), bytes]);
}

function as32(value, label) {
  const bytes = Buffer.from(value ?? [], 'base64');
  if (bytes.length !== 32) {
    throw new Error(`${label} must be 32 bytes`);
  }
  return bytes;
}

function outputBuffer(value) {
  const bytes = Buffer.from(value);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

function jsonOutput(value) {
  return outputBuffer(Buffer.from(JSON.stringify(value), 'utf8'));
}

function decodeBase64(value) {
  return Buffer.from(value, 'base64');
}

function b64(value) {
  return Buffer.from(value).toString('base64');
}

function fingerprint(value) {
  return createHash('sha256').update(value).digest('hex').slice(0, 12);
}

function descriptorForSpk({ deviceId, spkId, notBeforeMs, notAfterMs, publicKey }) {
  return Buffer.concat([
    encodeU16(12),
    SPK_TAG,
    encodeUtf8(deviceId),
    encodeU32(spkId),
    encodeU64(notBeforeMs),
    encodeU64(notAfterMs),
    publicKey,
  ]);
}

function makeRef(threadId, kind) {
  return `opaque:${threadId}:mvp3-${kind}:${randomUUID()}`;
}

function parseInput(task, decodeJsonPayload) {
  return decodeJsonPayload(task.payload);
}

function descriptorForState({ stateId, dpsIdBase64, permittedTaskType }) {
  return { stateId, dpsIdBase64, permittedTaskType };
}

function stateToWire(state) {
  return {
    dpsIdBase64: state.dpsIdBase64,
    ratchetPublicBase64: b64(state.ratchetPublic),
    ratchetRemoteBase64: b64(state.ratchetRemote),
    adX3dhBase64: b64(state.adX3dh),
  };
}

function messageHeader(state) {
  return {
    version: 1,
    dh: state.ratchetPublic,
    pn: state.previousChainLength,
    n: state.sendCounter,
  };
}

export function createMvp3WorkerHandlers({
  threadId,
  deviceIdentities,
  signedPrekeys,
  oneTimePrekeys,
  ratchetStates,
  ratchetKeyDescriptors,
  skippedMessageKeys,
  decodeJsonPayload,
}) {
  function generateDeviceKeys(task) {
    const identity = rawKeyPair('ed25519');
    const keyRef = makeRef(threadId, 'device-identity');
    deviceIdentities.set(keyRef, identity);
    return {
      id: task.id,
      success: true,
      output: outputBuffer(identity.publicKey),
      keyRefs: [{ kind: 'device_identity', keyRef }],
    };
  }

  function generatePrekeyBundle(task) {
    const identity = deviceIdentities.get(task.keyRef);
    if (identity === undefined) {
      return { id: task.id, success: false, error: 'EC_WORKER_KEYREF_INVALIDATED' };
    }
    const input = parseInput(task, decodeJsonPayload);
    if (
      typeof input.deviceId !== 'string'
      || !Number.isSafeInteger(input.spkId)
      || input.spkId < 0
      || !Array.isArray(input.opkIds)
      || input.opkIds.some((id) => !Number.isSafeInteger(id) || id < 0)
    ) {
      return { id: task.id, success: false, error: 'EC_CRYPTO_TASK_INVALID' };
    }
    const nowMs = Date.now();
    const spk = rawKeyPair('x25519');
    const descriptor = descriptorForSpk({
      deviceId: input.deviceId,
      spkId: input.spkId,
      notBeforeMs: nowMs - 1_000,
      notAfterMs: nowMs + (7 * 24 * 60 * 60 * 1_000),
      publicKey: spk.publicKey,
    });
    const signature = sign(null, descriptor, identityPrivateKey(identity.privateKey));
    const signedPrekeyRef = makeRef(threadId, 'signed-prekey');
    signedPrekeys.set(signedPrekeyRef, {
      ...spk,
      identityRef: task.keyRef,
      deviceId: input.deviceId,
      spkId: input.spkId,
    });
    const keyRefs = [{
      kind: 'signed_prekey',
      keyRef: signedPrekeyRef,
      scopeId: String(input.spkId),
    }];
    const opkPublic = [];
    for (const opkId of input.opkIds) {
      const opk = rawKeyPair('x25519');
      const opkRef = makeRef(threadId, 'one-time-prekey');
      oneTimePrekeys.set(opkRef, {
        ...opk,
        identityRef: task.keyRef,
        deviceId: input.deviceId,
        opkId,
      });
      keyRefs.push({ kind: 'one_time_prekey', keyRef: opkRef, scopeId: String(opkId) });
      opkPublic.push({ opkId, opkPublicBase64: b64(opk.publicKey), opkRef });
    }
    return {
      id: task.id,
      success: true,
      output: jsonOutput({
        deviceId: input.deviceId,
        spkId: input.spkId,
        notBeforeMs: nowMs - 1_000,
        notAfterMs: nowMs + (7 * 24 * 60 * 60 * 1_000),
        identityPublicBase64: b64(identity.publicKey),
        spkPublicBase64: b64(spk.publicKey),
        spkDescriptorBase64: b64(descriptor),
        spkSignatureBase64: b64(signature),
        opkBatch: opkPublic.map(({ opkId, opkPublicBase64 }) => ({ opkId, opkPublicBase64 })),
      }),
      keyRefs,
    };
  }

  function createStateRefs(state, dpsIdBase64, adX3dh) {
    const stateId = randomUUID();
    const sendKeyRef = makeRef(threadId, 'ratchet-send');
    const receiveKeyRef = makeRef(threadId, 'ratchet-receive');
    const record = {
      stateId,
      dpsIdBase64,
      rootKey: Buffer.from(state.RK),
      sendChainKey: state.CKs === null ? Buffer.alloc(32) : Buffer.from(state.CKs),
      receiveChainKey: state.CKr === null ? Buffer.alloc(32) : Buffer.from(state.CKr),
      ratchetPublic: Buffer.from(state.DHs.publicKey),
      ratchetPrivate: Buffer.from(state.DHs.privateKey),
      ratchetRemote: Buffer.from(state.DHr),
      adX3dh: Buffer.from(adX3dh),
      sendCounter: state.Ns,
      receiveCounter: state.Nr,
      previousChainLength: state.PN,
      sendAvailable: state.CKs !== null,
      receiveAvailable: state.CKr !== null,
      poisoned: false,
      mvp3: true,
    };
    ratchetStates.set(stateId, record);
    ratchetKeyDescriptors.set(sendKeyRef, descriptorForState({
      stateId,
      dpsIdBase64,
      permittedTaskType: 'ratchet_encrypt',
    }));
    ratchetKeyDescriptors.set(receiveKeyRef, descriptorForState({
      stateId,
      dpsIdBase64,
      permittedTaskType: 'ratchet_decrypt',
    }));
    return {
      sendKeyRef,
      receiveKeyRef,
      keyRefs: [
        {
          kind: 'ratchet_send_state',
          keyRef: sendKeyRef,
          scopeId: dpsIdBase64,
          permittedTaskType: 'ratchet_encrypt',
        },
        {
          kind: 'ratchet_receive_state',
          keyRef: receiveKeyRef,
          scopeId: dpsIdBase64,
          permittedTaskType: 'ratchet_decrypt',
        },
      ],
      record,
    };
  }

  function x3dhInitiate(task) {
    const identity = deviceIdentities.get(task.keyRef);
    if (identity === undefined) {
      return { id: task.id, success: false, error: 'EC_WORKER_KEYREF_INVALIDATED' };
    }
    const input = parseInput(task, decodeJsonPayload);
    const dpsId = as32(task.dpsId, 'dpsId');
    const responderIdentityPublic = as32(input.responderIdentityPublicBase64, 'responderIdentityPublic');
    const responderSpkPublic = as32(input.responderSpkPublicBase64, 'responderSpkPublic');
    const responderOpkPublic = input.responderOpkPublicBase64 === null || input.responderOpkPublicBase64 === undefined
      ? undefined
      : as32(input.responderOpkPublicBase64, 'responderOpkPublic');
    const ephemeral = rawKeyPair('x25519');
    const ratchetInitial = rawKeyPair('x25519');
    const agreement = deriveInitiatorX3dh({
      identityPrivate: ed25519SeedToX25519Private(identity.privateKey),
      ephemeralPrivate: ephemeral.privateKey,
      responderIdentityPublic: ed25519PublicKeyToX25519(responderIdentityPublic),
      responderSpkPublic,
      responderOpkPublic,
    });
    const session = initializeInitiator({
      rootKey: agreement.rootKey,
      responderSpkPublic,
      initiatorDhKeyPair: ratchetInitial,
    });
    const adX3dh = buildX3dhAssociatedData({
      initiatorIdentityPublic: identity.publicKey,
      responderIdentityPublic,
      conversationId: input.conversationId,
      dpsId,
      initiatorDeviceId: input.initiatorDeviceId,
      responderDeviceId: input.responderDeviceId,
    });
    const refs = createStateRefs(session, task.dpsId, adX3dh);
    ephemeral.privateKey.fill(0);
    ratchetInitial.privateKey.fill(0);
    agreement.rootKey.fill(0);
    agreement.dhOutputs.forEach((value) => value.fill(0));
    return {
      id: task.id,
      success: true,
      output: jsonOutput({
        protocolVersion: 2,
        dpsIdBase64: task.dpsId,
        conversationId: input.conversationId,
        initiatorDeviceId: input.initiatorDeviceId,
        responderDeviceId: input.responderDeviceId,
        initiatorIdentityPublicBase64: b64(identity.publicKey),
        initiatorEphemeralPublicBase64: b64(ephemeral.publicKey),
        initiatorRatchetPublicBase64: b64(session.DHs.publicKey),
        responderIdentityPublicBase64: b64(responderIdentityPublic),
        responderSpkPublicBase64: b64(responderSpkPublic),
        responderOpkPublicBase64: responderOpkPublic === undefined ? null : b64(responderOpkPublic),
        adX3dhBase64: b64(adX3dh),
        rootKeyFingerprint: fingerprint(agreement.rootKey),
        sendChainKeyFingerprint: fingerprint(refs.record.sendChainKey),
        ...stateToWire(refs.record),
      }),
      keyRefs: refs.keyRefs,
    };
  }

  function x3dhRespond(task) {
    const identity = deviceIdentities.get(task.keyRef);
    if (identity === undefined) {
      return { id: task.id, success: false, error: 'EC_WORKER_KEYREF_INVALIDATED' };
    }
    const input = parseInput(task, decodeJsonPayload);
    const signed = signedPrekeys.get(input.signedPrekeyRef);
    const opk = input.oneTimePrekeyRef === undefined ? undefined : oneTimePrekeys.get(input.oneTimePrekeyRef);
    if (signed === undefined || (input.oneTimePrekeyRef !== undefined && opk === undefined)) {
      return { id: task.id, success: false, error: 'EC_WORKER_KEYREF_INVALIDATED' };
    }
    const dpsId = as32(task.dpsId, 'dpsId');
    const initiatorIdentityPublic = as32(input.initiatorIdentityPublicBase64, 'initiatorIdentityPublic');
    const initiatorEphemeralPublic = as32(input.initiatorEphemeralPublicBase64, 'initiatorEphemeralPublic');
    const initiatorRatchetPublic = as32(input.initiatorRatchetPublicBase64, 'initiatorRatchetPublic');
    const agreement = deriveResponderX3dh({
      identityPrivate: ed25519SeedToX25519Private(identity.privateKey),
      spkPrivate: signed.privateKey,
      opkPrivate: opk?.privateKey,
      initiatorIdentityPublic: ed25519PublicKeyToX25519(initiatorIdentityPublic),
      initiatorEphemeralPublic,
    });
    const responderInitial = initializeResponder({
      rootKey: agreement.rootKey,
      responderSpkKeyPair: signed,
    });
    const responderNext = rawKeyPair('x25519');
    const responder = completeResponderInitialReceive({
      responderState: responderInitial,
      initiatorDhPublic: initiatorRatchetPublic,
      responderNextDhKeyPair: responderNext,
    });
    const adX3dh = decodeBase64(input.adX3dhBase64);
    const refs = createStateRefs(responder, task.dpsId, adX3dh);
    if (opk !== undefined) {
      opk.privateKey.fill(0);
      opk.publicKey.fill(0);
      oneTimePrekeys.delete(input.oneTimePrekeyRef);
    }
    responderNext.privateKey.fill(0);
    agreement.rootKey.fill(0);
    agreement.dhOutputs.forEach((value) => value.fill(0));
    return {
      id: task.id,
      success: true,
      output: jsonOutput({
        protocolVersion: 2,
        dpsIdBase64: task.dpsId,
        adX3dhBase64: b64(adX3dh),
        responderIdentityPublicBase64: b64(identity.publicKey),
        responderRatchetPublicBase64: b64(responder.DHs.publicKey),
        rootKeyFingerprint: fingerprint(agreement.rootKey),
        sendChainKeyFingerprint: fingerprint(refs.record.sendChainKey),
        receiveChainKeyFingerprint: fingerprint(refs.record.receiveChainKey),
        ...stateToWire(refs.record),
      }),
      keyRefs: refs.keyRefs,
    };
  }

  function ratchetStateInput(state) {
    return {
      RK: Buffer.from(state.rootKey),
      DHs: {
        privateKey: Buffer.from(state.ratchetPrivate),
        publicKey: Buffer.from(state.ratchetPublic),
      },
      DHr: Buffer.from(state.ratchetRemote),
      CKs: state.sendAvailable ? Buffer.from(state.sendChainKey) : null,
      CKr: state.receiveAvailable ? Buffer.from(state.receiveChainKey) : null,
      Ns: state.sendCounter,
      Nr: state.receiveCounter,
      PN: state.previousChainLength,
    };
  }

  function skippedEntryKey(stateId, remoteDhPublic, messageNumber) {
    return `${stateId}:${b64(remoteDhPublic)}:${messageNumber}`;
  }

  function rememberSkippedKeys(stateId, state, derived) {
    let chainKey = Buffer.from(state.receiveChainKey);
    for (const skipped of derived.skippedKeys) {
      const entryKey = skippedEntryKey(stateId, state.ratchetRemote, skipped.messageNumber);
      const previous = skippedMessageKeys.get(entryKey);
      previous?.chainKey.fill(0);
      previous?.messageKey.fill(0);
      skippedMessageKeys.set(entryKey, {
        chainKey: Buffer.from(chainKey),
        messageKey: Buffer.from(skipped.messageKey),
      });
      const nextChainKey = createHmac('sha256', chainKey)
        .update(Buffer.of(0x02))
        .digest();
      chainKey.fill(0);
      chainKey = nextChainKey;
    }
    chainKey.fill(0);
    return derived.skippedKeys.map(({ messageNumber }) => messageNumber);
  }

  function zeroizeSkippedDerivation(derived) {
    for (const skipped of derived.skippedKeys) skipped.messageKey.fill(0);
    derived.finalChainKey.fill(0);
  }

  function advanceState(state, remoteDhPublic) {
    const nextLocalDhKeyPair = rawKeyPair('x25519');
    const current = ratchetStateInput(state);
    let advanced;
    try {
      advanced = advanceDhRatchet({
        state: current,
        remoteDhPublic,
        nextLocalDhKeyPair,
      });
    } finally {
      current.RK.fill(0);
      current.DHs.privateKey.fill(0);
      current.DHs.publicKey.fill(0);
      current.DHr.fill(0);
      current.CKs?.fill(0);
      current.CKr?.fill(0);
      nextLocalDhKeyPair.privateKey.fill(0);
      nextLocalDhKeyPair.publicKey.fill(0);
    }
    state.rootKey.fill(0);
    state.rootKey = Buffer.from(advanced.state.RK);
    state.ratchetPrivate.fill(0);
    state.ratchetPrivate = Buffer.from(advanced.state.DHs.privateKey);
    state.ratchetPublic.fill(0);
    state.ratchetPublic = Buffer.from(advanced.state.DHs.publicKey);
    state.ratchetRemote.fill(0);
    state.ratchetRemote = Buffer.from(advanced.state.DHr);
    state.sendChainKey.fill(0);
    state.sendChainKey = advanced.state.CKs === null
      ? Buffer.alloc(32)
      : Buffer.from(advanced.state.CKs);
    state.receiveChainKey.fill(0);
    state.receiveChainKey = advanced.state.CKr === null
      ? Buffer.alloc(32)
      : Buffer.from(advanced.state.CKr);
    state.sendCounter = advanced.state.Ns;
    state.receiveCounter = advanced.state.Nr;
    state.previousChainLength = advanced.state.PN;
    state.sendAvailable = advanced.state.CKs !== null;
    state.receiveAvailable = advanced.state.CKr !== null;
    advanced.state.RK.fill(0);
    advanced.state.DHs.privateKey.fill(0);
    advanced.state.DHs.publicKey.fill(0);
    advanced.state.DHr.fill(0);
    advanced.state.CKs?.fill(0);
    advanced.state.CKr?.fill(0);
    return advanced.previousNr;
  }

  function advanceDhRatchetTask(task, state, input) {
    if (typeof input.remoteDhPublicBase64 !== 'string') {
      return { id: task.id, success: false, error: 'EC_CRYPTO_TASK_INVALID' };
    }
    const remoteDhPublic = as32(input.remoteDhPublicBase64, 'remoteDhPublic');
    const previousNr = advanceState(state, remoteDhPublic);
    return {
      id: task.id,
      success: true,
      output: jsonOutput({
        dpsIdBase64: state.dpsIdBase64,
        previousNr,
        ratchetPublicBase64: b64(state.ratchetPublic),
        ratchetRemoteBase64: b64(state.ratchetRemote),
        sendChainKeyFingerprint: fingerprint(state.sendChainKey),
        receiveChainKeyFingerprint: fingerprint(state.receiveChainKey),
      }),
    };
  }

  function deriveSkippedMessageKeysTask(task, state, stateId, input) {
    if (!state.receiveAvailable
      || !Number.isSafeInteger(input.startMessageNumber)
      || !Number.isSafeInteger(input.skipCount)) {
      return { id: task.id, success: false, error: 'EC_RATCHET_KEYREF_OPERATION_FORBIDDEN' };
    }
    const derived = deriveSkippedMessageKeys({
      chainKey: state.receiveChainKey,
      startMessageNumber: input.startMessageNumber,
      skipCount: input.skipCount,
    });
    const messageNumbers = rememberSkippedKeys(
      stateId,
      state,
      derived,
    );
    state.receiveChainKey.fill(0);
    state.receiveChainKey = Buffer.from(derived.finalChainKey);
    state.receiveCounter = input.startMessageNumber + input.skipCount;
    zeroizeSkippedDerivation(derived);
    return {
      id: task.id,
      success: true,
      output: jsonOutput({
        dpsIdBase64: state.dpsIdBase64,
        messageNumbers,
        finalChainKeyFingerprint: fingerprint(state.receiveChainKey),
      }),
    };
  }

  function encryptMvp3(task, state, input) {
    if (!state.sendAvailable) {
      return { id: task.id, success: false, error: 'EC_RATCHET_KEYREF_OPERATION_FORBIDDEN' };
    }
    const messageContext = {
      ...input.messageContext,
      dpsId: decodeBase64(input.messageContext.dpsIdBase64),
    };
    const envelope = encryptRatchetMessage({
      chainKey: state.sendChainKey,
      header: messageHeader(state),
      messageContext,
      adX3dh: decodeBase64(input.adX3dhBase64),
      plaintext: decodeBase64(input.plaintextBase64),
    });
    state.sendChainKey.fill(0);
    state.sendChainKey = Buffer.from(envelope.nextChainKey);
    state.sendCounter += 1;
    return {
      id: task.id,
      success: true,
      output: outputBuffer(Buffer.concat([envelope.header, envelope.ciphertext, envelope.tag])),
    };
  }

  function decryptMvp3(task, state, stateId, input) {
    if (!state.receiveAvailable) {
      return { id: task.id, success: false, error: 'EC_RATCHET_KEYREF_OPERATION_FORBIDDEN' };
    }
    const envelope = Buffer.from(input.envelopeBase64, 'base64');
    if (envelope.length < 57) {
      return { id: task.id, success: false, error: 'EC_RATCHET_AEAD_AUTH_FAILED' };
    }
    const header = envelope.subarray(0, 41);
    if (header[0] !== 1) {
      return { id: task.id, success: false, error: 'EC_RATCHET_HEADER_INVALID' };
    }
    const headerDh = header.subarray(1, 33);
    const headerN = header.readUInt32BE(37);
    const headerPn = header.readUInt32BE(33);
    let chainKey = state.receiveChainKey;
    let skippedEntry;
    if (!headerDh.equals(state.ratchetRemote)) {
      if (state.receiveAvailable && headerPn > state.receiveCounter) {
        const derived = deriveSkippedMessageKeys({
          chainKey: state.receiveChainKey,
          startMessageNumber: state.receiveCounter,
          skipCount: headerPn - state.receiveCounter,
        });
        rememberSkippedKeys(
          stateId,
          state,
          derived,
        );
        state.receiveChainKey.fill(0);
        state.receiveChainKey = Buffer.from(derived.finalChainKey);
        state.receiveCounter = headerPn;
        zeroizeSkippedDerivation(derived);
      }
      try {
        advanceState(state, headerDh);
      } catch (error) {
        return { id: task.id, success: false, error: error?.code ?? 'EC_RATCHET_HEADER_INVALID' };
      }
      chainKey = state.receiveChainKey;
    } else if (headerN < state.receiveCounter) {
      skippedEntry = skippedMessageKeys.get(
        skippedEntryKey(stateId, headerDh, headerN),
      );
      if (skippedEntry === undefined) {
        return { id: task.id, success: false, error: 'EC_RATCHET_MESSAGE_KEY_UNAVAILABLE' };
      }
      chainKey = skippedEntry.chainKey;
    } else if (headerN > state.receiveCounter) {
      const derived = deriveSkippedMessageKeys({
        chainKey: state.receiveChainKey,
        startMessageNumber: state.receiveCounter,
        skipCount: headerN - state.receiveCounter,
      });
      rememberSkippedKeys(
        stateId,
        state,
        derived,
      );
      state.receiveChainKey.fill(0);
      state.receiveChainKey = Buffer.from(derived.finalChainKey);
      state.receiveCounter = headerN;
      zeroizeSkippedDerivation(derived);
      chainKey = state.receiveChainKey;
    }
    const messageContext = {
      ...input.messageContext,
      dpsId: decodeBase64(input.messageContext.dpsIdBase64),
    };
    const result = decryptRatchetMessage({
      chainKey,
      header,
      messageContext,
      adX3dh: decodeBase64(input.adX3dhBase64),
      ciphertext: envelope.subarray(41, -16),
      tag: envelope.subarray(-16),
    });
    if (!result.ok) {
      return { id: task.id, success: false, error: result.error };
    }
    if (skippedEntry !== undefined) {
      skippedMessageKeys.delete(
        skippedEntryKey(stateId, headerDh, headerN),
      );
      skippedEntry.chainKey.fill(0);
      skippedEntry.messageKey.fill(0);
    } else {
      state.receiveChainKey.fill(0);
      state.receiveChainKey = Buffer.from(result.nextChainKey);
      state.receiveCounter = Math.max(state.receiveCounter, headerN + 1);
    }
    return { id: task.id, success: true, output: outputBuffer(result.plaintext) };
  }

  function messageTask(task, mode) {
    const descriptor = ratchetKeyDescriptors.get(task.keyRef);
    if (
      descriptor === undefined
      || descriptor.permittedTaskType !== task.type
      || descriptor.dpsIdBase64 !== task.dpsId
    ) {
      return { id: task.id, success: false, error: 'EC_RATCHET_KEYREF_OPERATION_FORBIDDEN' };
    }
    const state = ratchetStates.get(descriptor.stateId);
    if (state === undefined || !state.mvp3) {
      return null;
    }
    const input = parseInput(task, decodeJsonPayload);
    if (input.mvp3 !== true) {
      return null;
    }
    if (input.operation === 'advance_dh_ratchet' && mode === 'encrypt') {
      return advanceDhRatchetTask(task, state, input);
    }
    if (input.operation === 'derive_skipped_message_keys' && mode === 'decrypt') {
      return deriveSkippedMessageKeysTask(task, state, descriptor.stateId, input);
    }
    return mode === 'encrypt'
      ? encryptMvp3(task, state, input)
      : decryptMvp3(task, state, descriptor.stateId, input);
  }

  return {
    generateDeviceKeys,
    generatePrekeyBundle,
    x3dhInitiate,
    x3dhRespond,
    advanceDhRatchetTask,
    deriveSkippedMessageKeysTask,
    messageTask,
  };
}
