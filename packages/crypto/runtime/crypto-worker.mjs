import {
    createCipheriv,
    createDecipheriv,
    createHash,
    createHmac,
    createPrivateKey,
    createPublicKey,
    diffieHellman,
    generateKeyPairSync,
    hkdfSync,
    randomBytes,
    randomUUID,
    sign,
} from "node:crypto";
import { parentPort, threadId, workerData } from "node:worker_threads";
import argon2 from "argon2";

import { activeHkdfDomains } from "../src/contracts.mjs";
import {
    decodeEnvelope,
    encodeEnvelope,
    validateResultEnvelope,
    validateTaskEnvelope,
} from "./worker-protocol.mjs";
import { normalizeNfc15_1 } from "./unicode-15-1.mjs";
import { createMvp3WorkerHandlers } from "./mvp3-worker-handlers.mjs";

if (parentPort === null) {
    throw new Error("crypto Worker requires a parent message port");
}

const localKek = randomBytes(32);
const ownedKeys = new Map();
const x3dhResponderContexts = new Map();
const ratchetStates = new Map();
const ratchetKeyDescriptors = new Map();
const skippedMessageKeys = new Map();
const deviceIdentities = new Map();
const signedPrekeys = new Map();
const oneTimePrekeys = new Map();
const localKekRef = `opaque:slot-${workerData.workerSlot}:local-kek:bootstrap`;
const X3DH_FIXED_PREFIX_LENGTH = 170;
const X3DH_TAG_LENGTH = 16;
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const CURVE25519_PRIME = (1n << 255n) - 19n;
const X3DH_OPK_ABSENT = 0xffffffff;
const LEGACY_X3DH_GOLDEN_REF = "opaque:x3dh-oracle:python-cryptography-v1";
const LEGACY_X3DH_GOLDEN_CONTEXT = Object.freeze({
    messageKeyHex: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    adX3dhHex: "454343502d583344482d41442d7632000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3fcd36e5970c23ec2cb7b27130071da63778c1a65fa577a80174f18e9c6c8a3703",
    messageContextHashHex: "3b5d31b606adb68cfe22b7c4b32059bfe96dd37181a7bd5f55482fc6b221660e",
});

const mvp3Handlers = createMvp3WorkerHandlers({
    threadId,
    deviceIdentities,
    signedPrekeys,
    oneTimePrekeys,
    ratchetStates,
    ratchetKeyDescriptors,
    skippedMessageKeys,
    decodeJsonPayload,
});

function zeroizeOwnedKeys() {
    const zeroizedOwnedKeyCount = ownedKeys.size
        + x3dhResponderContexts.size
        + ratchetStates.size
        + deviceIdentities.size
        + signedPrekeys.size
        + oneTimePrekeys.size;
    localKek.fill(0);
    for (const key of ownedKeys.values()) {
        key.fill(0);
    }
    ownedKeys.clear();
    for (const context of x3dhResponderContexts.values()) {
        context.identitySeed.fill(0);
        context.identityPublic.fill(0);
        context.spkPrivate.fill(0);
        context.spkPublic.fill(0);
        context.opkPrivate?.fill(0);
        context.opkPublic?.fill(0);
    }
    x3dhResponderContexts.clear();
    for (const state of ratchetStates.values()) {
        state.rootKey?.fill(0);
        state.sendChainKey.fill(0);
        state.receiveChainKey.fill(0);
        state.ratchetPublic.fill(0);
        state.ratchetPrivate?.fill(0);
        state.ratchetRemote?.fill(0);
        state.adX3dh.fill(0);
    }
    ratchetStates.clear();
    ratchetKeyDescriptors.clear();
    for (const skipped of skippedMessageKeys.values()) {
        skipped.chainKey?.fill(0);
        skipped.messageKey?.fill(0);
    }
    skippedMessageKeys.clear();
    for (const identity of deviceIdentities.values()) {
        identity.privateKey.fill(0);
        identity.publicKey.fill(0);
    }
    deviceIdentities.clear();
    for (const prekey of signedPrekeys.values()) {
        prekey.privateKey.fill(0);
        prekey.publicKey.fill(0);
    }
    signedPrekeys.clear();
    for (const prekey of oneTimePrekeys.values()) {
        prekey.privateKey.fill(0);
        prekey.publicKey.fill(0);
    }
    oneTimePrekeys.clear();
    return {
        control: "shutdown_ack",
        workerThreadId: threadId,
        zeroized: localKek.every((byte) => byte === 0) && ownedKeys.size === 0,
        zeroizedOwnedKeyCount,
    };
}

function decodeJsonPayload(payload) {
    return JSON.parse(new TextDecoder().decode(payload));
}

function mvp3RatchetOperation(task) {
    try {
        return decodeJsonPayload(task.payload)?.operation;
    } catch {
        return undefined;
    }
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
    const bytes = Buffer.from(value, "utf8");
    return Buffer.concat([encodeU16(bytes.length), bytes]);
}

function privateKeyFromRaw(prefix, raw) {
    return createPrivateKey({
        key: Buffer.concat([prefix, raw]),
        format: "der",
        type: "pkcs8",
    });
}

function publicKeyFromRaw(prefix, raw) {
    return createPublicKey({
        key: Buffer.concat([prefix, raw]),
        format: "der",
        type: "spki",
    });
}

function rawPrivateKey(keyObject) {
    return Buffer.from(keyObject.export({ format: "der", type: "pkcs8" })).subarray(-32);
}

function rawPublicKey(keyObject) {
    return Buffer.from(keyObject.export({ format: "der", type: "spki" })).subarray(-32);
}

function generateRawKeyPair(kind) {
    const pair = generateKeyPairSync(kind);
    return {
        privateKey: Buffer.from(rawPrivateKey(pair.privateKey)),
        publicKey: Buffer.from(rawPublicKey(pair.publicKey)),
    };
}

function modPow(base, exponent, modulus) {
    let result = 1n;
    let factor = base % modulus;
    let remaining = exponent;
    while (remaining > 0n) {
        if ((remaining & 1n) === 1n) {
            result = (result * factor) % modulus;
        }
        factor = (factor * factor) % modulus;
        remaining >>= 1n;
    }
    return result;
}

function littleEndianToBigInt(bytes) {
    let result = 0n;
    for (let index = bytes.length - 1; index >= 0; index -= 1) {
        result = (result << 8n) | BigInt(bytes[index]);
    }
    return result;
}

function bigIntToLittleEndian(value, length) {
    const output = Buffer.alloc(length);
    let remaining = value;
    for (let index = 0; index < length; index += 1) {
        output[index] = Number(remaining & 0xffn);
        remaining >>= 8n;
    }
    return output;
}

function ed25519PublicToX25519(publicKey) {
    const encoded = Buffer.from(publicKey);
    encoded[31] &= 0x7f;
    const y = littleEndianToBigInt(encoded);
    if (y >= CURVE25519_PRIME) {
        throw new Error("non-canonical Ed25519 public key");
    }
    const denominator = (1n - y + CURVE25519_PRIME) % CURVE25519_PRIME;
    if (denominator === 0n) {
        throw new Error("non-convertible Ed25519 public key");
    }
    return bigIntToLittleEndian(
        ((1n + y) * modPow(denominator, CURVE25519_PRIME - 2n, CURVE25519_PRIME)) % CURVE25519_PRIME,
        32,
    );
}

function ed25519SeedToX25519(seed) {
    const scalar = createHash("sha512").update(seed).digest().subarray(0, 32);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    return scalar;
}

function x25519(privateKey, publicKey) {
    return diffieHellman({
        privateKey: privateKeyFromRaw(X25519_PKCS8_PREFIX, privateKey),
        publicKey: publicKeyFromRaw(X25519_SPKI_PREFIX, publicKey),
    });
}

function hkdf(ikm, salt, info, length) {
    return Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from(info, "utf8"), length));
}

function buildDpsContext(metadata, dpsId) {
    return Buffer.concat([
        encodeUtf8(metadata.conversationId),
        dpsId,
        encodeUtf8(metadata.senderDeviceId),
        encodeUtf8(metadata.targetDeviceId),
    ]);
}

function buildMessageContext(metadata, dpsId) {
    return Buffer.concat([
        encodeUtf8(metadata.conversationId),
        dpsId,
        encodeUtf8(metadata.senderDeviceId),
        encodeUtf8(metadata.targetDeviceId),
        encodeUtf8(metadata.messageId),
    ]);
}

function x3dhAeadFailure() {
    return {
        error: "EC_X3DH_AEAD_AUTH_FAILED",
        aeadInvoked: true,
        ratchetStateMutated: false,
    };
}

function x3dhInitialMessageInvalid() {
    return {
        error: "EC_X3DH_INITIAL_MESSAGE_INVALID",
        aeadInvoked: false,
        ratchetStateMutated: false,
    };
}

function x3dhMetadataFailure(code) {
    return {
        error: code,
        aeadInvoked: false,
        ratchetStateMutated: false,
    };
}

function isAllZero(value) {
    return value.every((byte) => byte === 0);
}

function isValidInitialContainer(container) {
    if (container.length < X3DH_FIXED_PREFIX_LENGTH + X3DH_TAG_LENGTH || container[0] !== 2) {
        return false;
    }
    const uuid = container.subarray(1, 17);
    return !uuid.every((byte) => byte === 0)
        && !uuid.every((byte) => byte === 0xff)
        && (uuid[6] & 0xf0) === 0x70
        && (uuid[8] & 0xc0) === 0x80;
}

function provisionX3dhResponder(input) {
    if (
        input === null
        || typeof input !== "object"
        || typeof input.deviceId !== "string"
        || input.deviceId.length === 0
        || !Number.isInteger(input.spkId)
        || input.spkId < 0
        || input.spkId > 0xffffffff
        || (input.includeOpk !== false && (!Number.isInteger(input.opkId) || input.opkId < 0 || input.opkId >= X3DH_OPK_ABSENT))
    ) {
        return { error: "EC_X3DH_METADATA_MISMATCH" };
    }

    const identity = generateRawKeyPair("ed25519");
    const spk = generateRawKeyPair("x25519");
    const includeOpk = input.includeOpk !== false;
    const opk = includeOpk ? generateRawKeyPair("x25519") : null;
    const notBeforeMs = Date.now();
    const notAfterMs = notBeforeMs + (7 * 24 * 60 * 60 * 1000);
    const descriptor = Buffer.concat([
        encodeU16(12),
        Buffer.from("ECCP-SPK-v1", "utf8"),
        encodeUtf8(input.deviceId),
        encodeU32(input.spkId),
        encodeU64(notBeforeMs),
        encodeU64(notAfterMs),
        spk.publicKey,
    ]);
    const signature = sign(null, descriptor, privateKeyFromRaw(ED25519_PKCS8_PREFIX, identity.privateKey));
    const recipientKeyRef = `opaque:${threadId}:x3dh-responder:${randomUUID()}`;
    x3dhResponderContexts.set(recipientKeyRef, {
        deviceId: input.deviceId,
        spkId: input.spkId,
        opkId: includeOpk ? input.opkId : null,
        identitySeed: identity.privateKey,
        identityPublic: identity.publicKey,
        spkPrivate: spk.privateKey,
        spkPublic: spk.publicKey,
        opkPrivate: opk?.privateKey,
        opkPublic: opk?.publicKey,
    });
    return {
        accepted: true,
        recipientKeyRef,
        publicBundle: {
            deviceId: input.deviceId,
            spkId: input.spkId,
            opkId: includeOpk ? input.opkId : null,
            identityPublicBase64: identity.publicKey.toString("base64"),
            spkPublicBase64: spk.publicKey.toString("base64"),
            opkPublicBase64: opk?.publicKey.toString("base64") ?? null,
            spkDescriptorBase64: descriptor.toString("base64"),
            spkSignatureBase64: signature.toString("base64"),
        },
    };
}

function verifyLegacyX3dhGoldenVector({ container: containerBytes, oracleKeyRef }) {
    const container = Buffer.from(containerBytes);
    if (oracleKeyRef !== LEGACY_X3DH_GOLDEN_REF) {
        container.fill(0);
        return x3dhAeadFailure();
    }
    const header = container.subarray(X3DH_FIXED_PREFIX_LENGTH - 41, X3DH_FIXED_PREFIX_LENGTH);
    const messageKey = Buffer.from(LEGACY_X3DH_GOLDEN_CONTEXT.messageKeyHex, "hex");
    const messageContextHash = Buffer.from(LEGACY_X3DH_GOLDEN_CONTEXT.messageContextHashHex, "hex");
    const material = hkdf(
        messageKey,
        createHash("sha256").update(header).update(messageContextHash).digest(),
        "epo:dr-message-aead:v1",
        44,
    );
    const aad = Buffer.concat([
        Buffer.from("ECCP-DR-AAD-v1", "utf8"),
        Buffer.from(LEGACY_X3DH_GOLDEN_CONTEXT.adX3dhHex, "hex"),
        header,
        messageContextHash,
    ]);
    let plaintext;
    try {
        const decipher = createDecipheriv("aes-256-gcm", material.subarray(0, 32), material.subarray(32, 44));
        decipher.setAAD(aad);
        decipher.setAuthTag(container.subarray(container.length - X3DH_TAG_LENGTH));
        plaintext = Buffer.concat([
            decipher.update(container.subarray(X3DH_FIXED_PREFIX_LENGTH, container.length - X3DH_TAG_LENGTH)),
            decipher.final(),
        ]);
        return {
            accepted: true,
            protocolVersion: 2,
            fixedPrefixLength: X3DH_FIXED_PREFIX_LENGTH,
            ciphertextLength: plaintext.length,
        };
    } catch {
        return x3dhAeadFailure();
    } finally {
        messageKey.fill(0);
        messageContextHash.fill(0);
        material.fill(0);
        aad.fill(0);
        plaintext?.fill(0);
        container.fill(0);
    }
}

function verifyX3dhInitialMessage({ container: containerBytes, recipientKeyRef, deliveryMetadata }) {
    const container = Buffer.from(containerBytes);
    const temporary = [];
    try {
        if (!isValidInitialContainer(container)) {
            return x3dhInitialMessageInvalid();
        }
        if (
            deliveryMetadata === null
            || typeof deliveryMetadata !== "object"
            || typeof deliveryMetadata.conversationId !== "string"
            || typeof deliveryMetadata.dpsIdBase64 !== "string"
            || typeof deliveryMetadata.senderDeviceId !== "string"
            || typeof deliveryMetadata.targetDeviceId !== "string"
            || typeof deliveryMetadata.messageId !== "string"
            || !Number.isSafeInteger(deliveryMetadata.handshakeGeneration)
        ) {
            return x3dhMetadataFailure("EC_X3DH_METADATA_MISSING");
        }
        const context = x3dhResponderContexts.get(recipientKeyRef);
        if (context === undefined) {
            return {
                error: "EC_WORKER_KEYREF_INVALIDATED",
                aeadInvoked: false,
                ratchetStateMutated: false,
            };
        }
        if (deliveryMetadata.targetDeviceId !== context.deviceId) {
            return x3dhMetadataFailure("EC_X3DH_METADATA_MISMATCH");
        }
        const dpsId = Buffer.from(deliveryMetadata.dpsIdBase64, "base64");
        if (dpsId.length !== 32) {
            return x3dhMetadataFailure("EC_X3DH_METADATA_MISSING");
        }
        const handshakeGeneration = container.readBigUInt64BE(17);
        const aliceIdentityPublic = container.subarray(25, 57);
        const aliceEphemeralPublic = container.subarray(57, 89);
        const spkId = container.readUInt32BE(89);
        const opkId = container.readUInt32BE(93);
        const dpsContextHash = container.subarray(97, 129);
        const header = container.subarray(129, X3DH_FIXED_PREFIX_LENGTH);
        if (
            BigInt(deliveryMetadata.handshakeGeneration) !== handshakeGeneration
            || spkId !== context.spkId
            || opkId !== (context.opkId ?? X3DH_OPK_ABSENT)
            || header[0] !== 1
        ) {
            return x3dhMetadataFailure("EC_X3DH_METADATA_MISMATCH");
        }
        const reconstructedDpsContextHash = createHash("sha256")
            .update(buildDpsContext(deliveryMetadata, dpsId))
            .digest();
        temporary.push(reconstructedDpsContextHash);
        if (!reconstructedDpsContextHash.equals(dpsContextHash)) {
            return x3dhMetadataFailure("EC_X3DH_METADATA_MISMATCH");
        }

        const bobIdentityX25519 = ed25519SeedToX25519(context.identitySeed);
        const aliceIdentityX25519 = ed25519PublicToX25519(aliceIdentityPublic);
        temporary.push(bobIdentityX25519, aliceIdentityX25519);
        const dhOutputs = [
            x25519(context.spkPrivate, aliceIdentityX25519),
            x25519(bobIdentityX25519, aliceEphemeralPublic),
            x25519(context.spkPrivate, aliceEphemeralPublic),
        ];
        if (context.opkPrivate !== undefined) {
            dhOutputs.push(x25519(context.opkPrivate, aliceEphemeralPublic));
        }
        temporary.push(...dhOutputs);
        if (dhOutputs.some(isAllZero)) {
            return {
                error: "EC_X3DH_ALL_ZERO_DH",
                aeadInvoked: false,
                ratchetStateMutated: false,
            };
        }
        const x3dhRoot = hkdf(
            Buffer.concat([Buffer.alloc(32, 0xff), ...dhOutputs]),
            Buffer.alloc(32),
            "epo:x3dh-root:v2",
            32,
        );
        const ratchetDh = x25519(context.spkPrivate, header.subarray(1, 33));
        temporary.push(x3dhRoot, ratchetDh);
        if (isAllZero(ratchetDh)) {
            return {
                error: "EC_RATCHET_ALL_ZERO_DH",
                aeadInvoked: false,
                ratchetStateMutated: false,
            };
        }
        const rootOutput = hkdf(ratchetDh, x3dhRoot, "epo:dr-root:v1", 64);
        const receiveChainKey = rootOutput.subarray(32, 64);
        const messageKey = createHmac("sha256", receiveChainKey).update(Buffer.of(1)).digest();
        const messageContextHash = createHash("sha256")
            .update(buildMessageContext(deliveryMetadata, dpsId))
            .digest();
        const aeadMaterial = hkdf(
            messageKey,
            createHash("sha256").update(header).update(messageContextHash).digest(),
            "epo:dr-message-aead:v1",
            44,
        );
        const aad = Buffer.concat([
            Buffer.from("ECCP-DR-AAD-v1", "utf8"),
            Buffer.from("ECCP-X3DH-AD-v2", "utf8"),
            aliceIdentityPublic,
            context.identityPublic,
            dpsContextHash,
            header,
            messageContextHash,
        ]);
        temporary.push(rootOutput, messageKey, messageContextHash, aeadMaterial, aad);
        let plaintext;
        try {
            const decipher = createDecipheriv("aes-256-gcm", aeadMaterial.subarray(0, 32), aeadMaterial.subarray(32, 44));
            decipher.setAAD(aad);
            decipher.setAuthTag(container.subarray(container.length - X3DH_TAG_LENGTH));
            plaintext = Buffer.concat([
                decipher.update(container.subarray(X3DH_FIXED_PREFIX_LENGTH, container.length - X3DH_TAG_LENGTH)),
                decipher.final(),
            ]);
            return {
                accepted: true,
                protocolVersion: 2,
                fixedPrefixLength: X3DH_FIXED_PREFIX_LENGTH,
                ciphertextLength: plaintext.length,
            };
        } catch {
            return x3dhAeadFailure();
        } finally {
            plaintext?.fill(0);
        }
    } catch {
        return x3dhAeadFailure();
    } finally {
        for (const value of temporary) {
            value.fill(0);
        }
        container.fill(0);
    }
}

function bufferToArrayBuffer(value) {
    return value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength);
}

function ratchetOperationForbidden(task) {
    return {
        id: task.id,
        success: false,
        error: "EC_RATCHET_KEYREF_OPERATION_FORBIDDEN",
    };
}

function resolveRatchetState(task) {
    const descriptor = ratchetKeyDescriptors.get(task.keyRef);
    if (
        descriptor === undefined
        || descriptor.permittedTaskType !== task.type
        || descriptor.dpsIdBase64 !== task.dpsId
    ) {
        return null;
    }
    return ratchetStates.get(descriptor.stateId) ?? null;
}

function ratchetMessageContext(input, state) {
    return Buffer.from(input.messageContext ?? `ratchet:${state.dpsIdBase64}`, "utf8");
}

function ratchetHeader(state, counter) {
    return Buffer.concat([
        Buffer.of(1),
        state.ratchetPublic,
        encodeU32(state.previousChainLength),
        encodeU32(counter),
    ]);
}

function deriveRatchetMaterial(chainKey, header, messageContext) {
    const messageKey = createHmac("sha256", chainKey).update(Buffer.of(1)).digest();
    const nextChainKey = createHmac("sha256", chainKey).update(Buffer.of(2)).digest();
    const messageContextHash = createHash("sha256").update(messageContext).digest();
    const material = hkdf(
        messageKey,
        createHash("sha256").update(header).update(messageContextHash).digest(),
        "epo:dr-message-aead:v1",
        44,
    );
    return { messageKey, nextChainKey, messageContextHash, material };
}

function buildRatchetAad(state, header, messageContextHash) {
    return Buffer.concat([
        Buffer.from("ECCP-DR-AAD-v1", "utf8"),
        state.adX3dh,
        header,
        messageContextHash,
    ]);
}

function zeroizeRatchetCandidate(values) {
    for (const value of values) {
        value?.fill(0);
    }
}

function decodeRatchetBytes(value, length, nullable = false) {
    if (nullable && value === null) {
        return null;
    }
    if (typeof value !== "string") {
        throw new Error("invalid ratchet state bytes");
    }
    const bytes = Buffer.from(value, "base64");
    if (bytes.length !== length) {
        throw new Error("invalid ratchet state byte length");
    }
    return bytes;
}

function serializeRatchetState(state) {
    return {
        rootKeyBase64: state.rootKey.toString("base64"),
        sendChainKeyBase64: state.sendChainKey.toString("base64"),
        receiveChainKeyBase64: state.receiveChainKey.toString("base64"),
        ratchetPublicBase64: state.ratchetPublic.toString("base64"),
        ratchetPrivateBase64: state.ratchetPrivate.toString("base64"),
        ratchetRemoteBase64: state.ratchetRemote === null ? null : state.ratchetRemote.toString("base64"),
        adX3dhBase64: state.adX3dh.toString("base64"),
        sendCounter: state.sendCounter,
        receiveCounter: state.receiveCounter,
        previousChainLength: state.previousChainLength,
        skippedKeys: state.skippedKeys.map((entry) => ({
            remoteDhBase64: entry.remoteDhBase64,
            messageNumber: entry.messageNumber,
            messageKeyBase64: entry.messageKeyBase64,
        })),
    };
}

function hydrateRatchetState(input) {
    if (input === null || typeof input !== "object") {
        throw new Error("invalid ratchet state");
    }
    const state = {
        dpsIdBase64: input.dpsIdBase64,
        rootKey: decodeRatchetBytes(input.rootKeyBase64, 32),
        sendChainKey: decodeRatchetBytes(input.sendChainKeyBase64, 32),
        receiveChainKey: decodeRatchetBytes(input.receiveChainKeyBase64, 32),
        ratchetPublic: decodeRatchetBytes(input.ratchetPublicBase64, 32),
        ratchetPrivate: decodeRatchetBytes(input.ratchetPrivateBase64, 32),
        ratchetRemote: decodeRatchetBytes(input.ratchetRemoteBase64, 32, true),
        adX3dh: decodeRatchetBytes(input.adX3dhBase64, 111),
        sendCounter: input.sendCounter,
        receiveCounter: input.receiveCounter,
        previousChainLength: input.previousChainLength,
        skippedKeys: Array.isArray(input.skippedKeys) ? input.skippedKeys.map((entry) => ({ ...entry })) : [],
        poisoned: false,
    };
    for (const field of ["sendCounter", "receiveCounter", "previousChainLength"]) {
        if (!Number.isSafeInteger(state[field]) || state[field] < 0 || state[field] > 0xffffffff) {
            throw new Error("invalid ratchet state counter");
        }
    }
    return state;
}

function provisionRatchetState(input) {
    if (
        input === null
        || typeof input !== "object"
        || typeof input.dpsIdBase64 !== "string"
        || (input.chainCounter !== undefined && (!Number.isSafeInteger(input.chainCounter) || input.chainCounter < 0 || input.chainCounter > 0xffffffff))
    ) {
        return { error: "EC_RATCHET_KEYREF_OPERATION_FORBIDDEN" };
    }
    const dpsId = Buffer.from(input.dpsIdBase64, "base64");
    if (dpsId.length !== 32) {
        return { error: "EC_RATCHET_KEYREF_OPERATION_FORBIDDEN" };
    }
    let state;
    if (input.persistedState !== null && input.persistedState !== undefined) {
        try {
            state = hydrateRatchetState({ ...input.persistedState, dpsIdBase64: input.dpsIdBase64 });
        } catch {
            return { error: "EC_RATCHET_STATE_INVALID" };
        }
    } else {
        const ratchetPair = generateRawKeyPair("x25519");
        const chainKey = randomBytes(32);
        state = {
            dpsIdBase64: input.dpsIdBase64,
            rootKey: randomBytes(32),
            sendChainKey: Buffer.from(chainKey),
            receiveChainKey: Buffer.from(chainKey),
            ratchetPublic: ratchetPair.publicKey,
            ratchetPrivate: ratchetPair.privateKey,
            ratchetRemote: null,
            adX3dh: Buffer.concat([
                Buffer.from("ECCP-X3DH-AD-v2", "utf8"),
                randomBytes(32),
                randomBytes(32),
                randomBytes(32),
            ]),
            sendCounter: input.chainCounter ?? 0,
            receiveCounter: input.chainCounter ?? 0,
            previousChainLength: 0,
            skippedKeys: [],
            poisoned: false,
        };
        chainKey.fill(0);
    }
    const stateId = randomUUID();
    const sendKeyRef = `opaque:${threadId}:ratchet-send:${randomUUID()}`;
    const receiveKeyRef = `opaque:${threadId}:ratchet-receive:${randomUUID()}`;
    ratchetStates.set(stateId, state);
    ratchetKeyDescriptors.set(sendKeyRef, {
        stateId,
        dpsIdBase64: input.dpsIdBase64,
        permittedTaskType: "ratchet_encrypt",
    });
    ratchetKeyDescriptors.set(receiveKeyRef, {
        stateId,
        dpsIdBase64: input.dpsIdBase64,
        permittedTaskType: "ratchet_decrypt",
    });
    return {
        accepted: true,
        keyRefs: [
            {
                kind: "ratchet_send_state",
                keyRef: sendKeyRef,
                scopeId: input.dpsIdBase64,
                permittedTaskType: "ratchet_encrypt",
            },
            {
                kind: "ratchet_receive_state",
                keyRef: receiveKeyRef,
                scopeId: input.dpsIdBase64,
                permittedTaskType: "ratchet_decrypt",
            },
        ],
        stateSnapshot: serializeRatchetState(state),
    };
}

function ratchetSnapshot(input) {
    const descriptor = ratchetKeyDescriptors.get(input?.keyRef);
    const state = descriptor === undefined ? undefined : ratchetStates.get(descriptor.stateId);
    if (state === undefined || descriptor.dpsIdBase64 !== input.dpsIdBase64) {
        return { error: "EC_RATCHET_KEYREF_OPERATION_FORBIDDEN" };
    }
    return {
        accepted: true,
        chainCounter: state.sendCounter,
        receiveCounter: state.receiveCounter,
        poisoned: state.poisoned,
        stateSnapshot: serializeRatchetState(state),
    };
}

function ratchetEncryptTask(task) {
    const state = resolveRatchetState(task);
    if (state === null || state.poisoned) {
        return ratchetOperationForbidden(task);
    }
    const input = decodeJsonPayload(task.payload);
    if (typeof input.plaintextBase64 !== "string") {
        return { id: task.id, success: false, error: "EC_CRYPTO_TASK_INVALID" };
    }
    const plaintext = Buffer.from(input.plaintextBase64, "base64");
    const messageContext = ratchetMessageContext(input, state);
    const header = ratchetHeader(state, state.sendCounter);
    const derived = deriveRatchetMaterial(state.sendChainKey, header, messageContext);
    const aad = buildRatchetAad(state, header, derived.messageContextHash);
    let ciphertext;
    let envelope;
    try {
        const cipher = createCipheriv("aes-256-gcm", derived.material.subarray(0, 32), derived.material.subarray(32, 44));
        cipher.setAAD(aad);
        ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
        envelope = Buffer.concat([header, ciphertext, cipher.getAuthTag()]);
        if (input.failPersistence === true) {
            zeroizeRatchetCandidate([
                plaintext,
                messageContext,
                header,
                derived.messageKey,
                derived.nextChainKey,
                derived.messageContextHash,
                derived.material,
                aad,
                ciphertext,
                envelope,
            ]);
            return { id: task.id, success: false, error: "EC_RATCHET_STATE_PERSISTENCE_FAILED" };
        }
        const output = Buffer.from(envelope);
        state.sendChainKey.fill(0);
        state.sendChainKey = derived.nextChainKey;
        state.sendCounter += 1;
        zeroizeRatchetCandidate([
            plaintext,
            messageContext,
            header,
            derived.messageKey,
            derived.messageContextHash,
            derived.material,
            aad,
            ciphertext,
            envelope,
        ]);
        return { id: task.id, success: true, output: bufferToArrayBuffer(output) };
    } catch {
        zeroizeRatchetCandidate([
            plaintext,
            messageContext,
            header,
            derived.messageKey,
            derived.nextChainKey,
            derived.messageContextHash,
            derived.material,
            aad,
            ciphertext,
            envelope,
        ]);
        return { id: task.id, success: false, error: "EC_RATCHET_STATE_PERSISTENCE_FAILED" };
    }
}

function ratchetDecryptTask(task) {
    const state = resolveRatchetState(task);
    if (state === null || state.poisoned) {
        return ratchetOperationForbidden(task);
    }
    const input = decodeJsonPayload(task.payload);
    if (typeof input.envelopeBase64 !== "string") {
        return { id: task.id, success: false, error: "EC_CRYPTO_TASK_INVALID" };
    }
    const envelope = Buffer.from(input.envelopeBase64, "base64");
    if (envelope.length < 57 || envelope[0] !== 1) {
        envelope.fill(0);
        return { id: task.id, success: false, error: "EC_RATCHET_AEAD_AUTH_FAILED" };
    }
    const messageContext = ratchetMessageContext(input, state);
    const header = envelope.subarray(0, 41);
    const derived = deriveRatchetMaterial(state.receiveChainKey, header, messageContext);
    const aad = buildRatchetAad(state, header, derived.messageContextHash);
    let plaintext;
    try {
        const decipher = createDecipheriv("aes-256-gcm", derived.material.subarray(0, 32), derived.material.subarray(32, 44));
        decipher.setAAD(aad);
        decipher.setAuthTag(envelope.subarray(envelope.length - 16));
        plaintext = Buffer.concat([
            decipher.update(envelope.subarray(41, envelope.length - 16)),
            decipher.final(),
        ]);
        const output = Buffer.from(plaintext);
        state.receiveChainKey.fill(0);
        state.receiveChainKey = derived.nextChainKey;
        state.receiveCounter += 1;
        zeroizeRatchetCandidate([
            messageContext,
            derived.messageKey,
            derived.messageContextHash,
            derived.material,
            aad,
            plaintext,
            envelope,
        ]);
        return { id: task.id, success: true, output: bufferToArrayBuffer(output) };
    } catch {
        zeroizeRatchetCandidate([
            messageContext,
            derived.messageKey,
            derived.nextChainKey,
            derived.messageContextHash,
            derived.material,
            aad,
            plaintext,
            envelope,
        ]);
        return { id: task.id, success: false, error: "EC_RATCHET_AEAD_AUTH_FAILED" };
    }
}

function deriveImplicitReference(task) {
    const input = decodeJsonPayload(task.payload);
    if (task.keyRef !== localKekRef || !activeHkdfDomains.includes(input.domain)) {
        return { id: task.id, success: false, error: "EC_HKDF_DOMAIN_INVALID" };
    }

    const context = Buffer.from(input.conversationId, "utf8");
    const derivedKey = Buffer.from(
        hkdfSync("sha256", localKek, context, Buffer.from(input.domain, "utf8"), 32),
    );
    const keyRef = `opaque:${threadId}:implicit:${randomUUID()}`;
    ownedKeys.set(keyRef, derivedKey);

    return {
        id: task.id,
        success: true,
        keyRefs: [{ kind: "implicit", keyRef, scopeId: input.conversationId }],
    };
}

function integrityCheck(task) {
    const input = decodeJsonPayload(task.payload);
    const actualHash = createHash("sha256").update(Buffer.from(input.bytesBase64, "base64")).digest("hex");
    const output = Uint8Array.of(actualHash === input.expectedHash ? 1 : 0).buffer;
    return { id: task.id, success: true, output };
}

function isValidEporkCredential(credential) {
    if (typeof credential !== "string" || /[\uD800-\uDFFF]/u.test(credential)) {
        return false;
    }
    const normalized = normalizeNfc15_1(credential);
    const length = [...normalized].length;
    return /^[0-9]+$/u.test(normalized) ? length >= 8 : length >= 10;
}

async function unwrapEporkV1(task) {
    const input = decodeJsonPayload(task.payload);
    const fileBytes = Buffer.from(input.fileBytesBase64, "base64");
    if (
        fileBytes.length !== 86
        || fileBytes.subarray(0, 5).toString("ascii") !== "EPORK"
        || fileBytes[5] !== 1
        || !fileBytes.subarray(34, 38).equals(Buffer.alloc(4))
    ) {
        return { id: task.id, success: false, error: "EC_EPORK_V1_FORMAT_INVALID" };
    }
    if (!isValidEporkCredential(input.credential)) {
        return { id: task.id, success: false, error: "EC_EPORK_V1_CREDENTIAL_INVALID" };
    }

    const password = Buffer.from(normalizeNfc15_1(input.credential), "utf8");
    let derivedKey;
    let recoverySeed;
    try {
        derivedKey = await argon2.hash(password, {
            type: argon2.argon2id,
            salt: fileBytes.subarray(6, 22),
            memoryCost: 65_536,
            timeCost: 3,
            parallelism: 4,
            hashLength: 32,
            raw: true,
        });
        const decipher = createDecipheriv("aes-256-gcm", derivedKey, fileBytes.subarray(22, 34));
        decipher.setAAD(fileBytes.subarray(0, 38));
        decipher.setAuthTag(fileBytes.subarray(70, 86));
        recoverySeed = Buffer.concat([
            decipher.update(fileBytes.subarray(38, 70)),
            decipher.final(),
        ]);
        if (recoverySeed.length !== 32) {
            throw new Error("invalid recovery seed length");
        }

        const signingRef = `opaque:${threadId}:recovery-signing:${randomUUID()}`;
        const derivationRef = `opaque:${threadId}:recovery-derivation-root:${randomUUID()}`;
        ownedKeys.set(signingRef, Buffer.from(recoverySeed));
        ownedKeys.set(derivationRef, Buffer.from(recoverySeed));
        return {
            id: task.id,
            success: true,
            keyRefs: [
                { kind: "recovery_signing", keyRef: signingRef },
                { kind: "recovery_derivation_root", keyRef: derivationRef },
            ],
        };
    } catch {
        return { id: task.id, success: false, error: "EC_EPORK_V1_AUTH_FAILED" };
    } finally {
        password.fill(0);
        derivedKey?.fill(0);
        recoverySeed?.fill(0);
    }
}

async function wrapEporkV1(task) {
    const input = decodeJsonPayload(task.payload);
    // §15.5: the credential conversion and grammar rules apply to every v1
    // export and unlock; a grammar violation is rejected before any key
    // lookup, key derivation, or AEAD call.
    if (!isValidEporkCredential(input.credential)) {
        return { id: task.id, success: false, error: "EC_EPORK_V1_CREDENTIAL_INVALID" };
    }
    const seed = typeof input.sourceKeyRef === "string" ? ownedKeys.get(input.sourceKeyRef) : undefined;
    if (
        typeof input.sourceKeyRef !== "string"
        || !input.sourceKeyRef.startsWith(`opaque:${threadId}:recovery-`)
        || seed === undefined
        || seed.length !== 32
    ) {
        return { id: task.id, success: false, error: "EC_EPORK_V1_SOURCE_KEY_UNAVAILABLE" };
    }

    const password = Buffer.from(normalizeNfc15_1(input.credential), "utf8");
    let derivedKey;
    try {
        // §15.5: kdf_salt and gcm_nonce MUST be independently CSPRNG-generated
        // for every export; neither may be reused across exports. No caller
        // input can influence them (the machine-side API forwards only
        // sourceKeyRef and credential).
        const kdfSalt = randomBytes(16);
        const gcmNonce = randomBytes(12);
        derivedKey = await argon2.hash(password, {
            type: argon2.argon2id,
            salt: kdfSalt,
            memoryCost: 65_536,
            timeCost: 3,
            parallelism: 4,
            hashLength: 32,
            raw: true,
        });
        const header = Buffer.concat([
            Buffer.from("EPORK", "ascii"),
            Buffer.from([1]),
            kdfSalt,
            gcmNonce,
            Buffer.alloc(4),
        ]);
        const cipher = createCipheriv("aes-256-gcm", derivedKey, gcmNonce);
        cipher.setAAD(header);
        const ciphertext = Buffer.concat([cipher.update(seed), cipher.final()]);
        const fileBytes = Buffer.concat([header, ciphertext, cipher.getAuthTag()]);
        const output = fileBytes.buffer.slice(
            fileBytes.byteOffset,
            fileBytes.byteOffset + fileBytes.length,
        );
        return { id: task.id, success: true, output };
    } catch {
        return { id: task.id, success: false, error: "EC_EPORK_V1_EXPORT_FAILED" };
    } finally {
        password.fill(0);
        derivedKey?.fill(0);
    }
}

async function processTask(task) {
    const startedAt = performance.now();
    const validation = validateTaskEnvelope(task);
    let result;
    if (!validation.accepted) {
        result = { id: typeof task?.id === "string" ? task.id : "invalid", success: false, error: validation.violation };
    } else if (task.type === "derive_implicit_key") {
        result = deriveImplicitReference(task);
    } else if (task.type === "generate_device_keys") {
        result = mvp3Handlers.generateDeviceKeys(task);
    } else if (task.type === "generate_prekey_bundle") {
        result = mvp3Handlers.generatePrekeyBundle(task);
    } else if (task.type === "x3dh_initiate") {
        result = mvp3Handlers.x3dhInitiate(task);
    } else if (task.type === "x3dh_respond") {
        result = mvp3Handlers.x3dhRespond(task);
    } else if (task.type === "ratchet_encrypt" && mvp3RatchetOperation(task) === "advance_dh_ratchet") {
        result = mvp3Handlers.messageTask(task, "encrypt");
    } else if (task.type === "ratchet_decrypt" && mvp3RatchetOperation(task) === "derive_skipped_message_keys") {
        result = mvp3Handlers.messageTask(task, "decrypt");
    } else if (task.type === "ratchet_encrypt") {
        result = mvp3Handlers.messageTask(task, "encrypt") ?? ratchetEncryptTask(task);
    } else if (task.type === "ratchet_decrypt") {
        result = mvp3Handlers.messageTask(task, "decrypt") ?? ratchetDecryptTask(task);
    } else if (ratchetKeyDescriptors.has(task.keyRef)) {
        result = ratchetOperationForbidden(task);
    } else if (task.type === "integrity_check") {
        result = integrityCheck(task);
    } else if (task.type === "unwrap_epork_v1") {
        result = await unwrapEporkV1(task);
    } else if (task.type === "wrap_epork_v1") {
        result = await wrapEporkV1(task);
    } else {
        result = { id: task.id, success: false, error: "EC_CRYPTO_TASK_UNIMPLEMENTED" };
    }
    result.latencyMs = performance.now() - startedAt;
    if (!validateResultEnvelope(result).accepted) {
        result = { id: task.id, success: false, error: "EC_CRYPTO_RESULT_INVALID" };
    }
    if (task?.payload instanceof ArrayBuffer) {
        new Uint8Array(task.payload).fill(0);
    }
    return result;
}

async function runSharedTransport(sharedTransport) {
    const requestControl = new Int32Array(sharedTransport.requestControl);
    const requestBytes = new Uint8Array(sharedTransport.requestBytes);
    const resultControl = new Int32Array(sharedTransport.resultControl);
    const resultBytes = new Uint8Array(sharedTransport.resultBytes);

    while (true) {
        while (Atomics.load(requestControl, 0) === 0) {
            Atomics.wait(requestControl, 0, 0);
        }
        if (Atomics.load(requestControl, 0) === 2) {
            parentPort.postMessage(zeroizeOwnedKeys());
            parentPort.on("message", () => {});
            return;
        }
        const requestLength = Atomics.load(requestControl, 1);
        const encodedRequest = requestBytes.slice(0, requestLength);
        requestBytes.fill(0, 0, requestLength);
        Atomics.store(requestControl, 0, 0);
        Atomics.notify(requestControl, 0);

        const task = decodeEnvelope(encodedRequest);
        let result;
        try {
            result = await processTask(task);
        } catch {
            result = {
                id: typeof task?.id === "string" ? task.id : "invalid",
                success: false,
                error: "EC_CRYPTO_WORKER_FAILURE",
            };
        }
        const encodedResult = encodeEnvelope(result);
        if (result.output instanceof ArrayBuffer) {
            new Uint8Array(result.output).fill(0);
        }
        if (encodedResult.length > resultBytes.length) {
            throw new Error("shared Worker result exceeds bounded slot");
        }
        while (Atomics.load(resultControl, 0) !== 0) {
            Atomics.wait(resultControl, 0, 1);
        }
        resultBytes.set(encodedResult);
        Atomics.store(resultControl, 1, encodedResult.length);
        Atomics.store(resultControl, 0, 1);
        Atomics.notify(resultControl, 0);
    }
}

if (workerData.sharedTransport === undefined) {
    let taskChain = Promise.resolve();
    parentPort.on("message", (task) => {
        if (task?.control === "health_ping") {
            parentPort.postMessage({ control: "health_pong", requestId: task.requestId, workerThreadId: threadId });
            return;
        }
        if (task?.control === "provision_ratchet_state") {
            taskChain = taskChain.then(() => {
                const outcome = provisionRatchetState(task.input);
                parentPort.postMessage({
                    control: "ratchet_provision_result",
                    requestId: task.requestId,
                    outcome,
                });
            });
            return;
        }
        if (task?.control === "ratchet_snapshot") {
            taskChain = taskChain.then(() => {
                const outcome = ratchetSnapshot(task.input);
                parentPort.postMessage({
                    control: "ratchet_snapshot_result",
                    requestId: task.requestId,
                    outcome,
                });
            });
            return;
        }
        if (task?.control === "provision_x3dh_responder") {
            taskChain = taskChain.then(() => {
                const outcome = provisionX3dhResponder(task.input);
                parentPort.postMessage({
                    control: "x3dh_provision_result",
                    requestId: task.requestId,
                    outcome,
                });
            });
            return;
        }
        if (task?.control === "verify_legacy_x3dh_golden") {
            taskChain = taskChain.then(() => {
                const outcome = verifyLegacyX3dhGoldenVector(task);
                parentPort.postMessage({
                    control: "x3dh_verify_result",
                    requestId: task.requestId,
                    outcome,
                });
            });
            return;
        }
        if (task?.control === "verify_x3dh_initial") {
            taskChain = taskChain.then(() => {
                const outcome = verifyX3dhInitialMessage(task);
                parentPort.postMessage({
                    control: "x3dh_verify_result",
                    requestId: task.requestId,
                    outcome,
                });
            });
            return;
        }
        if (task?.control === "shutdown") {
            taskChain = taskChain.then(() => {
                parentPort.postMessage(zeroizeOwnedKeys());
            });
            return;
        }
        taskChain = taskChain.then(async () => {
            const result = await processTask(task);
            const transfer = result.output instanceof ArrayBuffer ? [result.output] : [];
            parentPort.postMessage(result, transfer);
        }).catch(() => {
            parentPort.postMessage({
                id: typeof task?.id === "string" ? task.id : "invalid",
                success: false,
                error: "EC_CRYPTO_WORKER_FAILURE",
            });
        });
    });
} else {
    parentPort.on("message", (task) => {
        if (task?.control === "health_ping") {
            parentPort.postMessage({ control: "health_pong", requestId: task.requestId, workerThreadId: threadId });
        }
    });
    await runSharedTransport(workerData.sharedTransport);
}
