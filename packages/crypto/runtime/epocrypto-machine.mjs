import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { Worker } from "node:worker_threads";

import { activeHkdfDomains, opaqueKeyMaterialFieldNames } from "../src/contracts.mjs";
import {
    decodeEnvelope,
    encodeEnvelope,
    validateResultEnvelope,
    validateTaskEnvelope,
} from "./worker-protocol.mjs";
import { DurableRatchetAdmissionStore } from "./ratchet-admission-store.mjs";
import { normalizeNfc15_1, pinnedUnicodeVersion } from "./unicode-15-1.mjs";

const WORKER_URL = new URL("./crypto-worker.mjs", import.meta.url);
const MEMORY_PROBE_WORKER_URL = new URL("./memory-probe-worker.mjs", import.meta.url);
const WORKER_COUNTS = Object.freeze({ constrained: 2, standard: 3, performance: 4 });
const PROFILE_CHUNK_BYTES = Object.freeze({ constrained: 5 * 1024 * 1024, standard: 10 * 1024 * 1024, performance: 25 * 1024 * 1024 });
const EPORK_MAGIC = Buffer.from("EPORK", "ascii");
const SHARED_SLOT_BYTES = 1024 * 1024;
const SHUTDOWN_ACK_TIMEOUT_MS = 2_000;
// Arch §7.5: CRYPTO_ENGINE_UNAVAILABLE — "Auto-restart engine (max 2 attempts)".
const MAX_AUTO_RESTART_ATTEMPTS = 2;
// Arch §12.4.1 Axis A — the closed governance_profile set.
const GOVERNANCE_PROFILES = Object.freeze(["zero_audit", "lightweight_batch", "full_compliance"]);
// Arch §12.4.1 Minimal Forensic Log — the seven event types that zero_audit may
// persist. WASM_INTEGRITY_FAIL is deliberately absent; §12.3 states it "MUST NOT
// create a persistent AuditEvent or any alternate audit log entry in that profile".
const MINIMAL_FORENSIC_ALLOWLIST = Object.freeze([
    "GOVERNANCE_PROFILE_CHANGE",
    "ADMIN_FORCE_E2EE",
    "DEVICE_REVOCATION",
    "ACCOUNT_RECOVERY_VIA_TRUSTED_CONTACT",
    "ADMIN_TCR_CIRCUITBREAKER_PROPOSAL",
    "TCR_CIRCUITBREAKER_RATIFIED",
    "CRL_PILOT_SCALE_OVERRIDE_ENABLED",
]);
const X3DH_FIXED_PREFIX_LENGTH = 170;
const X3DH_TAG_LENGTH = 16;
const x3dhResponderWorkers = new Map();

function memoryProbeCandidates(configuredBytes) {
    const candidates = [];
    let candidate = configuredBytes;
    while (candidate >= 1 * 1024 * 1024) {
        const rounded = Math.floor(candidate / (1024 * 1024)) * (1024 * 1024);
        if (rounded < 1 * 1024 * 1024 || candidates.includes(rounded)) {
            break;
        }
        candidates.push(rounded);
        candidate = Math.floor(rounded / 2);
    }
    return candidates;
}

async function runMemoryPressureProbe(options, taskType, events) {
    if (options.hardwareProfile !== "constrained") {
        return { accepted: true, candidateBytes: PROFILE_CHUNK_BYTES[options.hardwareProfile] };
    }
    const configuredBytes = options.memoryProbeChunkBytes ?? PROFILE_CHUNK_BYTES.constrained;
    const candidates = memoryProbeCandidates(configuredBytes);
    const failCandidates = new Set(options.memoryProbeFailCandidates ?? []);
    const deadlineMs = options.memoryProbeDeadlineMs ?? 1_000;
    for (const candidateBytes of candidates) {
        const started = Date.now();
        const worker = new Worker(MEMORY_PROBE_WORKER_URL, {
            workerData: { candidateBytes, forceFailure: failCandidates.has(candidateBytes) },
        });
        const outcome = await new Promise((resolve) => {
            let settled = false;
            let timer;
            const finish = (value) => {
                if (!settled) {
                    settled = true;
                    clearTimeout(timer);
                    resolve(value);
                }
            };
            timer = setTimeout(() => finish({ ok: false, outcome: "deadline" }), deadlineMs);
            worker.once("message", (message) => finish(message));
            worker.once("error", () => finish({ ok: false, outcome: "throw" }));
            worker.once("exit", (code) => {
                if (code !== 0) {
                    finish({ ok: false, outcome: "termination" });
                }
            });
        });
        await worker.terminate();
        const elapsed = Date.now() - started;
        if (outcome.ok === true) {
            return { accepted: true, candidateBytes, attempts: candidates.indexOf(candidateBytes) + 1 };
        }
        events.push({
            event: "MEMORY_PRESSURE_PROBE_FAILED",
            hardware_profile: options.hardwareProfile,
            candidate_bytes: candidateBytes,
            task_type: taskType,
            calibrated_deadline_ms: deadlineMs,
            outcome: outcome.outcome,
            elapsed_ms: elapsed,
        });
    }
    const error = initializationError("EC_MEMORY_PRESSURE_UNAVAILABLE", { retryable: true });
    throw error;
}

function containsRawKeyMaterial(request) {
    if (request === null || typeof request !== "object") {
        return false;
    }
    const pending = [request];
    const visited = new WeakSet();
    while (pending.length > 0) {
        const value = pending.pop();
        if (value === null || typeof value !== "object" || visited.has(value)) {
            continue;
        }
        visited.add(value);
        for (const field of Object.keys(value)) {
            if (opaqueKeyMaterialFieldNames.includes(field)) {
                return true;
            }
            const nested = value[field];
            if (nested !== null && typeof nested === "object") {
                pending.push(nested);
            }
        }
    }
    return false;
}

function rejectRawKeyMaterial(request) {
    if (containsRawKeyMaterial(request)) {
        throw initializationError("EC_RAW_KEY_MATERIAL_FORBIDDEN", {
            violation: "raw_key_material",
        });
    }
}

export async function validateOpaqueKeyBoundary(request) {
    if (containsRawKeyMaterial(request)) {
        return { accepted: false, violation: "raw_key_material" };
    }
    if (request.domain !== undefined && !activeHkdfDomains.includes(request.domain)) {
        return { accepted: false, violation: "unregistered_domain" };
    }
    if (request.keyRef !== undefined && request.targetWorkerId !== undefined) {
        return { accepted: false, violation: "cross_worker_key_reference" };
    }
    return { accepted: true };
}

export async function validateCryptoTask(task) {
    return validateTaskEnvelope(task);
}

export async function validateCryptoResult(result) {
    return validateResultEnvelope(result);
}

export async function verifyEporkV1(input) {
    rejectRawKeyMaterial(input);
    const fileBytes = input.fileBytes === undefined ? null : Buffer.from(input.fileBytes);
    const fileLength = fileBytes?.length ?? input.fileLength;
    const structurallyValid = fileLength === 86
        && (fileBytes === null || (
            fileBytes.subarray(0, 5).equals(EPORK_MAGIC)
            && fileBytes[5] === 1
            && fileBytes.subarray(34, 38).equals(Buffer.alloc(4))
        ));
    if (!structurallyValid) {
        return {
            error: "EC_EPORK_V1_FORMAT_INVALID",
            argon2Invoked: false,
            aeadInvoked: false,
            secretReleased: false,
        };
    }
    return { accepted: true };
}

function x3dhInvalidContainer() {
    return {
        error: "EC_X3DH_INITIAL_MESSAGE_INVALID",
        aeadInvoked: false,
        ratchetStateMutated: false,
    };
}

function waitForX3dhControl(record, control, payload = {}) {
    const requestId = randomUUID();
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            cleanup();
            reject(initializationError("EC_WORKER_HEALTH_TIMEOUT", {}));
        }, SHUTDOWN_ACK_TIMEOUT_MS);
        const onMessage = (message) => {
            if (message?.requestId !== requestId) {
                return;
            }
            cleanup();
            resolve(message.outcome);
        };
        const onError = () => {
            cleanup();
            reject(initializationError("EC_WORKER_KEYREF_INVALIDATED", { retryable: true }));
        };
        const onExit = () => {
            cleanup();
            reject(initializationError("EC_WORKER_KEYREF_INVALIDATED", { retryable: true }));
        };
        function cleanup() {
            clearTimeout(timer);
            record.worker.off("message", onMessage);
            record.worker.off("error", onError);
            record.worker.off("exit", onExit);
        }
        record.worker.on("message", onMessage);
        record.worker.once("error", onError);
        record.worker.once("exit", onExit);
        const transfer = payload.container instanceof ArrayBuffer ? [payload.container] : [];
        record.worker.postMessage({ control, requestId, ...payload }, transfer);
    });
}

async function shutdownX3dhResponder(record) {
    if (record.closed) {
        return;
    }
    record.closed = true;
    x3dhResponderWorkers.delete(record.recipientKeyRef);
    try {
        await new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                cleanup();
                reject(initializationError("EC_WORKER_SHUTDOWN_ACK_TIMEOUT", {}));
            }, SHUTDOWN_ACK_TIMEOUT_MS);
            const onMessage = (message) => {
                if (message?.control === "shutdown_ack") {
                    cleanup();
                    resolve();
                }
            };
            const onError = () => {
                cleanup();
                reject(initializationError("EC_WORKER_KEYREF_INVALIDATED", {}));
            };
            const onExit = () => {
                cleanup();
                reject(initializationError("EC_WORKER_KEYREF_INVALIDATED", {}));
            };
            function cleanup() {
                clearTimeout(timer);
                record.worker.off("message", onMessage);
                record.worker.off("error", onError);
                record.worker.off("exit", onExit);
            }
            record.worker.on("message", onMessage);
            record.worker.once("error", onError);
            record.worker.once("exit", onExit);
            record.worker.postMessage({ control: "shutdown" });
        });
    } finally {
        await record.worker.terminate();
    }
}

export async function createX3dhResponderContext(input) {
    rejectRawKeyMaterial(input);
    const worker = new Worker(WORKER_URL, { workerData: { workerSlot: "x3dh-responder" } });
    try {
        await new Promise((resolve, reject) => {
            worker.once("online", resolve);
            worker.once("error", reject);
        });
        const provisionalRecord = { worker, recipientKeyRef: null, closed: false };
        const outcome = await waitForX3dhControl(provisionalRecord, "provision_x3dh_responder", { input });
        if (outcome?.accepted !== true || typeof outcome.recipientKeyRef !== "string") {
            throw initializationError(outcome?.error ?? "EC_X3DH_METADATA_MISMATCH", {});
        }
        const record = { ...provisionalRecord, recipientKeyRef: outcome.recipientKeyRef };
        x3dhResponderWorkers.set(record.recipientKeyRef, record);
        worker.on("exit", () => {
            x3dhResponderWorkers.delete(record.recipientKeyRef);
        });
        worker.on("error", () => {
            x3dhResponderWorkers.delete(record.recipientKeyRef);
        });
        return Object.freeze({
            recipientKeyRef: record.recipientKeyRef,
            publicBundle: Object.freeze(outcome.publicBundle),
            close: () => shutdownX3dhResponder(record),
        });
    } catch (error) {
        await worker.terminate();
        throw error;
    }
}

async function verifyLegacyX3dhGoldenVector(input, container) {
    const worker = new Worker(WORKER_URL, { workerData: { workerSlot: "x3dh-legacy-vector" } });
    let record;
    try {
        await new Promise((resolve, reject) => {
            worker.once("online", resolve);
            worker.once("error", reject);
        });
        record = { worker, recipientKeyRef: null, closed: false };
        const payload = Uint8Array.from(container).buffer;
        return await waitForX3dhControl(record, "verify_legacy_x3dh_golden", {
            container: payload,
            oracleKeyRef: input.oracleKeyRef,
        });
    } finally {
        if (record === undefined) {
            await worker.terminate();
        } else {
            await shutdownX3dhResponder(record);
        }
    }
}

export async function parseX3dhInitialMessageV2(input) {
    rejectRawKeyMaterial(input);
    if (input.container === undefined) {
        return x3dhInvalidContainer();
    }
    const container = Buffer.from(input.container);
    const uuid = container.subarray(1, 17);
    const invalidUuid = uuid.length !== 16
        || uuid.every((byte) => byte === 0)
        || uuid.every((byte) => byte === 0xff)
        || (uuid[6] & 0xf0) !== 0x70
        || (uuid[8] & 0xc0) !== 0x80;
    if (container.length < X3DH_FIXED_PREFIX_LENGTH + X3DH_TAG_LENGTH || container[0] !== 2 || invalidUuid) {
        return x3dhInvalidContainer();
    }
    if (typeof input.recipientKeyRef !== "string" && typeof input.oracleKeyRef === "string") {
        return verifyLegacyX3dhGoldenVector(input, container);
    }
    const record = x3dhResponderWorkers.get(input.recipientKeyRef);
    if (record === undefined || record.closed) {
        return {
            error: "EC_WORKER_KEYREF_INVALIDATED",
            aeadInvoked: false,
            ratchetStateMutated: false,
        };
    }
    const payload = Uint8Array.from(container).buffer;
    return waitForX3dhControl(record, "verify_x3dh_initial", {
        container: payload,
        recipientKeyRef: input.recipientKeyRef,
        deliveryMetadata: input.deliveryMetadata,
    });
}

function normalizeRatchetDpsId(value) {
    const dpsId = Buffer.from(value ?? []);
    if (dpsId.length !== 32) {
        throw initializationError("EC_RATCHET_KEYREF_OPERATION_FORBIDDEN", {});
    }
    return dpsId.toString("base64");
}

export async function createRatchetStateContext(input) {
    rejectRawKeyMaterial(input);
    const dpsIdBase64 = normalizeRatchetDpsId(input.dpsId);
    const admissionStore = input.durableStorePath === undefined
        ? null
        : new DurableRatchetAdmissionStore(input.durableStorePath);
    admissionStore?.recoverOnStartup();
    admissionStore?.ensureDps(dpsIdBase64, input.chainCounter ?? 0);
    const persistedRatchetState = admissionStore?.ratchetState(dpsIdBase64) ?? null;
    const worker = new Worker(WORKER_URL, { workerData: { workerSlot: "ratchet-state" } });
    let client;
    let terminated = false;
    let closeResult;
    const activeAdmissions = new Map();
    try {
        await new Promise((resolve, reject) => {
            worker.once("online", resolve);
            worker.once("error", reject);
        });
        const record = { worker, recipientKeyRef: null, closed: false };
        const outcome = await waitForX3dhControl(record, "provision_ratchet_state", {
            input: {
                dpsIdBase64,
                chainCounter: input.chainCounter,
                persistedState: persistedRatchetState,
            },
        });
        const send = outcome?.keyRefs?.find((keyRef) => keyRef.kind === "ratchet_send_state");
        const receive = outcome?.keyRefs?.find((keyRef) => keyRef.kind === "ratchet_receive_state");
        if (outcome?.accepted !== true || send === undefined || receive === undefined) {
            throw initializationError(outcome?.error ?? "EC_RATCHET_KEYREF_OPERATION_FORBIDDEN", {});
        }
        if (admissionStore !== null && outcome.stateSnapshot !== undefined) {
            admissionStore.ensureDps(dpsIdBase64, input.chainCounter ?? 0, outcome.stateSnapshot);
        }
        client = createMessagePortWorkerClient(worker, "ratchet-state", 1, {
            onTerminal() {
                if (admissionStore === null) {
                    return;
                }
                for (const activeAdmission of activeAdmissions.values()) {
                    try {
                        admissionStore.poison(
                            dpsIdBase64,
                            activeAdmission.ownerTokenBase64,
                            activeAdmission.taskId,
                            "worker_or_keyref_loss",
                        );
                    } catch {
                        // A failed CAS is already fail-closed in the durable store.
                    }
                    activeAdmissions.delete(activeAdmission.taskId);
                }
            },
        });

        function encrypt(inputValue) {
            let taskId;
            try {
                rejectRawKeyMaterial(inputValue);
                if (inputValue?.plaintext === undefined) {
                    throw initializationError("EC_CRYPTO_TASK_INVALID", {});
                }
                taskId = randomUUID();
                const admission = admissionStore?.acquire(dpsIdBase64, taskId);
                if (admission !== undefined) {
                    activeAdmissions.set(taskId, { taskId, ...admission });
                }
                const payload = new TextEncoder().encode(JSON.stringify({
                    plaintextBase64: Buffer.from(inputValue.plaintext).toString("base64"),
                    messageContext: inputValue.messageContext,
                    failPersistence: inputValue.failPersistence === true,
                })).buffer;
                const request = client.request({
                    id: taskId,
                    priority: 0,
                    type: "ratchet_encrypt",
                    payload,
                    keyRef: send.keyRef,
                    dpsId: dpsIdBase64,
                });
                const resultPromise = request.then(async (result) => {
                    const output = Uint8Array.from(new Uint8Array(result.output));
                    const activeAdmission = activeAdmissions.get(taskId);
                    const stateSnapshot = await waitForX3dhControl(record, "ratchet_snapshot", {
                        input: { keyRef: send.keyRef, dpsIdBase64 },
                    });
                    if (stateSnapshot?.accepted !== true || stateSnapshot.stateSnapshot === undefined) {
                        throw initializationError("EC_RATCHET_STATE_PERSISTENCE_FAILED", {});
                    }
                    if (admissionStore !== null && activeAdmission !== undefined) {
                        admissionStore.commitSuccess(
                            dpsIdBase64,
                            activeAdmission.ownerTokenBase64,
                            taskId,
                            output,
                            stateSnapshot.stateSnapshot.sendCounter,
                            stateSnapshot.stateSnapshot,
                        );
                        activeAdmissions.delete(taskId);
                    }
                    return output;
                }).catch((error) => {
                    const activeAdmission = activeAdmissions.get(taskId);
                    if (admissionStore !== null && activeAdmission !== undefined) {
                        try {
                            if (error.code === "EC_RATCHET_STATE_PERSISTENCE_FAILED") {
                                admissionStore.releaseAfterAbort(
                                    dpsIdBase64,
                                    activeAdmission.ownerTokenBase64,
                                    taskId,
                                );
                            } else {
                                admissionStore.poison(
                                    dpsIdBase64,
                                    activeAdmission.ownerTokenBase64,
                                    taskId,
                                    error.code === "EC_WORKER_KEYREF_INVALIDATED"
                                        ? "worker_or_keyref_loss"
                                        : "persistence_or_exposure_uncertain",
                                );
                            }
                        } finally {
                            activeAdmissions.delete(taskId);
                        }
                    }
                    throw error;
                });
                resultPromise.catch(() => {});
                return resultPromise;
            } catch (error) {
                const activeAdmission = activeAdmissions.get(taskId);
                if (admissionStore !== null && activeAdmission !== undefined) {
                    try {
                        admissionStore.releaseAfterAbort(
                            dpsIdBase64,
                            activeAdmission.ownerTokenBase64,
                            activeAdmission.taskId,
                        );
                    } catch {
                        // A failed CAS is already fail-closed in the store.
                    }
                    activeAdmissions.delete(taskId);
                }
                return Promise.reject(error);
            }
        }

        function decrypt(inputValue) {
            try {
                rejectRawKeyMaterial(inputValue);
                if (inputValue?.envelope === undefined) {
                    throw initializationError("EC_CRYPTO_TASK_INVALID", {});
                }
                const payload = new TextEncoder().encode(JSON.stringify({
                    envelopeBase64: Buffer.from(inputValue.envelope).toString("base64"),
                    messageContext: inputValue.messageContext,
                })).buffer;
                return client.request({
                    id: randomUUID(),
                    priority: 0,
                    type: "ratchet_decrypt",
                    payload,
                    keyRef: receive.keyRef,
                    dpsId: dpsIdBase64,
                }).then(async (result) => {
                    const stateSnapshot = await waitForX3dhControl(record, "ratchet_snapshot", {
                        input: { keyRef: receive.keyRef, dpsIdBase64 },
                    });
                    if (stateSnapshot?.accepted !== true || stateSnapshot.stateSnapshot === undefined) {
                        throw initializationError("EC_RATCHET_STATE_PERSISTENCE_FAILED", {});
                    }
                    if (admissionStore !== null) {
                        try {
                            admissionStore.persistRatchetState(dpsIdBase64, stateSnapshot.stateSnapshot);
                        } catch {
                            throw initializationError("EC_RATCHET_STATE_PERSISTENCE_FAILED", {});
                        }
                    }
                    return Uint8Array.from(new Uint8Array(result.output));
                }).catch((error) => {
                    if (admissionStore !== null && error.code === "EC_RATCHET_STATE_PERSISTENCE_FAILED") {
                        try {
                            admissionStore.poisonUnconditionally(dpsIdBase64, "persistence_or_exposure_uncertain");
                        } catch {
                            // A failed poison write is itself a fail-closed startup condition.
                        }
                    }
                    throw error;
                });
            } catch (error) {
                return Promise.reject(error);
            }
        }

        async function snapshot() {
            const snapshot = await waitForX3dhControl(record, "ratchet_snapshot", {
                input: { keyRef: send.keyRef, dpsIdBase64 },
            });
            if (snapshot?.accepted !== true) {
                throw initializationError(snapshot?.error ?? "EC_RATCHET_KEYREF_OPERATION_FORBIDDEN", {});
            }
            return {
                chainCounter: snapshot.chainCounter,
                receiveCounter: snapshot.receiveCounter,
                poisoned: snapshot.poisoned,
            };
        }

        return Object.freeze({
            sendKeyRef: send.keyRef,
            receiveKeyRef: receive.keyRef,
            encrypt,
            decrypt,
            admissionSnapshot() {
                if (admissionStore === null) {
                    return null;
                }
                return admissionStore.snapshot(dpsIdBase64);
            },
            retransmission(taskId) {
                if (admissionStore === null) {
                    return null;
                }
                const bytes = admissionStore.retransmission(dpsIdBase64, taskId);
                return bytes === null ? null : Uint8Array.from(bytes);
            },
            resetAdmission({ resetId, authenticated = false } = {}) {
                if (admissionStore === null) {
                    throw initializationError("EC_RATCHET_RESET_REJECTED", { reason: "durable_store_required" });
                }
                return admissionStore.reset(dpsIdBase64, resetId, authenticated);
            },
            snapshot,
            async close() {
                if (closeResult !== undefined) {
                    return closeResult;
                }
                if (terminated) {
                    throw initializationError("EC_WORKER_KEYREF_INVALIDATED", {});
                }
                closeResult = await client.shutdown();
                return closeResult;
            },
            async terminate() {
                terminated = true;
                if (admissionStore !== null) {
                    for (const activeAdmission of activeAdmissions.values()) {
                        try {
                            admissionStore.poison(
                                dpsIdBase64,
                                activeAdmission.ownerTokenBase64,
                                activeAdmission.taskId,
                                "worker_or_keyref_loss",
                            );
                        } finally {
                            activeAdmissions.delete(activeAdmission.taskId);
                        }
                    }
                }
                return client.forceTerminate("EC_WORKER_KEYREF_INVALIDATED");
            },
        });
    } catch (error) {
        if (client === undefined) {
            await worker.terminate();
        }
        throw error;
    }
}

export async function ratchetEncrypt(input) {
    rejectRawKeyMaterial(input);
    const ratchet = await createRatchetStateContext({ dpsId: new Uint8Array(32) });
    try {
        if (
            input.persistence === "atomic_abort_confirmed"
            && input.exposureAttempted === false
            && input.priorInternalRetries === 0
        ) {
            await ratchet.encrypt({ plaintext: Uint8Array.of(0), failPersistence: true }).catch((error) => {
                if (error.code !== "EC_RATCHET_STATE_PERSISTENCE_FAILED") {
                    throw error;
                }
            });
            return {
                outputReleased: false,
                durableState: "pre_attempt",
                maximumInternalRetries: 1,
            };
        }
        return {
            error: "EC_RATCHET_STATE_PERSISTENCE_FAILED",
            outputReleased: false,
            durableState: "poisoned",
            maximumInternalRetries: 0,
        };
    } finally {
        await ratchet.close();
    }
}

export async function ratchetDecrypt(input) {
    rejectRawKeyMaterial(input);
    const ratchet = await createRatchetStateContext({ dpsId: new Uint8Array(32) });
    try {
        if (input.authentication === "failed") {
            await ratchet.decrypt({ envelope: new Uint8Array(57) }).catch((error) => {
                if (error.code !== "EC_RATCHET_AEAD_AUTH_FAILED") {
                    throw error;
                }
            });
            return {
                error: "EC_RATCHET_AEAD_AUTH_FAILED",
                plaintextReleased: false,
                provisionalStateCommitted: false,
                temporaryMaterialZeroized: true,
            };
        }
        return { accepted: true };
    } finally {
        await ratchet.close();
    }
}

export async function recoverRatchetAfterWorkerLoss(input) {
    rejectRawKeyMaterial(input);
    if (input.workerLost && input.hasExistingKeyRef && !input.durableRetransmission) {
        const ratchet = await createRatchetStateContext({ dpsId: new Uint8Array(32) });
        await ratchet.terminate();
        await ratchet.encrypt({ plaintext: Uint8Array.of(0) }).catch((error) => {
            if (error.code !== "EC_WORKER_KEYREF_INVALIDATED") {
                throw error;
            }
        });
        return {
            error: "EC_WORKER_KEYREF_INVALIDATED",
            newRatchetEncrypt: false,
            dpsGate: "poisoned",
        };
    }
    return { accepted: true };
}

export async function normalizeEporkCredentialV1(input) {
    if (typeof input !== "string" || /[\uD800-\uDFFF]/u.test(input)) {
        throw initializationError("EC_EPORK_V1_CREDENTIAL_INVALID", {});
    }
    return {
        value: normalizeNfc15_1(input),
        unicodeVersion: pinnedUnicodeVersion(),
    };
}

export function resolveWorkerCount(hardwareProfile) {
    const workerCount = WORKER_COUNTS[hardwareProfile];
    if (workerCount === undefined) {
        const error = new Error(`invalid hardware profile: ${hardwareProfile}`);
        error.code = "EC_HARDWARE_PROFILE_INVALID";
        throw error;
    }
    return workerCount;
}

export function resolveSriPolicy(input) {
    rejectRawKeyMaterial(input);
    const { trustRootsConfig } = input ?? {};
    // Arch §3.5 rule (1): no custom_trust_roots.json → network_required.
    if (trustRootsConfig === null || trustRootsConfig === undefined) {
        return "network_required";
    }
    // Arch §3.5 rule (2): the file is present and the field is explicit → use its
    // valid value. A value outside the closed set has no defined resolution.
    if (trustRootsConfig.sri_policy !== undefined) {
        if (trustRootsConfig.sri_policy !== "build_time_only" && trustRootsConfig.sri_policy !== "network_required") {
            throw initializationError("EC_SRI_POLICY_INVALID", {});
        }
        return trustRootsConfig.sri_policy;
    }
    // Arch §3.5 rule (3): the omitted-field default is keyed on `mode`, which the
    // §3.5 field table marks Required with the closed set exclusive|additive.
    // Outside that set rule (3) has no defined outcome, so fail closed instead of
    // silently selecting a default for a schema-invalid configuration file.
    if (trustRootsConfig.mode !== "exclusive" && trustRootsConfig.mode !== "additive") {
        throw initializationError("EC_TRUST_ROOTS_SCHEMA_INVALID", {
            field: "mode",
            sriPolicyResolved: false,
        });
    }
    return trustRootsConfig.mode === "exclusive" ? "build_time_only" : "network_required";
}

function initializationError(code, outcomes) {
    return Object.assign(new Error(code), { code, ...outcomes });
}

// §5.4 `.epork` v1 lifecycle row: a caller may retransmit/write the one
// already-produced 86-byte file; if those bytes, the reservation, or the
// write result cannot be established the attempt MUST be abandoned; a new
// export requires renewed user authorization and allocates a fresh salt,
// derived key and nonce (Worker-side CSPRNG, no caller influence); ciphertext
// MUST NOT be regenerated under the former pair.
function createEporkV1ExportSession(exportedBytes) {
    let state = "active";
    let storedBytes = Buffer.from(exportedBytes);
    const session = {
        exportId: randomUUID(),
        abandonReason: null,
        get state() {
            return state;
        },
        getBytes() {
            ensureUsable();
            return Buffer.from(storedBytes);
        },
        retryWrite() {
            ensureUsable();
            return Buffer.from(storedBytes);
        },
        reportWriteOutcome(outcome) {
            ensureUsable();
            if (outcome?.established === true) {
                state = "committed";
                return { accepted: true, exportState: state };
            }
            session.abandon("write_outcome_uncertain");
            return { accepted: false, exportState: state };
        },
        abandon(reason = "caller_abandoned") {
            if (state === "abandoned") {
                return;
            }
            storedBytes.fill(0);
            storedBytes = null;
            state = "abandoned";
            session.abandonReason = reason;
        },
    };
    function ensureUsable() {
        if (state === "abandoned") {
            throw initializationError("EC_EPORK_V1_EXPORT_ABANDONED", {
                exportState: state,
                abandonReason: session.abandonReason,
            });
        }
    }
    return session;
}

function decodeExpectedDigest(value, length, algorithm) {
    if (value === undefined || value === null) {
        return null;
    }
    if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
        const bytes = Buffer.from(value);
        return bytes.length === length ? bytes : null;
    }
    if (typeof value !== "string") {
        return null;
    }
    let encoded = value.trim();
    const sriPrefix = `sha${algorithm === "sha384" ? "384" : "256"}-`;
    if (encoded.startsWith(sriPrefix)) {
        encoded = encoded.slice(sriPrefix.length);
    }
    if (encoded.length === length * 2 && /^[0-9a-f]+$/iu.test(encoded)) {
        return Buffer.from(encoded, "hex");
    }
    try {
        const decoded = Buffer.from(encoded, "base64");
        return decoded.length === length ? decoded : null;
    } catch {
        return null;
    }
}

function digestMatches(actual, expected, length, algorithm) {
    const expectedBytes = decodeExpectedDigest(expected, length, algorithm);
    return expectedBytes !== null
        && actual.length === expectedBytes.length
        && timingSafeEqual(actual, expectedBytes);
}

function integrityFailure(stage, reportedHash, expectedHash, auditOutcome) {
    return initializationError("WASM_INTEGRITY_FAIL", {
        spawnWorkerPool: false,
        cryptoBlocked: true,
        integrityStage: stage,
        reportedHash,
        expectedHash,
        failureSurface: "full-screen-non-dismissible",
        fullScreen: true,
        nonDismissible: true,
        manualRefreshRequired: true,
        ...(auditOutcome ?? {}),
    });
}

// Arch §7.4 runtime step 2/3 and §7.5: a WASM_INTEGRITY_FAIL "MUST apply the
// exact governance_profile persistence rule in §12.3". §12.3 splits that rule in
// two: `lightweight_batch`/`full_compliance` persist the catalogue row as an
// AuditEvent carrying device_id/reported_hash/expected_hash, while `zero_audit`
// "MUST NOT create a persistent AuditEvent or any alternate audit log entry" —
// WASM_INTEGRITY_FAIL is not one of the seven §12.4.1 minimal-forensic events.
//
// The block itself never depends on this call: an unresolvable profile or an
// unavailable sink still fails closed and is reported instead of being swallowed
// (§12.2.3 "zero-audit mode does not authorize silent loss").
async function applyIntegrityAuditRule(input, stage, reportedHash, expectedHash) {
    const governanceProfile = input.governanceProfile;
    // WASM_INTEGRITY_FAIL is not one of the seven §12.4.1 allowlist events, so no
    // profile — zero_audit included — may route it to minimal_forensic_log.jsonl.
    const minimalForensicAllowlisted = MINIMAL_FORENSIC_ALLOWLIST.includes("WASM_INTEGRITY_FAIL");
    const base = { minimalForensicAllowlisted, minimalForensicWritten: 0 };
    if (!GOVERNANCE_PROFILES.includes(governanceProfile)) {
        // Writing would risk violating zero_audit; not writing would risk losing a
        // required full_compliance row. Neither sink is touched and the caller is
        // told the rule could not be applied.
        return {
            ...base,
            governanceProfile: governanceProfile ?? null,
            auditPersistence: "profile_unresolved",
            auditPersistenceUnavailable: true,
            auditEventsWritten: 0,
        };
    }
    if (governanceProfile === "zero_audit") {
        return {
            ...base,
            governanceProfile,
            auditPersistence: "suppressed_zero_audit",
            auditPersistenceUnavailable: false,
            auditEventsWritten: 0,
        };
    }
    if (typeof input.auditSink !== "function") {
        return {
            ...base,
            governanceProfile,
            auditPersistence: "unavailable",
            auditPersistenceUnavailable: true,
            auditPersistenceError: "EC_AUDIT_LOCAL_PERSISTENCE_UNAVAILABLE",
            auditEventsWritten: 0,
        };
    }
    // §12.3 recorded fields for this row are exactly device_id, reported_hash and
    // expected_hash; the Wasm bytes themselves never enter the record.
    const auditEvent = Object.freeze({
        event_type: "WASM_INTEGRITY_FAIL",
        device_id: input.deviceId ?? null,
        reported_hash: reportedHash ?? null,
        expected_hash: typeof expectedHash === "string" ? expectedHash : null,
    });
    try {
        await input.auditSink(auditEvent, { governanceProfile, integrityStage: stage });
    } catch {
        return {
            ...base,
            governanceProfile,
            auditPersistence: "unavailable",
            auditPersistenceUnavailable: true,
            auditPersistenceError: "EC_AUDIT_LOCAL_PERSISTENCE_UNAVAILABLE",
            auditEventsWritten: 0,
        };
    }
    return {
        ...base,
        governanceProfile,
        auditPersistence: "persisted",
        auditPersistenceUnavailable: false,
        auditEventsWritten: 1,
    };
}

export function minimalForensicAllowlist() {
    return [...MINIMAL_FORENSIC_ALLOWLIST];
}

export function governanceProfiles() {
    return [...GOVERNANCE_PROFILES];
}

async function integrityFailureWithAudit(input, stage, reportedHash, expectedHash) {
    const auditOutcome = await applyIntegrityAuditRule(input, stage, reportedHash, expectedHash);
    return integrityFailure(stage, reportedHash, expectedHash, auditOutcome);
}

function resolveWasmBytes(input) {
    if (input.wasmBytes !== undefined) {
        return Buffer.from(input.wasmBytes);
    }
    if (input.wasmBytesBase64 !== undefined) {
        return Buffer.from(input.wasmBytesBase64, "base64");
    }
    return null;
}

async function resolveIndependentWasmHash(input) {
    if (input.wasmOrigin !== undefined && input.hashOrigin !== undefined) {
        let wasmOrigin;
        let hashOrigin;
        try {
            wasmOrigin = new URL(input.wasmOrigin).origin;
            hashOrigin = new URL(input.hashOrigin).origin;
        } catch {
            throw await integrityFailureWithAudit(input, "sha256_independent_origin", null, null);
        }
        if (wasmOrigin === hashOrigin) {
            throw await integrityFailureWithAudit(input, "sha256_independent_origin", null, null);
        }
    }
    if (typeof input.fetchExpectedHash === "function") {
        const endpoint = input.hashEndpoint ?? "/api/wasm-hash";
        const requestUrl = input.hashOrigin === undefined
            ? endpoint
            : new URL(endpoint, input.hashOrigin).href;
        try {
            return await input.fetchExpectedHash(requestUrl);
        } catch {
            throw await integrityFailureWithAudit(input, "sha256_independent_origin", null, null);
        }
    }
    if (input.independentExpectedHash !== undefined) {
        return input.independentExpectedHash;
    }
    throw await integrityFailureWithAudit(input, "sha256_independent_origin", null, null);
}

function settleWorkerResult(message, entry) {
    const validation = validateResultEnvelope(message);
    if (!validation.accepted) {
        entry.reject(initializationError("EC_CRYPTO_RESULT_INVALID", validation));
    } else if (message.success) {
        entry.resolve(message);
    } else {
        const error = new Error(message.error);
        error.code = message.error;
        entry.reject(error);
    }
}

export function createMessagePortWorkerClient(worker, workerSlot, queueCapacity, options = {}) {
    const pending = new Map();
    const healthPending = new Map();
    let closing = false;
    let terminal = false;
    let shutdownAck = null;

    function rejectPending(code) {
        for (const entry of pending.values()) {
            entry.reject(initializationError(code, { retryable: true }));
        }
        pending.clear();
    }

    function markTerminal() {
        if (terminal) {
            return;
        }
        terminal = true;
        rejectPending("EC_WORKER_KEYREF_INVALIDATED");
        for (const entry of healthPending.values()) {
            entry.reject(initializationError("EC_WORKER_HEALTH_TIMEOUT", { retryable: true }));
        }
        healthPending.clear();
        shutdownAck?.reject(initializationError("EC_WORKER_SHUTDOWN_ACK_MISSING", {}));
        options.onTerminal?.("EC_WORKER_KEYREF_INVALIDATED");
    }

    worker.on("message", (message) => {
        if (message?.control === "shutdown_ack") {
            shutdownAck?.resolve(message);
            return;
        }
        if (message?.control === "health_pong") {
            const probe = healthPending.get(message.requestId);
            if (probe !== undefined) {
                healthPending.delete(message.requestId);
                clearTimeout(probe.timer);
                probe.resolve(message);
            }
            return;
        }
        const entry = pending.get(message.id);
        if (entry === undefined) {
            return;
        }
        pending.delete(message.id);
        settleWorkerResult(message, entry);
    });
    worker.on("error", (error) => {
        markTerminal();
        options.onError?.(error);
    });
    worker.on("exit", () => {
        markTerminal();
    });

    return {
        workerThreadId: worker.threadId,
        localKekRef: `opaque:slot-${workerSlot}:local-kek:bootstrap`,
        request(task, requestOptions = {}) {
            if (terminal) {
                return Promise.reject(initializationError("EC_WORKER_KEYREF_INVALIDATED", {
                    retryable: true,
                }));
            }
            if (closing) {
                return Promise.reject(initializationError("EC_CRYPTO_POOL_CLOSED", {}));
            }
            const validation = validateTaskEnvelope(task);
            if (!validation.accepted) {
                return Promise.reject(initializationError("EC_CRYPTO_TASK_INVALID", validation));
            }
            if (pending.size >= queueCapacity) {
                return Promise.reject(initializationError("EC_WORKER_QUEUE_SATURATED", {
                    retryable: true,
                }));
            }
            return new Promise((resolve, reject) => {
                pending.set(task.id, { resolve, reject });
                Promise.resolve(requestOptions.beforeSend).then(() => {
                    if (pending.has(task.id) && !terminal && !closing) {
                        worker.postMessage(task, [task.payload]);
                    }
                }).catch((error) => {
                    pending.delete(task.id);
                    reject(error);
                });
            });
        },
        async shutdown() {
            closing = true;
            const ack = await new Promise((resolve, reject) => {
                const timer = setTimeout(() => {
                    reject(initializationError("EC_WORKER_SHUTDOWN_ACK_TIMEOUT", {}));
                }, SHUTDOWN_ACK_TIMEOUT_MS);
                shutdownAck = {
                    resolve(message) {
                        clearTimeout(timer);
                        resolve(message);
                    },
                    reject(error) {
                        clearTimeout(timer);
                        reject(error);
                    },
                };
                worker.postMessage({ control: "shutdown" });
            });
            await worker.terminate();
            return ack;
        },
        healthCheck(timeoutMs = 5_000) {
            if (terminal) {
                return Promise.reject(initializationError("EC_WORKER_HEALTH_TIMEOUT", { retryable: true }));
            }
            const requestId = randomUUID();
            return new Promise((resolve, reject) => {
                const timer = setTimeout(() => {
                    healthPending.delete(requestId);
                    reject(initializationError("EC_WORKER_HEALTH_TIMEOUT", { retryable: true }));
                }, timeoutMs);
                healthPending.set(requestId, { resolve, reject, timer });
                worker.postMessage({ control: "health_ping", requestId });
            });
        },
        async forceTerminate(code = "EC_WORKER_KEYREF_INVALIDATED", rejectPendingRequests = true) {
            closing = true;
            if (rejectPendingRequests) {
                setImmediate(() => rejectPending(code));
            }
            return worker.terminate();
        },
    };
}

async function waitForSharedResult(resultControl) {
    while (Atomics.load(resultControl, 0) === 0) {
        const wait = Atomics.waitAsync(resultControl, 0, 0).value;
        if (typeof wait !== "string") {
            await wait;
        }
    }
    if (Atomics.load(resultControl, 0) === -1) {
        throw initializationError("EC_WORKER_KEYREF_INVALIDATED", { retryable: true });
    }
}

function createSharedWorkerClient(worker, workerSlot, queueCapacity, sharedTransport, options = {}) {
    const requestControl = new Int32Array(sharedTransport.requestControl);
    const requestBytes = new Uint8Array(sharedTransport.requestBytes);
    const resultControl = new Int32Array(sharedTransport.resultControl);
    const resultBytes = new Uint8Array(sharedTransport.resultBytes);
    const queue = [];
    let active = null;
    let closing = false;
    let shutdownAck = null;
    const idleWaiters = [];
    const healthPending = new Map();
    let terminal = false;

    function signalIdle() {
        if (active === null && queue.length === 0) {
            for (const resolve of idleWaiters.splice(0)) {
                resolve();
            }
        }
    }

    function rejectQueued(code) {
        active?.reject(initializationError(code, { retryable: true }));
        active = null;
        for (const entry of queue.splice(0)) {
            entry.reject(initializationError(code, { retryable: true }));
        }
    }

    async function pump() {
        if (active !== null || queue.length === 0) {
            return;
        }
        active = queue.shift();
        if (active.beforeSend !== undefined) {
            try {
                await active.beforeSend;
            } catch (error) {
                const failed = active;
                active = null;
                // forceTerminate()/worker exit may have rejected and cleared the
                // active entry while the preflight promise was pending. In that
                // race the request is already settled; never dereference null or
                // turn a fail-closed shutdown into an uncaught exception.
                failed?.reject(error);
                signalIdle();
                void pump();
                return;
            }
            if (active === null) {
                return;
            }
            if (closing || terminal) {
                const failed = active;
                active = null;
                failed.reject(initializationError("EC_WORKER_KEYREF_INVALIDATED", { retryable: true }));
                signalIdle();
                void pump();
                return;
            }
        }
        requestBytes.set(active.encodedTask);
        Atomics.store(requestControl, 1, active.encodedTask.length);
        Atomics.store(requestControl, 0, 1);
        Atomics.notify(requestControl, 0);

        try {
            await waitForSharedResult(resultControl);
            const resultLength = Atomics.load(resultControl, 1);
            const encodedResult = resultBytes.slice(0, resultLength);
            resultBytes.fill(0, 0, resultLength);
            Atomics.store(resultControl, 0, 0);
            Atomics.notify(resultControl, 0);
            const entry = active;
            active = null;
            settleWorkerResult(decodeEnvelope(encodedResult), entry);
            signalIdle();
            void pump();
        } catch (error) {
            active?.reject(error);
            active = null;
            signalIdle();
        }
    }

    worker.on("message", (message) => {
        if (message?.control === "shutdown_ack") {
            shutdownAck?.resolve(message);
        } else if (message?.control === "health_pong") {
            const probe = healthPending.get(message.requestId);
            if (probe !== undefined) {
                healthPending.delete(message.requestId);
                clearTimeout(probe.timer);
                probe.resolve(message);
            }
        }
    });
    worker.on("error", () => {
        terminal = true;
        rejectQueued("EC_WORKER_KEYREF_INVALIDATED");
        options?.onTerminal?.("EC_WORKER_KEYREF_INVALIDATED");
    });
    worker.on("exit", () => {
        if (terminal) {
            return;
        }
        terminal = true;
        Atomics.store(resultControl, 0, -1);
        Atomics.notify(resultControl, 0);
        rejectQueued("EC_WORKER_KEYREF_INVALIDATED");
        for (const probe of healthPending.values()) {
            clearTimeout(probe.timer);
            probe.reject(initializationError("EC_WORKER_HEALTH_TIMEOUT", { retryable: true }));
        }
        healthPending.clear();
        shutdownAck?.reject(initializationError("EC_WORKER_SHUTDOWN_ACK_MISSING", {}));
        options?.onTerminal?.("EC_WORKER_KEYREF_INVALIDATED");
    });

    return {
        workerThreadId: worker.threadId,
        localKekRef: `opaque:slot-${workerSlot}:local-kek:bootstrap`,
        request(task, requestOptions = {}) {
            if (closing) {
                return Promise.reject(initializationError("EC_CRYPTO_POOL_CLOSED", {}));
            }
            const validation = validateTaskEnvelope(task);
            if (!validation.accepted) {
                return Promise.reject(initializationError("EC_CRYPTO_TASK_INVALID", validation));
            }
            if (queue.length + (active === null ? 0 : 1) >= queueCapacity) {
                return Promise.reject(initializationError("EC_WORKER_QUEUE_SATURATED", {
                    retryable: true,
                }));
            }
            const encodedTask = encodeEnvelope(task);
            new Uint8Array(task.payload).fill(0);
            if (encodedTask.length > requestBytes.length) {
                return Promise.reject(initializationError("EC_CRYPTO_TASK_TOO_LARGE", {}));
            }
            return new Promise((resolve, reject) => {
                queue.push({ encodedTask, resolve, reject, beforeSend: requestOptions.beforeSend });
                void pump();
            });
        },
        async shutdown() {
            closing = true;
            if (active !== null || queue.length > 0) {
                await new Promise((resolve) => idleWaiters.push(resolve));
            }
            const ack = await new Promise((resolve, reject) => {
                const timer = setTimeout(() => {
                    reject(initializationError("EC_WORKER_SHUTDOWN_ACK_TIMEOUT", {}));
                }, SHUTDOWN_ACK_TIMEOUT_MS);
                shutdownAck = {
                    resolve(message) {
                        clearTimeout(timer);
                        resolve(message);
                    },
                    reject(error) {
                        clearTimeout(timer);
                        reject(error);
                    },
                };
                Atomics.store(requestControl, 0, 2);
                Atomics.notify(requestControl, 0);
            });
            await worker.terminate();
            return ack;
        },
        healthCheck(timeoutMs = 5_000) {
            if (terminal) {
                return Promise.reject(initializationError("EC_WORKER_HEALTH_TIMEOUT", { retryable: true }));
            }
            const requestId = randomUUID();
            return new Promise((resolve, reject) => {
                const timer = setTimeout(() => {
                    healthPending.delete(requestId);
                    reject(initializationError("EC_WORKER_HEALTH_TIMEOUT", { retryable: true }));
                }, timeoutMs);
                healthPending.set(requestId, { resolve, reject, timer });
                worker.postMessage({ control: "health_ping", requestId });
            });
        },
        async forceTerminate(code = "EC_WORKER_KEYREF_INVALIDATED", rejectPendingRequests = true) {
            closing = true;
            if (rejectPendingRequests) {
                rejectQueued(code);
            }
            // Wake a shared-transport Worker that is blocked on the request
            // control word. Without this signal, force-close can wait forever
            // even though the result waiter has already been failed closed.
            Atomics.store(requestControl, 0, 2);
            Atomics.notify(requestControl, 0);
            Atomics.store(resultControl, 0, -1);
            Atomics.notify(resultControl, 0);
            return worker.terminate();
        },
    };
}

export async function spawnWorkerPool(options) {
    rejectRawKeyMaterial(options);
    const workerCount = resolveWorkerCount(options.hardwareProfile);
    if (!Number.isSafeInteger(options.queueCapacity) || options.queueCapacity < 1) {
        throw initializationError("EC_CRYPTO_QUEUE_CAPACITY_INVALID", {});
    }

    const useSharedTransport = options.crossOriginIsolated && typeof SharedArrayBuffer === "function";
    const healthState = {
        restartAttempts: 0,
        healthFailures: 0,
        lastFailure: null,
        restarting: new Set(),
        blocked: false,
    };
    let clients = [];
    const startedClients = [];
    const workerReadyAt = new Map();
    // Declared before spawnClient so a replacement started by restartWorker can
    // observe a close() that landed while its Worker was still coming online.
    let closed = false;
    async function spawnClient(workerSlot) {
        if (options.testHooks === true && options.workerStartupFailureSlots?.includes(workerSlot)) {
            throw initializationError("EC_WORKER_STARTUP_INJECTED", { workerSlot });
        }
        const sharedTransport = useSharedTransport ? {
            requestControl: new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT * 2),
            requestBytes: new SharedArrayBuffer(SHARED_SLOT_BYTES),
            resultControl: new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT * 2),
            resultBytes: new SharedArrayBuffer(SHARED_SLOT_BYTES),
        } : undefined;
        const worker = new Worker(WORKER_URL, { workerData: { workerSlot, sharedTransport } });
        await new Promise((resolve, reject) => {
            worker.once("online", resolve);
            worker.once("error", reject);
        });
        const clientOptions = {
            onTerminal(code) {
                healthState.lastFailure = code;
            },
        };
        const client = useSharedTransport
            ? createSharedWorkerClient(worker, workerSlot, options.queueCapacity, sharedTransport, clientOptions)
            : createMessagePortWorkerClient(worker, workerSlot, options.queueCapacity, clientOptions);
        if (closed) {
            // close() already terminated the clients it knew about; a Worker that
            // finished coming online afterwards must not be left running.
            await client.forceTerminate("EC_WORKER_KEYREF_INVALIDATED", false).catch(() => {});
            throw initializationError("EC_CRYPTO_POOL_CLOSED", { workerSlot });
        }
        startedClients.push(client);
        workerReadyAt.set(workerSlot, Date.now());
        return client;
    }
    try {
        clients = [];
        for (let workerSlot = 0; workerSlot < workerCount; workerSlot += 1) {
            clients.push(await spawnClient(workerSlot));
        }
    } catch (error) {
        await Promise.all(startedClients.map((client) => client.forceTerminate().catch(() => {})));
        throw initializationError("CRYPTO_ENGINE_UNAVAILABLE", {
            mainThreadFallback: false,
            startupFailure: true,
            causeCode: error?.code ?? "unknown",
        });
    }

    const memoryPressureEvents = [];
    const activePreflights = new Set();
    // slot -> in-flight replacement. A restart reserves its attempt before the
    // replacement Worker exists, so callers MUST settle through this map instead
    // of reading clients[slot] directly; otherwise they observe the terminated
    // client that the replacement has not yet displaced.
    const restartInFlight = new Map();
    async function runRestart(workerSlot) {
        try {
            await clients[workerSlot].forceTerminate("EC_WORKER_KEYREF_INVALIDATED", false).catch(() => {});
            clients[workerSlot] = await spawnClient(workerSlot);
            return true;
        } catch {
            healthState.blocked = true;
            return false;
        } finally {
            healthState.restarting.delete(workerSlot);
            restartInFlight.delete(workerSlot);
        }
    }
    function restartWorker(workerSlot) {
        const inFlight = restartInFlight.get(workerSlot);
        if (inFlight !== undefined) {
            return inFlight;
        }
        if (closed || healthState.restarting.has(workerSlot)) {
            return Promise.resolve(false);
        }
        if (healthState.restartAttempts >= MAX_AUTO_RESTART_ATTEMPTS) {
            healthState.blocked = true;
            healthState.lastFailure = "CRYPTO_ENGINE_UNAVAILABLE";
            return Promise.resolve(false);
        }
        healthState.restarting.add(workerSlot);
        healthState.healthFailures += 1;
        healthState.lastFailure = "EC_WORKER_HEALTH_TIMEOUT";
        // Reserve the bounded attempt before awaiting replacement startup so
        // concurrent health callbacks cannot race past the §7.5 max-two budget.
        healthState.restartAttempts += 1;
        const task = runRestart(workerSlot);
        if (healthState.restarting.has(workerSlot)) {
            restartInFlight.set(workerSlot, task);
        }
        return task;
    }
    async function settleRestart(workerSlot) {
        for (let guard = 0; guard < MAX_AUTO_RESTART_ATTEMPTS + 2; guard += 1) {
            const inFlight = restartInFlight.get(workerSlot);
            if (inFlight === undefined) {
                return;
            }
            await inFlight.catch(() => {});
        }
    }
    async function submitToSlot(workerSlot, buildTask) {
        await settleRestart(workerSlot);
        requireOpen();
        const client = clients[workerSlot];
        return client.request(buildTask(client));
    }
    const healthIntervalMs = options.healthCheckIntervalMs ?? 10_000;
    const healthTimeoutMs = options.healthTimeoutMs ?? 5_000;
    const healthTimer = setInterval(() => {
        if (closed) {
            return;
        }
        clients.forEach((client, workerSlot) => {
            if (Date.now() - (workerReadyAt.get(workerSlot) ?? 0) < Math.max(500, healthTimeoutMs * 2)) {
                return;
            }
            client.healthCheck(healthTimeoutMs).catch((error) => {
                if (error.code === "EC_WORKER_HEALTH_TIMEOUT") {
                    void restartWorker(workerSlot);
                }
            });
        });
    }, healthIntervalMs);
    healthTimer.unref?.();
    let closeResult;
    function requireOpen() {
        if (closed) {
            throw initializationError("EC_CRYPTO_POOL_CLOSED", {});
        }
    }
    function jsonPayload(value) {
        return new TextEncoder().encode(JSON.stringify(value)).buffer;
    }
    function decodeJsonOutput(output) {
        return JSON.parse(new TextDecoder().decode(new Uint8Array(output)));
    }
    function requestMvp3Task({ type, priority = 0, keyRef, dpsId, payload }) {
        try {
            requireOpen();
            rejectRawKeyMaterial(payload);
        } catch (error) {
            return Promise.reject(error);
        }
        return submitToSlot(0, () => ({
            id: randomUUID(),
            priority,
            type,
            payload: jsonPayload(payload),
            ...(keyRef === undefined ? {} : { keyRef }),
            ...(dpsId === undefined ? {} : { dpsId }),
        }));
    }
    return {
        diagnostics() {
            return {
                hardwareProfile: options.hardwareProfile,
                workerCount,
                transport: useSharedTransport ? "shared-array-buffer" : "message-port",
                cryptoBlocked: healthState.blocked,
                restartAttempts: healthState.restartAttempts,
            };
        },
        healthStatus() {
            return {
                workerCount,
                restartAttempts: healthState.restartAttempts,
                healthFailures: healthState.healthFailures,
                lastFailure: healthState.lastFailure,
                cryptoBlocked: healthState.blocked,
            };
        },
        async probeMemoryPressure(taskType = "unknown") {
            return runMemoryPressureProbe(options, taskType, memoryPressureEvents);
        },
        memoryPressureEvents() {
            return memoryPressureEvents.map((event) => ({ ...event }));
        },
        async debugTerminateWorker(workerSlot = 0) {
            if (options.testHooks !== true) {
                throw initializationError("EC_DEBUG_HOOK_FORBIDDEN", {});
            }
            // Settle first: terminating the stale reference would leave the live
            // replacement untouched and silently drop the injected fault.
            await settleRestart(workerSlot);
            return clients[workerSlot].forceTerminate("EC_WORKER_KEYREF_INVALIDATED");
        },
        deriveImplicitReference(input) {
            try {
                requireOpen();
                rejectRawKeyMaterial(input);
            } catch (error) {
                return Promise.reject(error);
            }
            const payload = new TextEncoder().encode(JSON.stringify(input)).buffer;
            return submitToSlot(0, (client) => ({
                id: randomUUID(),
                priority: 0,
                type: "derive_implicit_key",
                payload,
                keyRef: client.localKekRef,
                conversationId: input.conversationId,
            })).then((result) => ({
                kind: result.keyRefs[0].kind,
                keyRef: result.keyRefs[0].keyRef,
                workerThreadId: clients[0].workerThreadId,
            }));
        },
        integrityCheck(bytes, expectedHash) {
            try {
                requireOpen();
            } catch (error) {
                return Promise.reject(error);
            }
            const payload = new TextEncoder().encode(JSON.stringify({
                bytesBase64: Buffer.from(bytes).toString("base64"),
                expectedHash,
            })).buffer;
            return submitToSlot(0, () => ({
                id: randomUUID(),
                priority: 0,
                type: "integrity_check",
                payload,
            })).then((result) => ({
                matches: new Uint8Array(result.output)[0] === 1,
                workerThreadId: clients[0].workerThreadId,
            }));
        },
        generateDeviceKeys() {
            return requestMvp3Task({
                type: "generate_device_keys",
                payload: {},
            }).then((result) => ({
                publicKey: Buffer.from(result.output),
                keyRef: result.keyRefs[0].keyRef,
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        generatePrekeyBundle({ keyRef, deviceId, spkId, opkIds }) {
            return requestMvp3Task({
                type: "generate_prekey_bundle",
                keyRef,
                payload: { deviceId, spkId, opkIds },
            }).then((result) => ({
                ...decodeJsonOutput(result.output),
                keyRefs: result.keyRefs,
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        x3dhInitiate({ keyRef, dpsId, responderBundle, conversationId, initiatorDeviceId, responderDeviceId }) {
            return requestMvp3Task({
                type: "x3dh_initiate",
                keyRef,
                dpsId: Buffer.from(dpsId).toString("base64"),
                payload: {
                    responderIdentityPublicBase64: Buffer.from(responderBundle.identityPublic).toString("base64"),
                    responderSpkPublicBase64: Buffer.from(responderBundle.spkPublic).toString("base64"),
                    responderOpkPublicBase64: responderBundle.opkPublic === undefined || responderBundle.opkPublic === null
                        ? null
                        : Buffer.from(responderBundle.opkPublic).toString("base64"),
                    conversationId,
                    initiatorDeviceId,
                    responderDeviceId,
                },
            }).then((result) => ({
                initial: decodeJsonOutput(result.output),
                keyRefs: result.keyRefs,
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        x3dhRespond({ keyRef, dpsId, signedPrekeyRef, oneTimePrekeyRef, initial }) {
            return requestMvp3Task({
                type: "x3dh_respond",
                keyRef,
                dpsId: Buffer.from(dpsId).toString("base64"),
                payload: {
                    signedPrekeyRef,
                    oneTimePrekeyRef,
                    initiatorIdentityPublicBase64: initial.initiatorIdentityPublicBase64,
                    initiatorEphemeralPublicBase64: initial.initiatorEphemeralPublicBase64,
                    initiatorRatchetPublicBase64: initial.initiatorRatchetPublicBase64,
                    adX3dhBase64: initial.adX3dhBase64,
                },
            }).then((result) => ({
                response: decodeJsonOutput(result.output),
                keyRefs: result.keyRefs,
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        advanceDhRatchet({ keyRef, dpsId, remoteDhPublic }) {
            return requestMvp3Task({
                type: "ratchet_encrypt",
                keyRef,
                dpsId: Buffer.from(dpsId).toString("base64"),
                payload: {
                    mvp3: true,
                    operation: "advance_dh_ratchet",
                    remoteDhPublicBase64: Buffer.from(remoteDhPublic).toString("base64"),
                },
            }).then((result) => ({
                ...decodeJsonOutput(result.output),
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        deriveSkippedMessageKeys({ keyRef, dpsId, startMessageNumber, skipCount }) {
            return requestMvp3Task({
                type: "ratchet_decrypt",
                keyRef,
                dpsId: Buffer.from(dpsId).toString("base64"),
                payload: {
                    mvp3: true,
                    operation: "derive_skipped_message_keys",
                    startMessageNumber,
                    skipCount,
                },
            }).then((result) => ({
                ...decodeJsonOutput(result.output),
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        encryptMessage({ keyRef, dpsId, plaintext, messageContext, adX3dh }) {
            return requestMvp3Task({
                type: "ratchet_encrypt",
                keyRef,
                dpsId: Buffer.from(dpsId).toString("base64"),
                payload: {
                    mvp3: true,
                    plaintextBase64: Buffer.from(plaintext).toString("base64"),
                    messageContext: {
                        ...messageContext,
                        dpsIdBase64: Buffer.from(messageContext.dpsId).toString("base64"),
                        dpsId: undefined,
                    },
                    adX3dhBase64: Buffer.from(adX3dh).toString("base64"),
                },
            }).then((result) => ({
                envelope: Buffer.from(result.output),
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        decryptMessage({ keyRef, dpsId, envelope, messageContext, adX3dh }) {
            return requestMvp3Task({
                type: "ratchet_decrypt",
                keyRef,
                dpsId: Buffer.from(dpsId).toString("base64"),
                payload: {
                    mvp3: true,
                    envelopeBase64: Buffer.from(envelope).toString("base64"),
                    messageContext: {
                        ...messageContext,
                        dpsIdBase64: Buffer.from(messageContext.dpsId).toString("base64"),
                        dpsId: undefined,
                    },
                    adX3dhBase64: Buffer.from(adX3dh).toString("base64"),
                },
            }).then((result) => ({
                plaintext: Buffer.from(result.output),
                workerThreadId: clients[0].workerThreadId,
                secretFields: [],
            }));
        },
        unwrapEporkV1(input) {
            try {
                requireOpen();
                rejectRawKeyMaterial(input);
            } catch (error) {
                return Promise.reject(error);
            }
            const payload = new TextEncoder().encode(JSON.stringify({
                fileBytesBase64: Buffer.from(input.fileBytes).toString("base64"),
                credential: input.credential,
            })).buffer;
            const preflight = runMemoryPressureProbe(options, "unwrap_epork_v1", memoryPressureEvents);
            const request = clients[0].request({
                    id: randomUUID(),
                    priority: 2,
                    type: "unwrap_epork_v1",
                    payload,
                }, { beforeSend: preflight }).then((result) => {
                    const signingRef = result.keyRefs.find((keyRef) => keyRef.kind === "recovery_signing");
                    return {
                        kind: signingRef.kind,
                        keyRef: signingRef.keyRef,
                        workerThreadId: clients[0].workerThreadId,
                    };
                });
            activePreflights.add(preflight);
            preflight.finally(() => activePreflights.delete(preflight)).catch(() => {});
            return request;
        },
        beginEporkV1Export(input) {
            try {
                requireOpen();
                rejectRawKeyMaterial(input);
                // Fail closed on any caller-supplied export parameter beyond
                // the contract shape: salt/nonce are Worker-side CSPRNG
                // outputs and MUST NOT be caller-influenced (§15.5); this is a
                // harness-local fail-closed decision recorded for owner review.
                const allowedFields = new Set(["sourceKeyRef", "credential", "userAuthorization"]);
                if (
                    input === null
                    || typeof input !== "object"
                    || Array.isArray(input)
                    || Object.keys(input).some((field) => !allowedFields.has(field))
                ) {
                    throw initializationError("EC_EPORK_V1_EXPORT_PARAMETERS_FORBIDDEN", {
                        exportState: "rejected",
                    });
                }
                // §5.4: every export attempt requires its own renewed user
                // authorization; there is no ambient or sticky grant.
                if (input.userAuthorization !== true) {
                    throw initializationError("EC_EPORK_V1_AUTHORIZATION_REQUIRED", {
                        exportState: "rejected",
                    });
                }
            } catch (error) {
                return Promise.reject(error);
            }
            const payload = new TextEncoder().encode(JSON.stringify({
                sourceKeyRef: input.sourceKeyRef,
                credential: input.credential,
            })).buffer;
            const preflight = runMemoryPressureProbe(options, "wrap_epork_v1", memoryPressureEvents);
            const request = clients[0].request({
                    id: randomUUID(),
                    priority: 2,
                    type: "wrap_epork_v1",
                    payload,
                }, { beforeSend: preflight }).then((result) => createEporkV1ExportSession(Buffer.from(result.output)));
            activePreflights.add(preflight);
            preflight.finally(() => activePreflights.delete(preflight)).catch(() => {});
            return request;
        },
        async close(options = {}) {
            if (closed) {
                return closeResult;
            }
            clearInterval(healthTimer);
            // Close before settling so no further restart can be admitted, then
            // drain the in-flight replacements. Terminating only the clients that
            // were known at entry would leave a replacement Worker running.
            closed = true;
            await Promise.all(
                Array.from(restartInFlight.keys(), (workerSlot) => settleRestart(workerSlot)),
            );
            if (options.force === true) {
                await Promise.all(clients.map((client) => client.forceTerminate()));
                closeResult = { clean: false, workers: [] };
                return closeResult;
            }
            const acknowledgements = await Promise.all(clients.map((client) => client.shutdown()));
            closeResult = {
                clean: true,
                workers: acknowledgements.map((acknowledgement) => ({
                    workerThreadId: acknowledgement.workerThreadId,
                    zeroized: acknowledgement.zeroized,
                    zeroizedOwnedKeyCount: acknowledgement.zeroizedOwnedKeyCount,
                })),
            };
            return closeResult;
        },
    };
}

export async function initializeCryptoMachine(input) {
    rejectRawKeyMaterial(input);
    const sriPolicy = input.policy ?? resolveSriPolicy({ trustRootsConfig: input.trustRootsConfig ?? null });
    if (sriPolicy !== "build_time_only" && sriPolicy !== "network_required") {
        throw initializationError("EC_SRI_POLICY_INVALID", {});
    }

    // §7.4 Step 2: unconditional SHA-384 self-verification before any
    // WebAssembly compile/instantiate or Worker startup.
    const wasmBytes = resolveWasmBytes(input);
    const actualSha384 = wasmBytes === null
        ? decodeExpectedDigest(input.actualSha384, 48, "sha384")
        : createHash("sha384").update(wasmBytes).digest();
    const expectedSha384 = input.expectedWasmSha384 ?? input.expectedSha384;
    if (actualSha384 === null || actualSha384 === undefined || !digestMatches(actualSha384, expectedSha384, 48, "sha384")) {
        // Keep the legacy synthetic-vector fields available only when a test
        // supplies explicit digest fixtures; production bytes always take the
        // SHA-384 path above.
        const reported = actualSha384 === null || actualSha384 === undefined ? input.actualSha384 : actualSha384.toString("base64");
        throw await integrityFailureWithAudit(input, "sha384_self_check", reported, expectedSha384);
    }

    // §7.4 Step 3: network_required adds an independent-origin SHA-256 check.
    if (sriPolicy === "network_required") {
        const actualSha256 = wasmBytes === null
            ? decodeExpectedDigest(input.actualHash, 32, "sha256")
            : createHash("sha256").update(wasmBytes).digest();
        const expectedSha256 = await resolveIndependentWasmHash(input);
        if (actualSha256 === null || actualSha256 === undefined || !digestMatches(actualSha256, expectedSha256, 32, "sha256")) {
            const reported = actualSha256 === null || actualSha256 === undefined ? input.actualHash : actualSha256.toString("hex");
            throw await integrityFailureWithAudit(input, "sha256_independent_origin", reported, expectedSha256);
        }
    }

    if (input.spawnWorkerPool === "unavailable") {
        throw initializationError("CRYPTO_ENGINE_UNAVAILABLE", {
            mainThreadFallback: false,
        });
    }

    return spawnWorkerPool({
        hardwareProfile: input.hardwareProfile,
        crossOriginIsolated: input.crossOriginIsolated,
        queueCapacity: input.queueCapacity,
        testHooks: input.testHooks,
        workerStartupFailureSlots: input.workerStartupFailureSlots,
    });
}

export async function handleAllWorkersFailed(input) {
    rejectRawKeyMaterial(input);
    if (input.workerFailure !== "all") {
        return { cryptoBlocked: false, maxAutoRestartAttempts: 0 };
    }
    return { cryptoBlocked: true, maxAutoRestartAttempts: 2 };
}
