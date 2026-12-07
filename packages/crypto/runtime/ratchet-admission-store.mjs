import {
    chmodSync,
    existsSync,
    mkdirSync,
    readFileSync,
    renameSync,
    writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import { randomBytes, randomUUID } from "node:crypto";

const STORE_VERSION = 2;
const RATCHET_KEY_BYTES = 32;
const RATCHET_AD_BYTES = 111;
const GATE_STATES = new Set(["idle", "in_flight", "poisoned"]);
const POISON_REASONS = new Set([
    "process_or_scheduler_loss",
    "worker_or_keyref_loss",
    "persistence_or_exposure_uncertain",
    "gate_record_uncertain",
]);

function admissionError(code, fields = {}) {
    return Object.assign(new Error(code), { code, ...fields });
}

function dpsIdBase64(value) {
    const bytes = typeof value === "string" ? Buffer.from(value, "base64") : Buffer.from(value ?? []);
    if (bytes.length !== 32) {
        throw admissionError("EC_RATCHET_DPS_ID_INVALID");
    }
    return bytes.toString("base64");
}

function nowMs() {
    return Date.now();
}

function emptyStore() {
    return {
        version: STORE_VERSION,
        gates: {},
        usedResetIds: [],
    };
}

function isBase64Bytes(value, length, nullable = false) {
    if (nullable && value === null) {
        return true;
    }
    if (typeof value !== "string") {
        return false;
    }
    try {
        return Buffer.from(value, "base64").length === length;
    } catch {
        return false;
    }
}

function isRatchetStateShape(state) {
    if (state === null) {
        return true;
    }
    if (state === undefined || typeof state !== "object") {
        return false;
    }
    if (!isBase64Bytes(state.rootKeyBase64, RATCHET_KEY_BYTES)
        || !isBase64Bytes(state.sendChainKeyBase64, RATCHET_KEY_BYTES)
        || !isBase64Bytes(state.receiveChainKeyBase64, RATCHET_KEY_BYTES)
        || !isBase64Bytes(state.ratchetPublicBase64, RATCHET_KEY_BYTES)
        || !isBase64Bytes(state.ratchetPrivateBase64, RATCHET_KEY_BYTES)
        || !isBase64Bytes(state.ratchetRemoteBase64, RATCHET_KEY_BYTES, true)
        || !isBase64Bytes(state.adX3dhBase64, RATCHET_AD_BYTES)) {
        return false;
    }
    for (const field of ["sendCounter", "receiveCounter", "previousChainLength"]) {
        if (!Number.isSafeInteger(state[field]) || state[field] < 0 || state[field] > 0xffffffff) {
            return false;
        }
    }
    if (!Array.isArray(state.skippedKeys)) {
        return false;
    }
    return state.skippedKeys.every((entry) => entry !== null
        && typeof entry === "object"
        && isBase64Bytes(entry.remoteDhBase64, RATCHET_KEY_BYTES)
        && Number.isSafeInteger(entry.messageNumber)
        && entry.messageNumber >= 0
        && entry.messageNumber <= 0xffffffff
        && isBase64Bytes(entry.messageKeyBase64, RATCHET_KEY_BYTES));
}

function cloneRatchetState(state) {
    return state === null || state === undefined
        ? null
        : JSON.parse(JSON.stringify(state));
}

function isGateShape(gate) {
    if (gate === null || typeof gate !== "object" || !GATE_STATES.has(gate.gateState)) {
        return false;
    }
    if (typeof gate.stateVersion !== "number" || !Number.isSafeInteger(gate.stateVersion) || gate.stateVersion < 1) {
        return false;
    }
    if (typeof gate.updatedAtMs !== "number" || !Number.isSafeInteger(gate.updatedAtMs)) {
        return false;
    }
    const ownerTokenLength = gate.ownerTokenBase64 === null
        ? 0
        : Buffer.from(gate.ownerTokenBase64 ?? "", "base64").length;
    const hasOwner = gate.ownerTokenBase64 !== null || gate.ownerTaskId !== null;
    if (gate.gateState === "in_flight") {
        if (!hasOwner || ownerTokenLength !== 32 || typeof gate.ownerTaskId !== "string") {
            return false;
        }
        if (gate.poisonReason !== null) {
            return false;
        }
    } else if (gate.gateState === "idle") {
        if (hasOwner || gate.poisonReason !== null) {
            return false;
        }
    } else if (!POISON_REASONS.has(gate.poisonReason) || hasOwner) {
        return false;
    }
    if (gate.lastTaskId !== null && typeof gate.lastTaskId !== "string") {
        return false;
    }
    if (gate.retransmissionBase64 !== null && typeof gate.retransmissionBase64 !== "string") {
        return false;
    }
    if (!isRatchetStateShape(gate.ratchetState ?? null)) {
        return false;
    }
    return true;
}

function freshGate(dpsId, chainCounter = 0) {
    return {
        dpsIdBase64: dpsId,
        gateState: "idle",
        ownerTokenBase64: null,
        ownerTaskId: null,
        poisonReason: null,
        stateVersion: 1,
        updatedAtMs: nowMs(),
        lastTaskId: null,
        retransmissionBase64: null,
        chainCounter: Number.isSafeInteger(chainCounter) && chainCounter >= 0 ? chainCounter : 0,
        ratchetState: null,
    };
}

/**
 * Small crash-safe JSON adapter used by the P0 Worker harness.  The file is
 * replaced with a same-directory temporary file, so a restart observes either
 * the previous complete record or the next complete record, never a partial
 * write.  The ratchet state is stored in the same record as its execution gate
 * and complete retransmission bytes so those values share one atomic snapshot.
 */
export class DurableRatchetAdmissionStore {
    constructor(filePath) {
        if (typeof filePath !== "string" || filePath.length === 0) {
            throw admissionError("EC_RATCHET_STORE_PATH_INVALID");
        }
        this.filePath = filePath;
    }

    _read() {
        if (!existsSync(this.filePath)) {
            return emptyStore();
        }
        let parsed;
        try {
            parsed = JSON.parse(readFileSync(this.filePath, "utf8"));
        } catch {
            throw admissionError("EC_RATCHET_GATE_RECORD_UNCERTAIN", { reason: "gate_record_uncertain" });
        }
        if (
            parsed === null
            || typeof parsed !== "object"
            || ![1, STORE_VERSION].includes(parsed.version)
            || parsed.gates === null
            || typeof parsed.gates !== "object"
            || !Array.isArray(parsed.usedResetIds)
        ) {
            throw admissionError("EC_RATCHET_GATE_RECORD_UNCERTAIN", { reason: "gate_record_uncertain" });
        }
        if (parsed.version === 1) {
            parsed.version = STORE_VERSION;
            for (const gate of Object.values(parsed.gates)) {
                if (gate !== null && typeof gate === "object" && gate.ratchetState === undefined) {
                    gate.ratchetState = null;
                }
            }
            this._write(parsed);
        }
        return parsed;
    }

    _write(store) {
        mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
        const tempPath = `${this.filePath}.tmp-${process.pid}-${randomUUID()}`;
        writeFileSync(tempPath, `${JSON.stringify(store)}\n`, { encoding: "utf8", mode: 0o600 });
        chmodSync(tempPath, 0o600);
        renameSync(tempPath, this.filePath);
        chmodSync(this.filePath, 0o600);
    }

    _gate(store, dpsId) {
        const gate = store.gates[dpsId];
        if (gate === undefined || !isGateShape(gate) || gate.dpsIdBase64 !== dpsId) {
            throw admissionError("EC_RATCHET_GATE_RECORD_UNCERTAIN", { dpsIdBase64: dpsId });
        }
        return gate;
    }

    ensureDps(value, chainCounter = 0, ratchetState = null) {
        const dpsId = dpsIdBase64(value);
        const store = this._read();
        if (store.gates[dpsId] === undefined) {
            store.gates[dpsId] = freshGate(dpsId, chainCounter);
            if (ratchetState !== null) {
                if (!isRatchetStateShape(ratchetState)) {
                    throw admissionError("EC_RATCHET_STATE_INVALID");
                }
                store.gates[dpsId].ratchetState = cloneRatchetState(ratchetState);
                store.gates[dpsId].chainCounter = ratchetState.sendCounter;
            }
            this._write(store);
        } else {
            const gate = this._gate(store, dpsId);
            if (gate.ratchetState === null && ratchetState !== null) {
                if (!isRatchetStateShape(ratchetState)) {
                    throw admissionError("EC_RATCHET_STATE_INVALID");
                }
                gate.ratchetState = cloneRatchetState(ratchetState);
                gate.chainCounter = ratchetState.sendCounter;
                gate.updatedAtMs = nowMs();
                gate.stateVersion += 1;
                this._write(store);
            }
        }
        return this.snapshot(dpsId);
    }

    ratchetState(value) {
        const dpsId = dpsIdBase64(value);
        return cloneRatchetState(this._gate(this._read(), dpsId).ratchetState ?? null);
    }

    persistRatchetState(value, ratchetState) {
        const dpsId = dpsIdBase64(value);
        if (!isRatchetStateShape(ratchetState)) {
            throw admissionError("EC_RATCHET_STATE_INVALID", { dpsIdBase64: dpsId });
        }
        const store = this._read();
        const gate = this._gate(store, dpsId);
        if (gate.gateState === "poisoned") {
            throw admissionError("EC_RATCHET_DPS_POISONED", { dpsIdBase64: dpsId, poisonReason: gate.poisonReason });
        }
        store.gates[dpsId] = {
            ...gate,
            ratchetState: cloneRatchetState(ratchetState),
            chainCounter: ratchetState.sendCounter,
            stateVersion: gate.stateVersion + 1,
            updatedAtMs: nowMs(),
        };
        this._write(store);
        return this.snapshot(dpsId);
    }

    recoverOnStartup() {
        const store = this._read();
        let changed = false;
        for (const [dpsId, gate] of Object.entries(store.gates)) {
            if (!isGateShape(gate) || gate.dpsIdBase64 !== dpsId) {
                if (typeof dpsId !== "string" || Buffer.from(dpsId, "base64").length !== 32) {
                    throw admissionError("EC_RATCHET_GATE_RECORD_UNCERTAIN", { reason: "gate_record_uncertain" });
                }
                store.gates[dpsId] = {
                    ...freshGate(dpsId),
                    gateState: "poisoned",
                    poisonReason: "gate_record_uncertain",
                    stateVersion: Number.isSafeInteger(gate?.stateVersion) && gate.stateVersion > 0
                        ? gate.stateVersion + 1
                        : 1,
                };
                changed = true;
                continue;
            }
            if (gate.gateState === "in_flight") {
                store.gates[dpsId] = {
                    ...gate,
                    gateState: "poisoned",
                    ownerTokenBase64: null,
                    ownerTaskId: null,
                    poisonReason: "process_or_scheduler_loss",
                    stateVersion: gate.stateVersion + 1,
                    updatedAtMs: nowMs(),
                };
                changed = true;
            }
        }
        if (changed) {
            this._write(store);
        }
        return Object.fromEntries(Object.entries(store.gates).map(([key, gate]) => [key, { ...gate }]));
    }

    acquire(value, taskId) {
        const dpsId = dpsIdBase64(value);
        if (typeof taskId !== "string" || taskId.length === 0) {
            throw admissionError("EC_RATCHET_TASK_ID_INVALID");
        }
        const store = this._read();
        const gate = this._gate(store, dpsId);
        if (gate.gateState === "poisoned") {
            throw admissionError("EC_RATCHET_DPS_POISONED", { dpsIdBase64: dpsId, poisonReason: gate.poisonReason });
        }
        if (gate.gateState === "in_flight") {
            throw admissionError("EC_RATCHET_DPS_BUSY", { dpsIdBase64: dpsId, ownerTaskId: gate.ownerTaskId });
        }
        const token = randomBytes(32).toString("base64");
        const next = {
            ...gate,
            gateState: "in_flight",
            ownerTokenBase64: token,
            ownerTaskId: taskId,
            poisonReason: null,
            stateVersion: gate.stateVersion + 1,
            updatedAtMs: nowMs(),
        };
        store.gates[dpsId] = next;
        this._write(store);
        return { dpsIdBase64: dpsId, ownerTokenBase64: token, stateVersion: next.stateVersion };
    }

    _matchingOwner(gate, ownerTokenBase64, taskId) {
        return gate.gateState === "in_flight"
            && gate.ownerTokenBase64 === ownerTokenBase64
            && gate.ownerTaskId === taskId;
    }

    commitSuccess(value, ownerTokenBase64, taskId, envelope, chainCounter, ratchetState) {
        const dpsId = dpsIdBase64(value);
        const store = this._read();
        const gate = this._gate(store, dpsId);
        if (!this._matchingOwner(gate, ownerTokenBase64, taskId)) {
            if (gate.gateState === "in_flight") {
                store.gates[dpsId] = {
                    ...gate,
                    gateState: "poisoned",
                    ownerTokenBase64: null,
                    ownerTaskId: null,
                    poisonReason: "gate_record_uncertain",
                    stateVersion: gate.stateVersion + 1,
                    updatedAtMs: nowMs(),
                };
                this._write(store);
            }
            throw admissionError("EC_RATCHET_GATE_CAS_FAILED", { dpsIdBase64: dpsId });
        }
        if (ratchetState !== undefined && !isRatchetStateShape(ratchetState)) {
            throw admissionError("EC_RATCHET_STATE_INVALID", { dpsIdBase64: dpsId });
        }
        const bytes = Buffer.from(envelope ?? []);
        store.gates[dpsId] = {
            ...gate,
            gateState: "idle",
            ownerTokenBase64: null,
            ownerTaskId: null,
            poisonReason: null,
            stateVersion: gate.stateVersion + 1,
            updatedAtMs: nowMs(),
            lastTaskId: taskId,
            retransmissionBase64: bytes.toString("base64"),
            chainCounter: Number.isSafeInteger(chainCounter) && chainCounter >= 0
                ? chainCounter
                : gate.chainCounter,
            ratchetState: ratchetState === undefined
                ? cloneRatchetState(gate.ratchetState ?? null)
                : cloneRatchetState(ratchetState),
        };
        this._write(store);
        return this.snapshot(dpsId);
    }

    releaseAfterAbort(value, ownerTokenBase64, taskId) {
        const dpsId = dpsIdBase64(value);
        const store = this._read();
        const gate = this._gate(store, dpsId);
        if (!this._matchingOwner(gate, ownerTokenBase64, taskId)) {
            throw admissionError("EC_RATCHET_GATE_CAS_FAILED", { dpsIdBase64: dpsId });
        }
        store.gates[dpsId] = {
            ...gate,
            gateState: "idle",
            ownerTokenBase64: null,
            ownerTaskId: null,
            poisonReason: null,
            stateVersion: gate.stateVersion + 1,
            updatedAtMs: nowMs(),
        };
        this._write(store);
        return this.snapshot(dpsId);
    }

    poison(value, ownerTokenBase64, taskId, reason = "persistence_or_exposure_uncertain") {
        const dpsId = dpsIdBase64(value);
        if (!POISON_REASONS.has(reason)) {
            throw admissionError("EC_RATCHET_POISON_REASON_INVALID");
        }
        const store = this._read();
        const gate = this._gate(store, dpsId);
        if (!this._matchingOwner(gate, ownerTokenBase64, taskId)) {
            throw admissionError("EC_RATCHET_GATE_CAS_FAILED", { dpsIdBase64: dpsId });
        }
        store.gates[dpsId] = {
            ...gate,
            gateState: "poisoned",
            ownerTokenBase64: null,
            ownerTaskId: null,
            poisonReason: reason,
            stateVersion: gate.stateVersion + 1,
            updatedAtMs: nowMs(),
        };
        this._write(store);
        return this.snapshot(dpsId);
    }

    poisonUnconditionally(value, reason = "persistence_or_exposure_uncertain") {
        const dpsId = dpsIdBase64(value);
        if (!POISON_REASONS.has(reason)) {
            throw admissionError("EC_RATCHET_POISON_REASON_INVALID");
        }
        const store = this._read();
        const gate = this._gate(store, dpsId);
        if (gate.gateState === "poisoned") {
            return this.snapshot(dpsId);
        }
        store.gates[dpsId] = {
            ...gate,
            gateState: "poisoned",
            ownerTokenBase64: null,
            ownerTaskId: null,
            poisonReason: reason,
            stateVersion: gate.stateVersion + 1,
            updatedAtMs: nowMs(),
        };
        this._write(store);
        return this.snapshot(dpsId);
    }

    reset(value, resetId, authenticated = false) {
        const dpsId = dpsIdBase64(value);
        if (authenticated !== true || typeof resetId !== "string" || resetId.length === 0) {
            throw admissionError("EC_RATCHET_RESET_REJECTED", { reason: "authentication_required" });
        }
        const store = this._read();
        const gate = this._gate(store, dpsId);
        if (store.usedResetIds.includes(resetId)) {
            throw admissionError("EC_RATCHET_RESET_REJECTED", { reason: "replay" });
        }
        if (gate.gateState !== "poisoned") {
            throw admissionError("EC_RATCHET_RESET_REJECTED", { reason: "gate_not_poisoned" });
        }
        store.usedResetIds.push(resetId);
        store.gates[dpsId] = {
            ...gate,
            gateState: "idle",
            ownerTokenBase64: null,
            ownerTaskId: null,
            poisonReason: null,
            stateVersion: gate.stateVersion + 1,
            updatedAtMs: nowMs(),
            lastTaskId: null,
            retransmissionBase64: null,
            ratchetState: null,
        };
        this._write(store);
        return this.snapshot(dpsId);
    }

    retransmission(value, taskId) {
        const dpsId = dpsIdBase64(value);
        const gate = this._gate(this._read(), dpsId);
        if (gate.lastTaskId !== taskId || gate.retransmissionBase64 === null) {
            return null;
        }
        return Buffer.from(gate.retransmissionBase64, "base64");
    }

    snapshot(value) {
        const dpsId = dpsIdBase64(value);
        const gate = this._gate(this._read(), dpsId);
        return {
            dpsIdBase64: dpsId,
            gateState: gate.gateState,
            ownerTaskId: gate.ownerTaskId,
            poisonReason: gate.poisonReason,
            stateVersion: gate.stateVersion,
            updatedAtMs: gate.updatedAtMs,
            lastTaskId: gate.lastTaskId,
            hasDurableRetransmission: gate.retransmissionBase64 !== null,
            hasDurableRatchetState: gate.ratchetState !== null,
            chainCounter: gate.chainCounter,
        };
    }
}

export const ratchetAdmissionPoisonReasons = Object.freeze([...POISON_REASONS]);
