import { webcrypto } from "node:crypto";

import { GENESIS_BIP39_DICTIONARY_SIZE } from "./genesis-verification.mjs";

const MNEMONIC_WORD_COUNT = 24;
const AUDIT_WORD_COUNT = 3;
const CADENCE_DAYS = Object.freeze([90, 180]);
const DAY_MS = 24 * 60 * 60 * 1000;
const PASS_EVENT = "MNEMONIC_AUDIT_PASSED";
const FAILURE_EVENT = "MNEMONIC_AUDIT_FAILED";
const VERIFICATION_FAILURE_CODE = "EC_MNEMONIC_VERIFICATION_FAILED";
const REMEDIATION_REQUIRED_CODE = "EC_MNEMONIC_AUDIT_REMEDIATION_REQUIRED";

/**
 * Authenticity registry for §4.4.1 Phase 3 remediation tickets. Only this
 * module mints tickets, and a ticket is handed to a single Phase 3 authority
 * that keeps it in a private field. A caller that never received the ticket
 * cannot forge one, so the remediation-required block cannot be released by
 * reconstructing a plain object with the same shape.
 */
const REMEDIATION_TICKETS = new WeakSet();

function auditError(code, fields = {}) {
    return Object.assign(new Error(code), { code, ...fields });
}

function assertTime(value, field) {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw auditError("EC_MNEMONIC_AUDIT_CLOCK_UNCERTAIN", { field });
    }
    return value;
}

function validateDictionary(dictionary) {
    if (!Array.isArray(dictionary)
        || dictionary.length !== GENESIS_BIP39_DICTIONARY_SIZE
        || dictionary.some((word) => typeof word !== "string" || word.length === 0)
        || new Set(dictionary).size !== GENESIS_BIP39_DICTIONARY_SIZE) {
        throw auditError("EC_MNEMONIC_AUDIT_DICTIONARY_INVALID");
    }
    return [...dictionary];
}

function validateMnemonic(mnemonic, dictionary) {
    if (!Array.isArray(mnemonic)
        || mnemonic.length !== MNEMONIC_WORD_COUNT
        || mnemonic.some((word) => typeof word !== "string" || !dictionary.includes(word))) {
        throw auditError("EC_MNEMONIC_AUDIT_MNEMONIC_INVALID");
    }
    return [...mnemonic];
}

function validateTrustedDevice(trustedDevice) {
    if (trustedDevice === null || typeof trustedDevice !== "object"
        || trustedDevice.runtimeIntegrity !== true
        || trustedDevice.cryptographicIdentity !== true
        || trustedDevice.stepUpPresence !== true) {
        throw auditError("EC_MNEMONIC_AUDIT_DEVICE_UNAUTHORIZED");
    }
}

function secureRandomUint32() {
    const source = globalThis.crypto ?? webcrypto;
    const bytes = new Uint32Array(1);
    source.getRandomValues(bytes);
    return bytes[0];
}

function randomBelow(max, randomUint32) {
    const limit = Math.floor(0x100000000 / max) * max;
    let candidate;
    do {
        candidate = randomUint32();
        if (!Number.isSafeInteger(candidate) || candidate < 0 || candidate > 0xffffffff) {
            throw auditError("EC_MNEMONIC_AUDIT_RANDOM_SOURCE_INVALID");
        }
    } while (candidate >= limit);
    return candidate % max;
}

function pickDistinct(count, upperBound, randomUint32) {
    const selected = new Set();
    while (selected.size < count) selected.add(randomBelow(upperBound, randomUint32));
    return [...selected];
}

function constantTimeStringEqual(left, right) {
    if (typeof left !== "string" || typeof right !== "string") return false;
    const length = Math.max(left.length, right.length);
    let difference = left.length ^ right.length;
    for (let index = 0; index < length; index += 1) {
        difference |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
    }
    return difference === 0;
}

/**
 * Phase 2 inbound-only mnemonic audit. Slot identifiers are deliberately
 * opaque: mnemonic indices and expected words remain Worker-owned.
 */
export class RoutineAuditSession {
    #workerWords;

    #dictionary;

    #maturityGate;

    #randomUint32;

    #cadenceMs;

    #registeredAtMs;

    #lastAuditAtMs;

    #lastNow;

    #phase = "scheduled";

    #challenge = null;

    #lastResult = null;

    #remediationTicket = null;

    #remediationEpoch = 0;

    #mnemonicEpoch = 0;

    #onEvent;

    constructor({
        mnemonic,
        dictionary,
        maturityGate,
        trustedDevice,
        cadenceDays = 90,
        registeredAtMs,
        lastAuditAtMs = null,
        nowMs = Date.now(),
        randomUint32 = secureRandomUint32,
        onEvent,
    } = {}) {
        this.#dictionary = validateDictionary(dictionary);
        this.#workerWords = validateMnemonic(mnemonic, this.#dictionary);
        if (maturityGate === null || typeof maturityGate?.authorize !== "function"
            || typeof maturityGate?.snapshot !== "function") {
            throw auditError("EC_MNEMONIC_AUDIT_MATURITY_GATE_INVALID");
        }
        validateTrustedDevice(trustedDevice);
        if (!CADENCE_DAYS.includes(cadenceDays)) {
            throw auditError("EC_MNEMONIC_AUDIT_CADENCE_INVALID", { cadenceDays });
        }
        if (typeof randomUint32 !== "function") {
            throw auditError("EC_MNEMONIC_AUDIT_RANDOM_SOURCE_INVALID");
        }
        if (onEvent !== undefined && typeof onEvent !== "function") {
            throw auditError("EC_MNEMONIC_AUDIT_CALLBACK_INVALID");
        }
        this.#maturityGate = maturityGate;
        this.#randomUint32 = randomUint32;
        this.#cadenceMs = cadenceDays * DAY_MS;
        this.#registeredAtMs = assertTime(registeredAtMs, "registeredAtMs");
        if (lastAuditAtMs !== null) assertTime(lastAuditAtMs, "lastAuditAtMs");
        if (lastAuditAtMs !== null && lastAuditAtMs < this.#registeredAtMs) {
            throw auditError("EC_MNEMONIC_AUDIT_STATE_UNCERTAIN", { field: "lastAuditAtMs" });
        }
        this.#lastAuditAtMs = lastAuditAtMs;
        this.#lastNow = assertTime(nowMs, "nowMs");
        if (this.#lastNow < this.#registeredAtMs
            || (lastAuditAtMs !== null && this.#lastNow < lastAuditAtMs)) {
            throw auditError("EC_MNEMONIC_AUDIT_CLOCK_UNCERTAIN");
        }
        this.#onEvent = onEvent ?? (() => {});
    }

    #assertClock(nowMs) {
        assertTime(nowMs, "nowMs");
        if (nowMs < this.#lastNow) throw auditError("EC_MNEMONIC_AUDIT_CLOCK_UNCERTAIN");
        this.#lastNow = nowMs;
    }

    #authorize(nowMs) {
        try {
            this.#maturityGate.authorize("mnemonic_audit", nowMs);
            const maturity = this.#maturityGate.snapshot(nowMs);
            if (maturity.maturity !== "authorized") {
                throw auditError("EC_MNEMONIC_AUDIT_DEVICE_UNAUTHORIZED");
            }
        } catch (error) {
            if (error?.code === "EC_DEVICE_MATURITY_PROVISIONAL") {
                throw auditError("EC_MNEMONIC_AUDIT_DEVICE_UNAUTHORIZED");
            }
            throw error;
        }
    }

    #nextDueAtMs() {
        return (this.#lastAuditAtMs ?? this.#registeredAtMs) + this.#cadenceMs;
    }

    isDue(atMs = this.#lastNow) {
        this.#assertClock(atMs);
        return atMs >= this.#nextDueAtMs();
    }

    ensureCurrent(atMs = this.#lastNow) {
        this.#assertClock(atMs);
        this.#authorize(atMs);
        if (this.#phase === "failed") {
            throw auditError(REMEDIATION_REQUIRED_CODE);
        }
        if (this.isDue(atMs)) {
            throw auditError("EC_MNEMONIC_AUDIT_OVERDUE", { nextDueAtMs: this.#nextDueAtMs() });
        }
        return Object.freeze({ authorized: true, lastAuditAtMs: this.#lastAuditAtMs });
    }

    beginAudit(nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#authorize(nowMs);
        if (this.#phase === "failed") throw auditError(REMEDIATION_REQUIRED_CODE);
        if (!this.isDue(nowMs)) {
            throw auditError("EC_MNEMONIC_AUDIT_NOT_DUE", { nextDueAtMs: this.#nextDueAtMs() });
        }
        const indices = pickDistinct(AUDIT_WORD_COUNT, MNEMONIC_WORD_COUNT, this.#randomUint32);
        this.#challenge = indices.map((index, slot) => ({ slotId: `audit-slot-${slot + 1}`, index }));
        this.#phase = "awaiting_input";
        return Object.freeze({
            phase: "awaiting_input",
            fields: Object.freeze(this.#challenge.map(({ slotId }) => Object.freeze({ slotId }))),
        });
    }

    submitGuesses(guesses, nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#authorize(nowMs);
        if (this.#phase !== "awaiting_input" || !Array.isArray(this.#challenge)) {
            throw auditError("EC_MNEMONIC_AUDIT_STATE_INVALID");
        }
        if (!Array.isArray(guesses) || guesses.length !== AUDIT_WORD_COUNT) {
            throw auditError("EC_MNEMONIC_AUDIT_INPUT_INVALID");
        }
        const bySlot = new Map(guesses.map((guess) => [guess?.slotId, guess?.guessedWord]));
        const validShape = bySlot.size === AUDIT_WORD_COUNT
            && this.#challenge.every(({ slotId }) => bySlot.has(slotId)
                && typeof bySlot.get(slotId) === "string");
        const passed = validShape && this.#challenge.every(({ slotId, index }) =>
            constantTimeStringEqual(bySlot.get(slotId), this.#workerWords[index]));
        this.#challenge = null;
        this.#lastAuditAtMs = nowMs;
        this.#phase = passed ? "scheduled" : "failed";
        this.#lastResult = passed ? PASS_EVENT : FAILURE_EVENT;
        const event = passed
            ? Object.freeze({ event: PASS_EVENT })
            : Object.freeze({ event: FAILURE_EVENT, code: VERIFICATION_FAILURE_CODE });
        this.#onEvent(event);
        return passed;
    }

    /**
     * §4.4.1 Phase 3 entry hand-off. A remediation ticket is minted only while
     * a genuine Phase 2 failure block is in force, and only for a device that
     * is still authorized. Each call supersedes any previously issued ticket,
     * so two Phase 3 authorities cannot hold a live release capability at once.
     */
    openRemediation(nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#authorize(nowMs);
        if (this.#phase !== "failed") {
            throw auditError("EC_MNEMONIC_AUDIT_REMEDIATION_NOT_REQUIRED", { phase: this.#phase });
        }
        this.#remediationEpoch += 1;
        const ticket = Object.freeze({
            kind: "eccp.routine-audit.remediation-ticket",
            epoch: this.#remediationEpoch,
            issuedAtMs: nowMs,
        });
        REMEDIATION_TICKETS.add(ticket);
        this.#remediationTicket = ticket;
        return ticket;
    }

    /**
     * Releases the Phase 2 remediation block after a completed §4.4.1 Phase 3
     * remediation. `rotatedMnemonic` is supplied only by the Phase 3 option 2
     * rotation fork; the Worker words are then replaced so the invalidated
     * paper backup can no longer satisfy a later audit. Option 1 passes null
     * and the active mnemonic is left untouched.
     */
    clearRemediationBlock(ticket, { rotatedMnemonic = null } = {}, nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#authorize(nowMs);
        if (typeof ticket !== "object" || ticket === null
            || !REMEDIATION_TICKETS.has(ticket)
            || ticket !== this.#remediationTicket) {
            throw auditError("EC_MNEMONIC_AUDIT_REMEDIATION_TICKET_INVALID");
        }
        if (this.#phase !== "failed") {
            throw auditError("EC_MNEMONIC_AUDIT_REMEDIATION_NOT_REQUIRED", { phase: this.#phase });
        }
        if (rotatedMnemonic !== null) {
            const replacement = validateMnemonic(rotatedMnemonic, this.#dictionary);
            this.#workerWords.fill(null);
            this.#workerWords = replacement;
            this.#mnemonicEpoch += 1;
        }
        this.#remediationTicket = null;
        this.#challenge = null;
        this.#phase = "scheduled";
        this.#lastAuditAtMs = nowMs;
        this.#lastResult = null;
        return Object.freeze({
            remediationCleared: true,
            phase: "scheduled",
            rotated: rotatedMnemonic !== null,
            mnemonicEpoch: this.#mnemonicEpoch,
            nextDueAtMs: this.#nextDueAtMs(),
        });
    }

    snapshot(atMs = this.#lastNow) {
        this.#assertClock(atMs);
        return Object.freeze({
            phase: this.#phase,
            cadenceDays: this.#cadenceMs / DAY_MS,
            registeredAtMs: this.#registeredAtMs,
            lastAuditAtMs: this.#lastAuditAtMs,
            nextDueAtMs: this.#nextDueAtMs(),
            auditDue: atMs >= this.#nextDueAtMs(),
            lastResult: this.#lastResult,
            remediationRequired: this.#phase === "failed",
            mnemonicEpoch: this.#mnemonicEpoch,
        });
    }
}

export const ROUTINE_AUDIT_CADENCE_DAYS = CADENCE_DAYS;
export const ROUTINE_AUDIT_WORD_COUNT = AUDIT_WORD_COUNT;
export const ROUTINE_AUDIT_PASS_EVENT = PASS_EVENT;
export const ROUTINE_AUDIT_FAILURE_EVENT = FAILURE_EVENT;
export const ROUTINE_AUDIT_FAILURE_CODE = VERIFICATION_FAILURE_CODE;
export const ROUTINE_AUDIT_REMEDIATION_REQUIRED_CODE = REMEDIATION_REQUIRED_CODE;
