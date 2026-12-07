import { webcrypto } from "node:crypto";

import {
    GENESIS_BIP39_DICTIONARY_SIZE,
    GenesisVerificationSession,
} from "./genesis-verification.mjs";

const MNEMONIC_WORD_COUNT = 24;
const RESET_CODE = "EC_MNEMONIC_VERIFICATION_FAILED";
const RESET_PHASE = "genesis";

function resetError(code, fields = {}) {
    return Object.assign(new Error(code), { code, ...fields });
}

function validateDictionary(dictionary) {
    if (!Array.isArray(dictionary)
        || dictionary.length !== GENESIS_BIP39_DICTIONARY_SIZE
        || dictionary.some((word) => typeof word !== "string" || word.length === 0)
        || new Set(dictionary).size !== GENESIS_BIP39_DICTIONARY_SIZE) {
        throw resetError("EC_FOOLPROOF_RESET_DICTIONARY_INVALID");
    }
    return [...dictionary];
}

function validateMnemonic(mnemonic, dictionary) {
    if (!Array.isArray(mnemonic)
        || mnemonic.length !== MNEMONIC_WORD_COUNT
        || mnemonic.some((word) => typeof word !== "string" || !dictionary.includes(word))) {
        throw resetError("EC_FOOLPROOF_RESET_MNEMONIC_INVALID");
    }
    return [...mnemonic];
}

function assertTime(value, field) {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw resetError("EC_FOOLPROOF_RESET_CLOCK_UNCERTAIN", { field });
    }
    return value;
}

function secureRandomUint32() {
    const source = globalThis.crypto ?? webcrypto;
    const bytes = new Uint32Array(1);
    source.getRandomValues(bytes);
    return bytes[0];
}

function randomBelow(max, randomUint32) {
    if (!Number.isSafeInteger(max) || max <= 0 || max > 0x100000000) {
        throw resetError("EC_FOOLPROOF_RESET_RANDOM_RANGE_INVALID");
    }
    const limit = Math.floor(0x100000000 / max) * max;
    let candidate;
    do {
        candidate = randomUint32();
        if (!Number.isSafeInteger(candidate) || candidate < 0 || candidate > 0xffffffff) {
            throw resetError("EC_FOOLPROOF_RESET_RANDOM_SOURCE_INVALID");
        }
    } while (candidate >= limit);
    return candidate % max;
}

/**
 * Phase 1-only reset authority. It owns the unverified mnemonic until the
 * active Genesis session either passes or is replaced by a fresh session.
 */
export class FoolproofResetController {
    #dictionary;

    #randomUint32;

    #activeMnemonic;

    #session;

    #sessionId = 1;

    #lastNow;

    #resetCount = 0;

    #admitted = false;

    #onReset;

    constructor({ mnemonic, dictionary, randomUint32 = secureRandomUint32, nowMs = Date.now(), onReset } = {}) {
        this.#dictionary = validateDictionary(dictionary);
        this.#activeMnemonic = validateMnemonic(mnemonic, this.#dictionary);
        if (typeof randomUint32 !== "function") {
            throw resetError("EC_FOOLPROOF_RESET_RANDOM_SOURCE_INVALID");
        }
        if (onReset !== undefined && typeof onReset !== "function") {
            throw resetError("EC_FOOLPROOF_RESET_CALLBACK_INVALID");
        }
        this.#randomUint32 = randomUint32;
        this.#lastNow = assertTime(nowMs, "nowMs");
        this.#onReset = onReset ?? (() => {});
        this.#installSession();
    }

    #installSession() {
        this.#session = new GenesisVerificationSession({
            mnemonic: this.#activeMnemonic,
            dictionary: this.#dictionary,
            randomUint32: this.#randomUint32,
            nowMs: this.#lastNow,
            sessionId: this.#sessionId,
            onFoolproofReset: (event) => this.handleResetEvent(event),
        });
    }

    #generateMnemonic() {
        return Array.from({ length: MNEMONIC_WORD_COUNT }, () =>
            this.#dictionary[randomBelow(this.#dictionary.length, this.#randomUint32)]);
    }

    #zeroizeActiveMnemonic() {
        if (Array.isArray(this.#activeMnemonic)) this.#activeMnemonic.fill(null);
        this.#activeMnemonic = null;
    }

    #validateEvent(event) {
        if (event === null || typeof event !== "object"
            || event.code !== RESET_CODE || event.phase !== RESET_PHASE
            || !Number.isSafeInteger(event.sessionId) || event.sessionId <= 0) {
            throw resetError("EC_FOOLPROOF_RESET_EVENT_INVALID");
        }
        if (event.sessionId !== this.#sessionId) {
            throw resetError("EC_FOOLPROOF_RESET_EVENT_REPLAYED", {
                sessionId: event.sessionId,
                activeSessionId: this.#sessionId,
            });
        }
        if (this.#admitted) {
            throw resetError("EC_FOOLPROOF_RESET_NOT_APPLICABLE");
        }
    }

    #rotate(event, trigger, requireGenesisFailure = false) {
        this.#validateEvent(event);
        if (requireGenesisFailure) {
            const session = this.#session.snapshot(this.#lastNow);
            if (session.phase !== "failed" || session.resetRequested !== true) {
                throw resetError("EC_FOOLPROOF_RESET_STATE_INVALID");
            }
        }
        this.#zeroizeActiveMnemonic();
        this.#activeMnemonic = this.#generateMnemonic();
        this.#sessionId += 1;
        this.#resetCount += 1;
        this.#installSession();
        const result = Object.freeze({
            reset: true,
            trigger,
            event: RESET_CODE,
            phase: RESET_PHASE,
            sessionId: this.#sessionId,
            resetCount: this.#resetCount,
        });
        this.#onReset(result);
        return result;
    }

    handleResetEvent(event) {
        return this.#rotate(event, "quiz_failure", true);
    }

    requestExplicitReset({ phase = RESET_PHASE, nowMs = this.#lastNow } = {}) {
        if (phase !== RESET_PHASE) {
            throw resetError("EC_FOOLPROOF_RESET_PHASE_INVALID", { phase });
        }
        if (this.#admitted) {
            throw resetError("EC_FOOLPROOF_RESET_NOT_APPLICABLE");
        }
        assertTime(nowMs, "nowMs");
        if (nowMs < this.#lastNow) throw resetError("EC_FOOLPROOF_RESET_CLOCK_UNCERTAIN");
        this.#lastNow = nowMs;
        return this.#rotate(Object.freeze({
            code: RESET_CODE,
            phase: RESET_PHASE,
            sessionId: this.#sessionId,
        }), "explicit_forgot_reset");
    }

    startExport(nowMs = this.#lastNow) {
        this.#lastNow = assertTime(nowMs, "nowMs");
        return this.#session.startExport(this.#lastNow);
    }

    acknowledgeWrittenDown(nowMs = this.#lastNow) {
        this.#lastNow = assertTime(nowMs, "nowMs");
        return this.#session.acknowledgeWrittenDown(this.#lastNow);
    }

    backOutOfQuiz(nowMs = this.#lastNow) {
        this.#lastNow = assertTime(nowMs, "nowMs");
        return this.#session.backOutOfQuiz(this.#lastNow);
    }

    prompts() {
        return this.#session.prompts();
    }

    submitAnswers(answers) {
        const result = this.#session.submitAnswers(answers);
        if (result.passed) this.#admitted = true;
        return result;
    }

    snapshot(nowMs = this.#lastNow) {
        assertTime(nowMs, "nowMs");
        if (nowMs < this.#lastNow) throw resetError("EC_FOOLPROOF_RESET_CLOCK_UNCERTAIN");
        this.#lastNow = nowMs;
        const session = this.#session.snapshot(nowMs);
        return Object.freeze({
            ...session,
            sessionId: this.#sessionId,
            resetCount: this.#resetCount,
            admitted: this.#admitted,
        });
    }
}

export const FOOLPROOF_RESET_CODE = RESET_CODE;
export const FOOLPROOF_RESET_PHASE = RESET_PHASE;
export const FOOLPROOF_RESET_MNEMONIC_WORD_COUNT = MNEMONIC_WORD_COUNT;
