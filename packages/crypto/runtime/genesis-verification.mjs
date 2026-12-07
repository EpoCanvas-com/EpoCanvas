import { webcrypto } from "node:crypto";

const MNEMONIC_WORD_COUNT = 24;
const QUIZ_QUESTION_COUNT = 5;
const QUIZ_CHOICE_COUNT = 3;
const READING_CAP_MS = 60 * 1000;
const BIP39_DICTIONARY_SIZE = 2048;

function verificationError(code, fields = {}) {
    return Object.assign(new Error(code), { code, ...fields });
}

function assertWords(words, field) {
    if (!Array.isArray(words) || words.length !== MNEMONIC_WORD_COUNT
        || words.some((word) => typeof word !== "string" || word.length === 0)) {
        throw verificationError("EC_GENESIS_MNEMONIC_INVALID", { field });
    }
}

function validateDictionary(dictionary) {
    if (!Array.isArray(dictionary) || dictionary.length !== BIP39_DICTIONARY_SIZE
        || dictionary.some((word) => typeof word !== "string" || word.length === 0)
        || new Set(dictionary).size !== BIP39_DICTIONARY_SIZE) {
        throw verificationError("EC_GENESIS_DICTIONARY_INVALID");
    }
    return dictionary;
}

function assertTime(value, field) {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw verificationError("EC_GENESIS_CLOCK_UNCERTAIN", { field });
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
        throw verificationError("EC_GENESIS_RANDOM_RANGE_INVALID");
    }
    const limit = Math.floor(0x100000000 / max) * max;
    let candidate;
    do {
        candidate = randomUint32();
        if (!Number.isSafeInteger(candidate) || candidate < 0 || candidate > 0xffffffff) {
            throw verificationError("EC_GENESIS_RANDOM_SOURCE_INVALID");
        }
    } while (candidate >= limit);
    return candidate % max;
}

function pickDistinct(count, upperBound, randomUint32) {
    const selected = new Set();
    while (selected.size < count) {
        selected.add(randomBelow(upperBound, randomUint32));
    }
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

function clonePrompt(prompt) {
    return Object.freeze({
        index: prompt.index,
        choices: Object.freeze([...prompt.choices]),
    });
}

/**
 * Phase 1 Genesis verification. The active mnemonic and expected answers stay
 * in this Worker-owned authority; the Main Thread receives only ephemeral
 * display words and prompt choices, never an answer map.
 */
export class GenesisVerificationSession {
    #workerWords;

    #dictionary;

    #randomUint32;

    #onFoolproofReset;

    #uiWords = null;

    #prompts = [];

    #answers = [];

    #phase = "idle";

    #exportEvents = 0;

    #readingStartedAt = null;

    #readingElapsedMs = 0;

    #lastNow = 0;

    #timerPaused = false;

    #nodeDestroyed = false;

    #workerBufferZeroized = false;

    #uiBufferZeroized = false;

    #resetRequested = false;

    #sessionId;

    constructor({ mnemonic, dictionary, randomUint32 = secureRandomUint32, nowMs = Date.now(), onFoolproofReset, sessionId = 1 } = {}) {
        assertWords(mnemonic, "mnemonic");
        this.#dictionary = validateDictionary(dictionary);
        if (mnemonic.some((word) => !this.#dictionary.includes(word))) {
            throw verificationError("EC_GENESIS_MNEMONIC_NOT_IN_DICTIONARY");
        }
        if (typeof randomUint32 !== "function") {
            throw verificationError("EC_GENESIS_RANDOM_SOURCE_INVALID");
        }
        if (onFoolproofReset !== undefined && typeof onFoolproofReset !== "function") {
            throw verificationError("EC_GENESIS_RESET_CALLBACK_INVALID");
        }
        if (!Number.isSafeInteger(sessionId) || sessionId <= 0) {
            throw verificationError("EC_GENESIS_SESSION_ID_INVALID");
        }
        this.#workerWords = [...mnemonic];
        this.#randomUint32 = randomUint32;
        this.#onFoolproofReset = onFoolproofReset ?? (() => {});
        this.#sessionId = sessionId;
        this.#lastNow = assertTime(nowMs, "nowMs");
    }

    #assertClock(nowMs) {
        assertTime(nowMs, "nowMs");
        if (nowMs < this.#lastNow) {
            throw verificationError("EC_GENESIS_CLOCK_UNCERTAIN");
        }
        this.#lastNow = nowMs;
    }

    #accumulateReading(nowMs) {
        this.#assertClock(nowMs);
        if (this.#readingStartedAt !== null) {
            this.#readingElapsedMs += nowMs - this.#readingStartedAt;
            this.#readingStartedAt = null;
        }
    }

    #buildPrompts() {
        const indices = pickDistinct(QUIZ_QUESTION_COUNT, MNEMONIC_WORD_COUNT, this.#randomUint32);
        this.#prompts = [];
        this.#answers = [];
        for (const index of indices) {
            const correct = this.#workerWords[index];
            const excluded = new Set([correct]);
            const choices = [correct];
            while (choices.length < QUIZ_CHOICE_COUNT) {
                const candidate = this.#dictionary[randomBelow(this.#dictionary.length, this.#randomUint32)];
                if (!excluded.has(candidate)) {
                    excluded.add(candidate);
                    choices.push(candidate);
                }
            }
            for (let cursor = choices.length - 1; cursor > 0; cursor -= 1) {
                const swap = randomBelow(cursor + 1, this.#randomUint32);
                [choices[cursor], choices[swap]] = [choices[swap], choices[cursor]];
            }
            this.#prompts.push({ index, choices });
            this.#answers.push(correct);
        }
    }

    #zeroizeAndDestroy() {
        if (Array.isArray(this.#workerWords)) this.#workerWords.fill(null);
        if (Array.isArray(this.#uiWords)) this.#uiWords.fill(null);
        this.#prompts = [];
        this.#answers = [];
        this.#workerBufferZeroized = true;
        this.#uiBufferZeroized = true;
        this.#nodeDestroyed = true;
        this.#timerPaused = true;
        this.#readingStartedAt = null;
    }

    #failVerification() {
        this.#zeroizeAndDestroy();
        this.#phase = "failed";
        this.#resetRequested = true;
        this.#onFoolproofReset(Object.freeze({
            code: "EC_MNEMONIC_VERIFICATION_FAILED",
            phase: "genesis",
            sessionId: this.#sessionId,
        }));
        return Object.freeze({
            passed: false,
            event: "EC_MNEMONIC_VERIFICATION_FAILED",
            resetRequired: true,
            exportEvents: this.#exportEvents,
        });
    }

    startExport(nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        if (this.#phase !== "idle") {
            throw verificationError("EC_GENESIS_SESSION_STATE_INVALID");
        }
        this.#phase = "reading";
        this.#exportEvents = 1;
        this.#readingStartedAt = nowMs;
        this.#timerPaused = false;
        this.#uiWords = [...this.#workerWords];
        return Object.freeze({
            phase: "reading",
            words: Object.freeze([...this.#uiWords]),
            readingCapMs: READING_CAP_MS,
            exportEvents: this.#exportEvents,
        });
    }

    acknowledgeWrittenDown(nowMs = this.#lastNow) {
        if (this.#phase !== "reading") {
            throw verificationError("EC_GENESIS_SESSION_STATE_INVALID");
        }
        this.#accumulateReading(nowMs);
        this.#buildPrompts();
        this.#phase = "quiz";
        this.#timerPaused = true;
        return Object.freeze({
            phase: "quiz",
            exportEvents: this.#exportEvents,
            timerPaused: true,
        });
    }

    backOutOfQuiz(nowMs = this.#lastNow) {
        if (this.#phase !== "quiz") {
            throw verificationError("EC_GENESIS_SESSION_STATE_INVALID");
        }
        this.#assertClock(nowMs);
        this.#phase = "reading";
        this.#timerPaused = false;
        this.#readingStartedAt = nowMs;
        return Object.freeze({
            phase: "reading",
            exportEvents: this.#exportEvents,
            timerPaused: false,
        });
    }

    prompts() {
        if (this.#phase !== "quiz") {
            throw verificationError("EC_GENESIS_SESSION_STATE_INVALID");
        }
        return Object.freeze(this.#prompts.map(clonePrompt));
    }

    submitAnswers(answers) {
        if (this.#phase !== "quiz") {
            throw verificationError("EC_GENESIS_SESSION_STATE_INVALID");
        }
        const validShape = Array.isArray(answers) && answers.length === QUIZ_QUESTION_COUNT;
        const passed = validShape && answers.every((answer, questionIndex) =>
            constantTimeStringEqual(answer, this.#answers[questionIndex]));
        if (!passed) return this.#failVerification();
        this.#zeroizeAndDestroy();
        this.#phase = "passed";
        return Object.freeze({
            passed: true,
            event: "MNEMONIC_VERIFICATION_PASSED",
            resetRequired: false,
            exportEvents: this.#exportEvents,
        });
    }

    snapshot(nowMs = this.#lastNow) {
        assertTime(nowMs, "nowMs");
        if (nowMs < this.#lastNow) throw verificationError("EC_GENESIS_CLOCK_UNCERTAIN");
        this.#lastNow = nowMs;
        const projectedReadingMs = this.#readingStartedAt === null
            ? this.#readingElapsedMs
            : this.#readingElapsedMs + (nowMs - this.#readingStartedAt);
        return Object.freeze({
            phase: this.#phase,
            exportEvents: this.#exportEvents,
            readingElapsedMs: projectedReadingMs,
            readingCapExceeded: projectedReadingMs > READING_CAP_MS,
            timerPaused: this.#timerPaused,
            nodeDestroyed: this.#nodeDestroyed,
            workerBufferZeroized: this.#workerBufferZeroized,
            uiBufferZeroized: this.#uiBufferZeroized,
            resetRequested: this.#resetRequested,
        });
    }
}

export const GENESIS_MNEMONIC_WORD_COUNT = MNEMONIC_WORD_COUNT;
export const GENESIS_QUIZ_QUESTION_COUNT = QUIZ_QUESTION_COUNT;
export const GENESIS_QUIZ_CHOICE_COUNT = QUIZ_CHOICE_COUNT;
export const GENESIS_READING_CAP_MS = READING_CAP_MS;
export const GENESIS_BIP39_DICTIONARY_SIZE = BIP39_DICTIONARY_SIZE;
