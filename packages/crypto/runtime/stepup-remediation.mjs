import { webcrypto } from "node:crypto";

import {
    GENESIS_BIP39_DICTIONARY_SIZE,
    GenesisVerificationSession,
} from "./genesis-verification.mjs";

const MNEMONIC_WORD_COUNT = 24;
const OPTION_REVIEW = "review_existing_key";
const OPTION_ROTATION = "recovery_key_rotation";
const REMEDIATION_OPTIONS = Object.freeze([OPTION_REVIEW, OPTION_ROTATION]);
const EXPORT_EVENT = "KEY_EXPORT_VIEWED";
const ROTATION_EVENT = "KEY_ROTATION_BROADCAST";
const REVIEW_FAILURE_CODE = "EC_MNEMONIC_VERIFICATION_FAILED";
const REVIEW_FAILURE_MEANING = "existing-key review failed; no reset performed";
const EXPORT_TRIGGER_REASON = "step_up_remediation";
const DEFAULT_BIOMETRIC_FRESHNESS_MS = 60 * 1000;

function stepUpError(code, fields = {}) {
    return Object.assign(new Error(code), { code, ...fields });
}

function assertTime(value, field) {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw stepUpError("EC_STEPUP_REMEDIATION_CLOCK_UNCERTAIN", { field });
    }
    return value;
}

function validateDictionary(dictionary) {
    if (!Array.isArray(dictionary)
        || dictionary.length !== GENESIS_BIP39_DICTIONARY_SIZE
        || dictionary.some((word) => typeof word !== "string" || word.length === 0)
        || new Set(dictionary).size !== GENESIS_BIP39_DICTIONARY_SIZE) {
        throw stepUpError("EC_STEPUP_REMEDIATION_DICTIONARY_INVALID");
    }
    return [...dictionary];
}

function validateMnemonic(mnemonic, dictionary) {
    if (!Array.isArray(mnemonic)
        || mnemonic.length !== MNEMONIC_WORD_COUNT
        || mnemonic.some((word) => typeof word !== "string" || !dictionary.includes(word))) {
        throw stepUpError("EC_STEPUP_REMEDIATION_MNEMONIC_INVALID");
    }
    return [...mnemonic];
}

/**
 * Pillars 1 and 2 of the §4.4.1 Authorized Trusted Device test. Pillar 4
 * (step-up user presence) is deliberately NOT read from this attestation:
 * §4.4.1 Phase 3 requires a freshly repeated OS-level biometric check per
 * attempt, so a standing `stepUpPresence` flag must never substitute for it.
 */
function validateTrustedDevice(trustedDevice) {
    if (trustedDevice === null || typeof trustedDevice !== "object"
        || trustedDevice.runtimeIntegrity !== true
        || trustedDevice.cryptographicIdentity !== true) {
        throw stepUpError("EC_STEPUP_REMEDIATION_DEVICE_UNAUTHORIZED");
    }
}

function validateSecondTier(secondTier) {
    if (secondTier === null || typeof secondTier !== "object"
        || typeof secondTier.configured !== "boolean"
        || typeof secondTier.verify !== "function"
        || (secondTier.cancellationPendingUntilMs !== null
            && !Number.isSafeInteger(secondTier.cancellationPendingUntilMs))) {
        throw stepUpError("EC_STEPUP_REMEDIATION_SECOND_TIER_CONFIG_INVALID");
    }
    return {
        configured: secondTier.configured,
        cancellationPendingUntilMs: secondTier.cancellationPendingUntilMs ?? null,
        verify: secondTier.verify,
    };
}

function requiredIdentifier(value, field) {
    if (typeof value !== "string" || value.length === 0) {
        throw stepUpError("EC_STEPUP_REMEDIATION_IDENTITY_INVALID", { field });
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
        throw stepUpError("EC_STEPUP_REMEDIATION_RANDOM_RANGE_INVALID");
    }
    const limit = Math.floor(0x100000000 / max) * max;
    let candidate;
    do {
        candidate = randomUint32();
        if (!Number.isSafeInteger(candidate) || candidate < 0 || candidate > 0xffffffff) {
            throw stepUpError("EC_STEPUP_REMEDIATION_RANDOM_SOURCE_INVALID");
        }
    } while (candidate >= limit);
    return candidate % max;
}

/**
 * §4.4.1 Phase 3 Step-Up Remediation authority.
 *
 * Entered only from a genuine Phase 2 remediation-required block. Each attempt
 * requires a freshly re-entered 2nd-Tier Password (§4.7) and a separately
 * repeated OS-level biometric check; neither factor substitutes for the other.
 * After both succeed the user takes exactly one of two forks: reopen the §4.4
 * Ephemeral Export View to review the existing 24 words and repeat the Phase 1
 * quiz, or trigger §6.1 Recovery Key Normal Rotation.
 *
 * A repeated option 1 quiz failure destroys only the temporary review material.
 * It never mutates the active `RK.private`, DID or Recovery Key, never
 * generates a new mnemonic, and never invokes the Foolproof Reset Rule.
 */
export class StepUpRemediationController {
    #auditSession;

    #dictionary;

    #activeMnemonic;

    #maturityGate;

    #secondTier;

    #randomUint32;

    #biometricFreshnessMs;

    #accountId;

    #deviceId;

    #subjectUser;

    #roomsAffectedCount;

    #did;

    #ticket;

    #onEvent;

    #lastNow;

    #phase = "entry";

    #attempt = 0;

    #secondTierChallenge = null;

    #biometricChallenge = null;

    #secondTierAttempt = 0;

    #biometricAttempt = 0;

    #chosenOption = null;

    #reviewSession = null;

    #reviewFailures = 0;

    #rotations = 0;

    constructor({
        auditSession,
        mnemonic,
        dictionary,
        maturityGate,
        trustedDevice,
        secondTier,
        did,
        accountId,
        deviceId,
        subjectUser = null,
        roomsAffectedCount = 0,
        biometricFreshnessMs = DEFAULT_BIOMETRIC_FRESHNESS_MS,
        randomUint32 = secureRandomUint32,
        nowMs = Date.now(),
        onEvent,
    } = {}) {
        this.#dictionary = validateDictionary(dictionary);
        this.#activeMnemonic = validateMnemonic(mnemonic, this.#dictionary);
        if (maturityGate === null || typeof maturityGate?.authorize !== "function"
            || typeof maturityGate?.snapshot !== "function") {
            throw stepUpError("EC_STEPUP_REMEDIATION_MATURITY_GATE_INVALID");
        }
        if (auditSession === null || typeof auditSession?.snapshot !== "function"
            || typeof auditSession?.openRemediation !== "function"
            || typeof auditSession?.clearRemediationBlock !== "function") {
            throw stepUpError("EC_STEPUP_REMEDIATION_AUDIT_SESSION_INVALID");
        }
        validateTrustedDevice(trustedDevice);
        this.#secondTier = validateSecondTier(secondTier);
        if (typeof randomUint32 !== "function") {
            throw stepUpError("EC_STEPUP_REMEDIATION_RANDOM_SOURCE_INVALID");
        }
        if (!Number.isSafeInteger(biometricFreshnessMs) || biometricFreshnessMs <= 0) {
            throw stepUpError("EC_STEPUP_REMEDIATION_BIOMETRIC_WINDOW_INVALID");
        }
        if (!Number.isSafeInteger(roomsAffectedCount) || roomsAffectedCount < 0) {
            throw stepUpError("EC_STEPUP_REMEDIATION_IDENTITY_INVALID", { field: "roomsAffectedCount" });
        }
        if (onEvent !== undefined && typeof onEvent !== "function") {
            throw stepUpError("EC_STEPUP_REMEDIATION_CALLBACK_INVALID");
        }
        this.#did = requiredIdentifier(did, "did");
        this.#accountId = requiredIdentifier(accountId, "accountId");
        this.#deviceId = requiredIdentifier(deviceId, "deviceId");
        this.#subjectUser = subjectUser === null
            ? this.#accountId
            : requiredIdentifier(subjectUser, "subjectUser");
        this.#roomsAffectedCount = roomsAffectedCount;
        this.#maturityGate = maturityGate;
        this.#auditSession = auditSession;
        this.#randomUint32 = randomUint32;
        this.#biometricFreshnessMs = biometricFreshnessMs;
        this.#onEvent = onEvent ?? (() => {});
        this.#lastNow = assertTime(nowMs, "nowMs");
        // Fail closed unless a real Phase 2 failure block is in force. This is
        // the state-consistency guard: Phase 3 exists only "after audit
        // failure", so a structurally valid request against a healthy audit
        // schedule must never mint a release capability.
        this.#ticket = auditSession.openRemediation(this.#lastNow);
    }

    #assertClock(nowMs) {
        assertTime(nowMs, "nowMs");
        if (nowMs < this.#lastNow) throw stepUpError("EC_STEPUP_REMEDIATION_CLOCK_UNCERTAIN");
        this.#lastNow = nowMs;
        return nowMs;
    }

    #assertActionable() {
        if (this.#phase === "cleared") {
            throw stepUpError("EC_STEPUP_REMEDIATION_NOT_APPLICABLE", { phase: this.#phase });
        }
    }

    #assertPhase(expected) {
        if (this.#phase !== expected) {
            throw stepUpError("EC_STEPUP_REMEDIATION_STATE_INVALID", { phase: this.#phase });
        }
    }

    #emit(event) {
        this.#onEvent(event);
    }

    #issueChallenge(label) {
        const high = randomBelow(0x100000000, this.#randomUint32).toString(16).padStart(8, "0");
        const low = randomBelow(0x100000000, this.#randomUint32).toString(16).padStart(8, "0");
        return `${label}-${this.#attempt}-${high}${low}`;
    }

    #generateMnemonic() {
        return Array.from({ length: MNEMONIC_WORD_COUNT }, () =>
            this.#dictionary[randomBelow(this.#dictionary.length, this.#randomUint32)]);
    }

    #deriveDid() {
        const segments = Array.from({ length: 4 }, () =>
            randomBelow(0x100000000, this.#randomUint32).toString(16).padStart(8, "0"));
        return `did:epo:${segments.join("")}`;
    }

    #authorizeOperation(operation, nowMs) {
        let maturity;
        try {
            this.#maturityGate.authorize(operation, nowMs);
            maturity = this.#maturityGate.snapshot(nowMs);
        } catch (error) {
            if (error?.code === "EC_DEVICE_MATURITY_PROVISIONAL") {
                throw stepUpError("EC_STEPUP_REMEDIATION_DEVICE_UNAUTHORIZED", { operation });
            }
            throw error;
        }
        if (maturity.maturity !== "authorized") {
            throw stepUpError("EC_STEPUP_REMEDIATION_DEVICE_UNAUTHORIZED", { operation });
        }
        return maturity;
    }

    /**
     * Returns to the Phase 3 entry point. Every factor recorded for the
     * abandoned attempt is discarded so a later review is a new step-up
     * request rather than a continuation of a cached unlock.
     */
    #returnToEntryPoint() {
        this.#secondTierChallenge = null;
        this.#biometricChallenge = null;
        this.#secondTierAttempt = 0;
        this.#biometricAttempt = 0;
        this.#chosenOption = null;
        this.#reviewSession = null;
        this.#phase = "entry";
    }

    beginStepUp(nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#assertActionable();
        // A fresh step-up request may supersede an unfinished authentication,
        // but never an open Ephemeral Export View: that view must terminate
        // through its own zeroization sequence first.
        if (this.#phase !== "entry" && this.#phase !== "authenticating") {
            throw stepUpError("EC_STEPUP_REMEDIATION_STATE_INVALID", { phase: this.#phase });
        }
        this.#attempt += 1;
        this.#secondTierAttempt = 0;
        this.#biometricAttempt = 0;
        this.#chosenOption = null;
        this.#reviewSession = null;
        this.#phase = "authenticating";
        this.#secondTierChallenge = this.#issueChallenge("second-tier");
        this.#biometricChallenge = this.#issueChallenge("biometric");
        return Object.freeze({
            phase: "authenticating",
            attempt: this.#attempt,
            secondTierChallenge: this.#secondTierChallenge,
            biometricChallenge: this.#biometricChallenge,
            biometricFreshnessMs: this.#biometricFreshnessMs,
        });
    }

    submitSecondTierPassword({ challenge, password } = {}, nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#assertActionable();
        this.#assertPhase("authenticating");
        if (this.#secondTier.configured !== true) {
            throw stepUpError("EC_SECOND_TIER_PASSWORD_REQUIRED");
        }
        const pendingUntil = this.#secondTier.cancellationPendingUntilMs;
        if (pendingUntil !== null && nowMs < pendingUntil) {
            throw stepUpError("EC_SECOND_TIER_PASSWORD_COOLDOWN", {
                cancellationPendingUntilMs: pendingUntil,
            });
        }
        if (typeof challenge !== "string" || this.#secondTierChallenge === null
            || challenge !== this.#secondTierChallenge) {
            throw stepUpError("EC_STEPUP_REMEDIATION_CHALLENGE_INVALID", {
                factor: "second_tier_password",
            });
        }
        // Single use: consumed whether or not the credential verifies, so a
        // failed entry cannot be retried against the same challenge.
        this.#secondTierChallenge = null;
        if (typeof password !== "string" || this.#secondTier.verify(password) !== true) {
            throw stepUpError("EC_SECOND_TIER_PASSWORD_INVALID");
        }
        this.#secondTierAttempt = this.#attempt;
        return Object.freeze({
            factor: "second_tier_password",
            verified: true,
            attempt: this.#attempt,
        });
    }

    submitBiometric({ challenge, verifiedAtMs } = {}, nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#assertActionable();
        this.#assertPhase("authenticating");
        if (typeof challenge !== "string" || this.#biometricChallenge === null
            || challenge !== this.#biometricChallenge) {
            throw stepUpError("EC_STEPUP_REMEDIATION_CHALLENGE_INVALID", { factor: "os_biometric" });
        }
        this.#biometricChallenge = null;
        if (!Number.isSafeInteger(verifiedAtMs) || verifiedAtMs > nowMs
            || verifiedAtMs < nowMs - this.#biometricFreshnessMs) {
            throw stepUpError("EC_STEPUP_REMEDIATION_BIOMETRIC_STALE", {
                freshnessWindowMs: this.#biometricFreshnessMs,
            });
        }
        this.#biometricAttempt = this.#attempt;
        return Object.freeze({ factor: "os_biometric", verified: true, attempt: this.#attempt });
    }

    chooseRemediation(option, nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#assertActionable();
        this.#assertPhase("authenticating");
        // Authorization is evaluated before the requested option is even
        // inspected, so an unauthenticated caller learns nothing from the
        // error it receives.
        const secondTierVerified = this.#attempt > 0 && this.#secondTierAttempt === this.#attempt;
        const biometricVerified = this.#attempt > 0 && this.#biometricAttempt === this.#attempt;
        if (!secondTierVerified || !biometricVerified) {
            throw stepUpError("EC_STEPUP_REMEDIATION_FACTORS_INCOMPLETE", {
                secondTierPasswordVerified: secondTierVerified,
                osBiometricVerified: biometricVerified,
            });
        }
        if (typeof option !== "string" || !REMEDIATION_OPTIONS.includes(option)) {
            throw stepUpError("EC_STEPUP_REMEDIATION_OPTION_INVALID");
        }
        return option === OPTION_REVIEW
            ? this.#openExistingKeyReview(nowMs)
            : this.#rotateRecoveryKey(nowMs);
    }

    #openExistingKeyReview(nowMs) {
        if (this.#activeMnemonic === null) {
            throw stepUpError("EC_STEPUP_REMEDIATION_STATE_INVALID", { phase: this.#phase });
        }
        const maturity = this.#authorizeOperation("ephemeral_export", nowMs);
        const session = new GenesisVerificationSession({
            mnemonic: this.#activeMnemonic,
            dictionary: this.#dictionary,
            randomUint32: this.#randomUint32,
            nowMs,
            sessionId: this.#attempt,
            // onFoolproofReset is deliberately not wired: §4.4.1 forbids the
            // Foolproof Reset Rule while reviewing an already-active
            // Recovery Key under Phase 3 option 1.
        });
        const view = session.startExport(nowMs);
        this.#reviewSession = session;
        this.#chosenOption = OPTION_REVIEW;
        this.#phase = "reviewing_export";
        this.#emit(Object.freeze({
            event: EXPORT_EVENT,
            actor_account_id: this.#accountId,
            device_id: this.#deviceId,
            trigger_reason: EXPORT_TRIGGER_REASON,
            maturity_status: maturity.maturity,
        }));
        return Object.freeze({
            phase: "reviewing_export",
            option: OPTION_REVIEW,
            attempt: this.#attempt,
            words: view.words,
            readingCapMs: view.readingCapMs,
            exportEvents: view.exportEvents,
        });
    }

    #rotateRecoveryKey(nowMs) {
        this.#authorizeOperation("recovery_key_rotation", nowMs);
        const previousDid = this.#did;
        const rotatedMnemonic = this.#generateMnemonic();
        const newDid = this.#deriveDid();
        if (newDid === previousDid) {
            rotatedMnemonic.fill(null);
            throw stepUpError("EC_STEPUP_REMEDIATION_DID_COLLISION");
        }
        let cleared;
        try {
            cleared = this.#auditSession.clearRemediationBlock(
                this.#ticket,
                { rotatedMnemonic },
                nowMs,
            );
        } catch (error) {
            rotatedMnemonic.fill(null);
            this.#returnToEntryPoint();
            throw error;
        }
        // The audit authority holds its own copy of the rotated words. This
        // controller retains no plaintext of the new Recovery Key: its own
        // Phase 1 display and backup flow is outside this clause.
        rotatedMnemonic.fill(null);
        this.#activeMnemonic.fill(null);
        this.#activeMnemonic = null;
        this.#ticket = null;
        this.#did = newDid;
        this.#chosenOption = OPTION_ROTATION;
        this.#rotations += 1;
        this.#phase = "cleared";
        this.#emit(Object.freeze({
            event: ROTATION_EVENT,
            subject_user: this.#subjectUser,
            rooms_affected_count: this.#roomsAffectedCount,
        }));
        return Object.freeze({
            passed: true,
            option: OPTION_ROTATION,
            attempt: this.#attempt,
            recoveryKeyRotated: true,
            previousDid,
            newDid,
            migrationTombstone: Object.freeze({
                previousDid,
                newDid,
                issuedAtMs: nowMs,
                previousPaperBackupInvalidated: true,
            }),
            previousPaperBackupInvalidated: true,
            exportViewOpened: false,
            auditBlockCleared: cleared.remediationCleared === true,
            mnemonicEpoch: cleared.mnemonicEpoch,
            nextAuditDueAtMs: cleared.nextDueAtMs,
        });
    }

    acknowledgeWrittenDown(nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#assertActionable();
        this.#assertPhase("reviewing_export");
        const result = this.#reviewSession.acknowledgeWrittenDown(nowMs);
        this.#phase = "reviewing_quiz";
        return Object.freeze({
            phase: "reviewing_quiz",
            timerPaused: result.timerPaused,
            exportEvents: result.exportEvents,
        });
    }

    reviewPrompts() {
        this.#assertActionable();
        this.#assertPhase("reviewing_quiz");
        return this.#reviewSession.prompts();
    }

    submitReviewAnswers(answers, nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        this.#assertActionable();
        this.#assertPhase("reviewing_quiz");
        const session = this.#reviewSession;
        const outcome = session.submitAnswers(answers);
        const terminal = session.snapshot(nowMs);
        // §4.4: termination is complete only once both the Worker-side and the
        // UI-side zeroization acknowledgements, plus node destruction, succeed.
        const terminationComplete = terminal.workerBufferZeroized === true
            && terminal.uiBufferZeroized === true
            && terminal.nodeDestroyed === true;
        this.#reviewSession = null;
        if (outcome.passed !== true) {
            this.#reviewFailures += 1;
            this.#returnToEntryPoint();
            this.#emit(Object.freeze({
                code: REVIEW_FAILURE_CODE,
                meaning: REVIEW_FAILURE_MEANING,
                phase: "step_up_remediation_option_1",
            }));
            // Deliberately omits the Phase 1 `resetRequired` field: surfacing
            // the reviewed session's reset request would instruct the caller to
            // rotate an active Recovery Key that §4.4.1 requires be preserved.
            return Object.freeze({
                passed: false,
                option: OPTION_REVIEW,
                code: REVIEW_FAILURE_CODE,
                meaning: REVIEW_FAILURE_MEANING,
                resetPerformed: false,
                foolproofResetInvoked: false,
                mnemonicRegenerated: false,
                recoveryKeyPreserved: true,
                activeDid: this.#did,
                auditBlockCleared: false,
                returnedToPhase3EntryPoint: true,
                freshFactorsRequired: true,
                terminationComplete,
                reviewFailures: this.#reviewFailures,
            });
        }
        let cleared;
        try {
            cleared = this.#auditSession.clearRemediationBlock(this.#ticket, {}, nowMs);
        } catch (error) {
            this.#returnToEntryPoint();
            throw error;
        }
        this.#ticket = null;
        this.#phase = "cleared";
        return Object.freeze({
            passed: true,
            option: OPTION_REVIEW,
            attempt: this.#attempt,
            auditBlockCleared: cleared.remediationCleared === true,
            recoveryKeyRotated: false,
            mnemonicRegenerated: false,
            foolproofResetInvoked: false,
            activeDid: this.#did,
            mnemonicEpoch: cleared.mnemonicEpoch,
            terminationComplete,
            nextAuditDueAtMs: cleared.nextDueAtMs,
        });
    }

    snapshot(nowMs = this.#lastNow) {
        this.#assertClock(nowMs);
        return Object.freeze({
            phase: this.#phase,
            attempt: this.#attempt,
            secondTierPasswordVerified: this.#attempt > 0 && this.#secondTierAttempt === this.#attempt,
            osBiometricVerified: this.#attempt > 0 && this.#biometricAttempt === this.#attempt,
            chosenOption: this.#chosenOption,
            activeDid: this.#did,
            recoveryKeyRotated: this.#rotations > 0,
            reviewFailures: this.#reviewFailures,
            auditRemediationRequired: this.#auditSession.snapshot(nowMs).remediationRequired,
        });
    }
}

export const STEPUP_REMEDIATION_OPTIONS = REMEDIATION_OPTIONS;
export const STEPUP_REMEDIATION_OPTION_REVIEW = OPTION_REVIEW;
export const STEPUP_REMEDIATION_OPTION_ROTATION = OPTION_ROTATION;
export const STEPUP_REMEDIATION_EXPORT_EVENT = EXPORT_EVENT;
export const STEPUP_REMEDIATION_ROTATION_EVENT = ROTATION_EVENT;
export const STEPUP_REMEDIATION_REVIEW_FAILURE_CODE = REVIEW_FAILURE_CODE;
export const STEPUP_REMEDIATION_REVIEW_FAILURE_MEANING = REVIEW_FAILURE_MEANING;
export const STEPUP_REMEDIATION_EXPORT_TRIGGER_REASON = EXPORT_TRIGGER_REASON;
export const STEPUP_REMEDIATION_BIOMETRIC_FRESHNESS_MS = DEFAULT_BIOMETRIC_FRESHNESS_MS;
