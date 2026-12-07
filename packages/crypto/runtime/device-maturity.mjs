const MATURITY_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
const RESET_TRIGGERS = new Set([
    "layer1_credential_reset",
    "device_anomaly",
    "identity_rebind",
]);
const GENESIS_EXCEPTIONS = new Set([
    "account_genesis",
    "rk_import",
    "tcr_completion",
]);
const RESTRICTED_OPERATIONS = new Set([
    "mnemonic_audit",
    "ephemeral_export",
    "recovery_key_rotation",
]);

function maturityError(code, fields = {}) {
    return Object.assign(new Error(code), { code, ...fields });
}

function timestamp(value, field) {
    if (!Number.isSafeInteger(value) || value < 0) {
        throw maturityError("EC_DEVICE_MATURITY_STATE_UNCERTAIN", { field });
    }
    return value;
}

function nullableTimestamp(value, field) {
    if (value === null) return null;
    return timestamp(value, field);
}

function validateState(state) {
    if (state === null || typeof state !== "object") {
        throw maturityError("EC_DEVICE_MATURITY_STATE_UNCERTAIN");
    }
    const registeredAtMs = timestamp(state.registeredAtMs, "registeredAtMs");
    const lastAuthenticatedAtMs = nullableTimestamp(state.lastAuthenticatedAtMs, "lastAuthenticatedAtMs");
    const firstSecondTierAuthAtMs = nullableTimestamp(state.firstSecondTierAuthAtMs, "firstSecondTierAuthAtMs");
    if (lastAuthenticatedAtMs !== null && lastAuthenticatedAtMs < registeredAtMs) {
        throw maturityError("EC_DEVICE_MATURITY_STATE_UNCERTAIN", { field: "lastAuthenticatedAtMs" });
    }
    if (firstSecondTierAuthAtMs !== null && firstSecondTierAuthAtMs < registeredAtMs) {
        throw maturityError("EC_DEVICE_MATURITY_STATE_UNCERTAIN", { field: "firstSecondTierAuthAtMs" });
    }
    if (state.genesisException !== null && !GENESIS_EXCEPTIONS.has(state.genesisException)) {
        throw maturityError("EC_DEVICE_MATURITY_STATE_UNCERTAIN", { field: "genesisException" });
    }
    return {
        registeredAtMs,
        lastAuthenticatedAtMs,
        firstSecondTierAuthAtMs,
        genesisException: state.genesisException ?? null,
    };
}

/**
 * Deterministic implementation of the §4.4.1 device maturity gate.
 * This module owns only maturity/provisional decisions; runtime integrity,
 * device identity and step-up presence remain separate objective pillars.
 */
export class DeviceMaturityGate {
    constructor({ registeredAtMs, nowMs = Date.now(), genesisException = null } = {}) {
        const state = validateState({
            registeredAtMs,
            lastAuthenticatedAtMs: null,
            firstSecondTierAuthAtMs: null,
            genesisException,
        });
        this.state = state;
        this._assertClock(nowMs);
    }

    static fromSnapshot(snapshot, nowMs = Date.now()) {
        const gate = Object.create(DeviceMaturityGate.prototype);
        gate.state = validateState(snapshot);
        gate._assertClock(nowMs);
        return gate;
    }

    _assertClock(nowMs) {
        timestamp(nowMs, "nowMs");
        if (nowMs < this.state.registeredAtMs
            || (this.state.lastAuthenticatedAtMs !== null && nowMs < this.state.lastAuthenticatedAtMs)) {
            throw maturityError("EC_DEVICE_MATURITY_CLOCK_UNCERTAIN");
        }
    }

    _setAuthTime(atMs) {
        timestamp(atMs, "atMs");
        this._assertClock(atMs);
        this.state.lastAuthenticatedAtMs = atMs;
    }

    recordLayer1Authentication(atMs) {
        this._setAuthTime(atMs);
        return this.snapshot(atMs);
    }

    recordSecondTierAuthentication(atMs) {
        this._setAuthTime(atMs);
        if (this.state.firstSecondTierAuthAtMs === null) {
            this.state.firstSecondTierAuthAtMs = atMs;
        }
        return this.snapshot(atMs);
    }

    reset(trigger, atMs) {
        if (!RESET_TRIGGERS.has(trigger)) {
            throw maturityError("EC_DEVICE_MATURITY_RESET_TRIGGER_INVALID", { trigger });
        }
        timestamp(atMs, "atMs");
        this.state = {
            registeredAtMs: atMs,
            lastAuthenticatedAtMs: atMs,
            firstSecondTierAuthAtMs: null,
            genesisException: null,
        };
        return this.snapshot(atMs);
    }

    isMature(atMs = Date.now()) {
        this._assertClock(atMs);
        const genesisPromotion = this.state.genesisException !== null;
        const elapsed = this.state.lastAuthenticatedAtMs === null
            ? -1
            : this.state.lastAuthenticatedAtMs - this.state.registeredAtMs;
        const standardPromotion = elapsed >= MATURITY_WINDOW_MS
            && this.state.firstSecondTierAuthAtMs !== null;
        return genesisPromotion || standardPromotion;
    }

    authorize(operation, atMs = Date.now()) {
        if (typeof operation !== "string") {
            throw maturityError("EC_DEVICE_MATURITY_OPERATION_UNKNOWN");
        }
        if (operation !== "ordinary_layer1" && !RESTRICTED_OPERATIONS.has(operation)) {
            throw maturityError("EC_DEVICE_MATURITY_OPERATION_UNKNOWN", { operation });
        }
        const mature = this.isMature(atMs);
        if (!mature && RESTRICTED_OPERATIONS.has(operation)) {
            throw maturityError("EC_DEVICE_MATURITY_PROVISIONAL", {
                operation,
                registeredAtMs: this.state.registeredAtMs,
                firstSecondTierAuthAtMs: this.state.firstSecondTierAuthAtMs,
            });
        }
        return {
            authorized: true,
            maturity: mature ? "authorized" : "provisional",
            operation,
        };
    }

    snapshot(atMs = Date.now()) {
        const mature = this.isMature(atMs);
        return Object.freeze({
            ...this.state,
            maturity: mature ? "authorized" : "provisional",
            restrictedOperations: [...RESTRICTED_OPERATIONS],
        });
    }
}

export const DEVICE_MATURITY_WINDOW_MS = MATURITY_WINDOW_MS;
export const DEVICE_MATURITY_RESET_TRIGGERS = Object.freeze([...RESET_TRIGGERS]);
export const DEVICE_MATURITY_GENESIS_EXCEPTIONS = Object.freeze([...GENESIS_EXCEPTIONS]);
