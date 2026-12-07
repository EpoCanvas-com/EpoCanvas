import { createHmac, timingSafeEqual } from "node:crypto";

import { isInteger, parse as parseLosslessJson } from "lossless-json";

const MAX_AUTHORITY_VERSION = 9223372036854775807n;
const MAX_SAFE_EXPIRATION = BigInt(Number.MAX_SAFE_INTEGER);
// Space-separated non-empty visible-ASCII tokens (RFC 6749 §3.3 scope-token).
const SCOPE_CLAIM_PATTERN = /^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/u;
const MAX_SCOPE_CLAIM_LENGTH = 2048;

function parseIntegerLexeme(value) {
    return value
        && typeof value === "object"
        && typeof value.lexeme === "string"
        && isInteger(value.lexeme)
        ? BigInt(value.lexeme)
        : null;
}

function base64url(value) {
    return Buffer.from(value).toString("base64url");
}

export function issueAccessToken({
    accountId,
    deviceId,
    tokenVersion,
    issuerKeyring,
    expiresAtSeconds,
    scope,
}) {
    const activeKey = issuerKeyring?.active;
    if (typeof accountId !== "string"
        || typeof deviceId !== "string"
        || typeof tokenVersion !== "bigint"
        || tokenVersion < 1n
        || tokenVersion > MAX_AUTHORITY_VERSION
        || typeof activeKey?.kid !== "string"
        || activeKey.kid.length === 0
        || !Buffer.isBuffer(activeKey.secret)
        || activeKey.secret.length !== 32
        || !Number.isSafeInteger(expiresAtSeconds)) {
        throw new TypeError("invalid access-token input");
    }
    if (scope !== undefined
        && (typeof scope !== "string"
            || scope.length === 0
            || scope.length > MAX_SCOPE_CLAIM_LENGTH
            || !SCOPE_CLAIM_PATTERN.test(scope))) {
        throw new TypeError("invalid access-token scope claim");
    }
    const header = base64url(JSON.stringify({ alg: "HS256", typ: "JWT", kid: activeKey.kid }));
    const scopeField = scope === undefined ? "" : `,"scope":${JSON.stringify(scope)}`;
    const payload = `{"sub":${JSON.stringify(accountId)},"device_id":${JSON.stringify(deviceId)},"token_version":${tokenVersion},"exp":${expiresAtSeconds}${scopeField}}`;
    const encodedPayload = base64url(payload);
    const signingInput = `${header}.${encodedPayload}`;
    const signature = createHmac("sha256", activeKey.secret).update(signingInput).digest("base64url");
    return `${signingInput}.${signature}`;
}

function selectVerificationSecret(encodedHeader, issuerKeyring) {
    let header;
    try {
        header = JSON.parse(Buffer.from(encodedHeader, "base64url").toString("utf8"));
    } catch {
        return null;
    }
    if (header?.alg !== "HS256"
        || header.typ !== "JWT"
        || typeof header.kid !== "string"
        || header.kid.length === 0) {
        return null;
    }
    const keys = [issuerKeyring?.active, ...(issuerKeyring?.verifyOnly ?? [])];
    const selected = keys.find((key) => key?.kid === header.kid);
    return Buffer.isBuffer(selected?.secret) && selected.secret.length === 32
        ? selected.secret : null;
}

export function verifyAccessToken(token, issuerKeyring) {
    if (typeof token !== "string") {
        return { accepted: false, invalidToken: true };
    }
    const parts = token.split(".");
    if (parts.length !== 3) {
        return { accepted: false, invalidToken: true };
    }
    const verificationSecret = selectVerificationSecret(parts[0], issuerKeyring);
    if (verificationSecret === null) {
        return { accepted: false, invalidToken: true };
    }
    const signingInput = `${parts[0]}.${parts[1]}`;
    const expected = createHmac("sha256", verificationSecret).update(signingInput).digest();
    let supplied;
    try {
        supplied = Buffer.from(parts[2], "base64url");
    } catch {
        return { accepted: false, invalidToken: true };
    }
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
        return { accepted: false, invalidToken: true };
    }

    let payloadJson;
    try {
        payloadJson = Buffer.from(parts[1], "base64url").toString("utf8");
    } catch {
        return { accepted: false, invalidToken: true };
    }
    let payload;
    try {
        let numericOccurrence = 0;
        payload = parseLosslessJson(payloadJson, null, {
            parseNumber: (lexeme) => ({ lexeme, occurrence: numericOccurrence++ }),
        });
    } catch {
        return { accepted: false, invalidVersion: true };
    }
    const tokenVersion = parseIntegerLexeme(payload?.token_version);
    if (tokenVersion === null
        || tokenVersion < 1n
        || tokenVersion > MAX_AUTHORITY_VERSION) {
        return { accepted: false, invalidVersion: true };
    }
    const expiresAt = parseIntegerLexeme(payload.exp);
    if (typeof payload.sub !== "string"
        || typeof payload.device_id !== "string"
        || expiresAt === null
        || expiresAt > MAX_SAFE_EXPIRATION
        || expiresAt <= BigInt(Math.floor(Date.now() / 1000))) {
        return { accepted: false, invalidToken: true };
    }
    if (payload.scope !== undefined
        && (typeof payload.scope !== "string"
            || payload.scope.length === 0
            || payload.scope.length > MAX_SCOPE_CLAIM_LENGTH
            || !SCOPE_CLAIM_PATTERN.test(payload.scope))) {
        return { accepted: false, invalidToken: true };
    }
    return {
        accepted: true,
        accountId: payload.sub,
        deviceId: payload.device_id,
        tokenVersion,
        // Backward compatible: the scope key is present only when the token
        // actually carries a scope claim, so scope-less pre-v1 tokens verify
        // into the exact same result shape as before.
        ...(payload.scope !== undefined ? { scope: payload.scope } : {}),
    };
}
