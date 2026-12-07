import { readFileSync, statSync } from "node:fs";

function decodeSecret(secretBase64) {
    if (typeof secretBase64 !== "string") {
        throw new TypeError("secret must be exactly 32 bytes");
    }
    const secret = Buffer.from(secretBase64, "base64");
    if (secret.length !== 32 || secret.toString("base64") !== secretBase64) {
        throw new TypeError("secret must be exactly 32 bytes");
    }
    return secret;
}

function readKey(kid, secretBase64, { active = false } = {}) {
    if (typeof kid !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(kid)) {
        if (active && !kid) {
            throw new TypeError("active key is required");
        }
        throw new TypeError("kid must use 1-128 safe ASCII characters");
    }
    return { kid, secret: decodeSecret(secretBase64) };
}

function readIssuerKeyring({ activeKid, activeSecretBase64, verifyOnlyEntries }) {
    if (!activeKid || !activeSecretBase64) {
        throw new TypeError("active key is required");
    }
    if (!Array.isArray(verifyOnlyEntries)) {
        throw new TypeError("verify-only keys must be a JSON array");
    }
    const verifyOnly = verifyOnlyEntries.map((entry) => readKey(
        entry?.kid,
        entry?.secret_base64,
    ));
    const active = readKey(
        activeKid,
        activeSecretBase64,
        { active: true },
    );
    const kids = new Set([active.kid]);
    for (const key of verifyOnly) {
        if (kids.has(key.kid)) {
            throw new TypeError("duplicate kid");
        }
        kids.add(key.kid);
    }

    return {
        active,
        verifyOnly,
    };
}

export function readIssuerKeyringFromEnvironment(environment) {
    if (environment.M2_AAA_ISSUER_KEYRING_FILE
        && [
            environment.M2_AAA_SIGNING_ACTIVE_KID,
            environment.M2_AAA_SIGNING_ACTIVE_SECRET_BASE64,
            environment.M2_AAA_SIGNING_VERIFY_ONLY_KEYS_JSON,
        ].some((value) => value !== undefined)) {
        throw new TypeError("issuer keyring source is ambiguous");
    }
    if (environment.M2_AAA_ISSUER_KEYRING_FILE) {
        let fileMode;
        try {
            fileMode = statSync(environment.M2_AAA_ISSUER_KEYRING_FILE).mode;
        } catch {
            throw new TypeError("issuer keyring file is unavailable");
        }
        if ((fileMode & 0o077) !== 0) {
            throw new TypeError("issuer keyring file permissions are too permissive");
        }
        let fileContents;
        try {
            fileContents = readFileSync(
                environment.M2_AAA_ISSUER_KEYRING_FILE,
                "utf8",
            );
        } catch {
            throw new TypeError("issuer keyring file is unavailable");
        }
        let configuration;
        try {
            configuration = JSON.parse(fileContents);
        } catch {
            throw new TypeError("issuer keyring file JSON is malformed");
        }
        return readIssuerKeyring({
            activeKid: configuration?.active?.kid,
            activeSecretBase64: configuration?.active?.secret_base64,
            verifyOnlyEntries: configuration?.verify_only ?? [],
        });
    }

    const verifyOnlyConfiguration = environment.M2_AAA_SIGNING_VERIFY_ONLY_KEYS_JSON;
    let verifyOnlyEntries = [];
    if (verifyOnlyConfiguration !== undefined) {
        try {
            verifyOnlyEntries = JSON.parse(verifyOnlyConfiguration);
        } catch {
            throw new TypeError("verify-only keys JSON is malformed");
        }
    }
    return readIssuerKeyring({
        activeKid: environment.M2_AAA_SIGNING_ACTIVE_KID,
        activeSecretBase64: environment.M2_AAA_SIGNING_ACTIVE_SECRET_BASE64,
        verifyOnlyEntries,
    });
}
