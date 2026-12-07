import { createHmac, timingSafeEqual } from "node:crypto";

const TOTP_MODULUS = 1_000_000;

function stepBytes(step) {
    if (typeof step !== "bigint" || step < 0n || step > 0xffffffffffffffffn) {
        throw new RangeError("TOTP step is outside uint64");
    }
    const bytes = Buffer.alloc(8);
    bytes.writeBigUInt64BE(step);
    return bytes;
}

export function generateTotpCode(secret, step) {
    if (!Buffer.isBuffer(secret) || secret.length !== 20) {
        throw new TypeError("TOTP secret must be 160 bits");
    }
    const digest = createHmac("sha256", secret).update(stepBytes(step)).digest();
    const offset = digest[digest.length - 1] & 0x0f;
    const binary = (digest.readUInt32BE(offset) & 0x7fffffff) % TOTP_MODULUS;
    return String(binary).padStart(6, "0");
}

export function matchingTotpSteps({ code, secret, databaseNowMs }) {
    if (typeof code !== "string" || !/^\d{6}$/.test(code)) {
        return [];
    }
    if (!Buffer.isBuffer(secret) || secret.length !== 20) {
        return [];
    }
    const currentStep = databaseNowMs / 30_000n;
    const supplied = Buffer.from(code, "ascii");
    const matches = [];
    for (const offset of [-1n, 0n, 1n]) {
        const candidateStep = currentStep + offset;
        if (candidateStep < 0n) {
            continue;
        }
        const candidate = Buffer.from(generateTotpCode(secret, candidateStep), "ascii");
        if (timingSafeEqual(candidate, supplied)) {
            matches.push(candidateStep);
        }
    }
    return matches;
}
