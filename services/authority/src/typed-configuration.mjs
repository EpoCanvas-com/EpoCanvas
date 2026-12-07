import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const DEFAULT_CONFIGURATION_PATH = fileURLToPath(new URL("../syncelium.yaml", import.meta.url));
const AXIS_VALUES = Object.freeze({
    governance_profile: new Set(["full_compliance"]),
    security_posture: new Set(["standard", "elevated"]),
    hardware_profile: new Set(["constrained", "standard", "performance"]),
});
const BATCH_INTERVAL_DEFAULT_SECONDS = 3600;
const BATCH_INTERVAL_MINIMUM_SECONDS = 300;
const BATCH_INTERVAL_MAXIMUM_SECONDS = 86400;
const FANOUT_DEVICE_CAP_DEFAULT = 6;
const FANOUT_DEVICE_CAP_MINIMUM = 1;
const FANOUT_DEVICE_CAP_MAXIMUM = 16;

export class TypedConfigurationError extends Error {
    constructor(reason, code = "EC_CONFIG_INVALID") {
        super(`${code}: ${reason}`);
        this.code = code;
    }
}

function configurationError(reason, code) {
    return new TypedConfigurationError(reason, code);
}

function parseScalar(value, lineNumber) {
    const trimmed = value.trim();
    if (trimmed.length === 0) {
        throw configurationError(`missing scalar at line ${lineNumber}`);
    }
    if (/^"[A-Za-z0-9_]+"$/.test(trimmed)) {
        return trimmed.slice(1, -1);
    }
    if (/^[A-Za-z0-9_]+$/.test(trimmed)) {
        return trimmed;
    }
    throw configurationError(`unsupported scalar at line ${lineNumber}`);
}

// PREVIEW §12.4.8：先區分 YAML 缺值與存在值；不回退，也不輸出設定內容。
function parseGovernanceProfile(value) {
    const scalar = value.trim();
    if (["", "null", "Null", "NULL", "~", '\"\"', "''"].includes(scalar)) {
        throw configurationError("governance_profile is required", "EC_CONFIG_AXIS_MISSING");
    }
    const normalized = /^("[^"]*"|'[^']*')$/.test(scalar)
        ? scalar.slice(1, -1) : scalar;
    return requireAxis(null, "governance_profile", normalized);
}

function assignValue(target, seen, key, value, lineNumber) {
    if (seen.has(key)) {
        throw configurationError(`duplicate ${key} at line ${lineNumber}`);
    }
    seen.add(key);
    target[key] = value;
}

function parseSynceliumYaml(source) {
    const parsed = { chronospect: {}, sovereign_room: {} };
    const seen = new Set();
    let sectionName = null;

    for (const [index, originalLine] of source.split(/\r?\n/).entries()) {
        const lineNumber = index + 1;
        const commentIndex = originalLine.indexOf("#");
        const line = (commentIndex === -1 ? originalLine : originalLine.slice(0, commentIndex)).trimEnd();
        if (line.trim().length === 0) {
            continue;
        }

        const section = line.match(/^([A-Za-z_][A-Za-z0-9_]*):\s*$/);
        if (section) {
            if (!["chronospect", "sovereign_room"].includes(section[1])) {
                throw configurationError(`unsupported section at line ${lineNumber}`);
            }
            if (seen.has(section[1])) {
                throw configurationError(`duplicate ${section[1]} section at line ${lineNumber}`);
            }
            seen.add(section[1]);
            sectionName = section[1];
            continue;
        }

        const nested = line.match(/^  ([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$/);
        if (nested) {
            if (sectionName === null) {
                throw configurationError(`unexpected nested value at line ${lineNumber}`);
            }
            const allowedKeys = sectionName === "chronospect"
                ? ["governance_profile", "batch_interval_seconds"]
                : ["max_fanout_devices_per_account"];
            if (!allowedKeys.includes(nested[1])) {
                throw configurationError(`unsupported ${sectionName} key at line ${lineNumber}`);
            }
            assignValue(
                parsed[sectionName],
                seen,
                nested[1],
                nested[1] === "governance_profile"
                    ? parseGovernanceProfile(nested[2]) : parseScalar(nested[2], lineNumber),
                lineNumber,
            );
            continue;
        }

        const root = line.match(/^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$/);
        if (root) {
            sectionName = null;
            if (!["security_posture", "hardware_profile"].includes(root[1])) {
                throw configurationError(`unsupported top-level key at line ${lineNumber}`);
            }
            assignValue(parsed, seen, root[1], parseScalar(root[2], lineNumber), lineNumber);
            continue;
        }

        throw configurationError(`unsupported syntax at line ${lineNumber}`);
    }

    return parsed;
}

function requireAxis(parsed, axis, value) {
    if (axis === "governance_profile" && (value === undefined || value === null || value === "")) {
        throw configurationError("governance_profile is required", "EC_CONFIG_AXIS_MISSING");
    }
    if (!AXIS_VALUES[axis].has(value)) {
        throw configurationError(`${axis} is missing or invalid`,
            axis === "governance_profile" ? "EC_GOVERNANCE_PROFILE_UNSUPPORTED" : "EC_CONFIG_INVALID");
    }
    return value;
}

function parseBatchInterval(value) {
    const normalized = value ?? String(BATCH_INTERVAL_DEFAULT_SECONDS);
    if (!/^(0|[1-9][0-9]*)$/.test(normalized)) {
        throw configurationError("batch_interval_seconds must be an unsigned decimal integer");
    }
    const interval = Number(normalized);
    if (!Number.isSafeInteger(interval)
        || interval < BATCH_INTERVAL_MINIMUM_SECONDS
        || interval > BATCH_INTERVAL_MAXIMUM_SECONDS) {
        throw configurationError("batch_interval_seconds is outside the supported range");
    }
    return interval;
}

function parseFanoutDeviceCap(value) {
    const normalized = value ?? String(FANOUT_DEVICE_CAP_DEFAULT);
    if (!/^(0|[1-9][0-9]*)$/.test(normalized)) {
        throw configurationError(
            "max_fanout_devices_per_account must be an unsigned decimal integer",
            "EC_FANOUT_DEVICE_CAP_INVALID",
        );
    }
    const cap = Number(normalized);
    if (!Number.isSafeInteger(cap)
        || cap < FANOUT_DEVICE_CAP_MINIMUM
        || cap > FANOUT_DEVICE_CAP_MAXIMUM) {
        throw configurationError(
            "max_fanout_devices_per_account is outside the supported range 1..16",
            "EC_FANOUT_DEVICE_CAP_INVALID",
        );
    }
    return cap;
}

function deepFreeze(value, seen = new Set()) {
    if (value === null || typeof value !== "object" || seen.has(value)) {
        return value;
    }
    seen.add(value);
    for (const nested of Object.values(value)) {
        deepFreeze(nested, seen);
    }
    return Object.freeze(value);
}

function isDeepFrozen(value, seen = new Set()) {
    if (value === null || typeof value !== "object") {
        return true;
    }
    if (!Object.isFrozen(value) || seen.has(value)) {
        return false;
    }
    seen.add(value);
    return Object.values(value).every((nested) => isDeepFrozen(nested, seen));
}

const REQUIRED_CRYPTOGRAPHIC_FLOOR = deepFreeze({
    x3dh: {
        f_prefix_kdf: true,
        spk_descriptor: true,
        associated_data: true,
        all_zero_checks: true,
    },
    double_ratchet: {
        root_chain_kdf: "HKDF-SHA256",
        exact_eccp_wire_encoding: true,
    },
    aes_256_gcm: {
        key_bits: 256,
        nonce_bits: 96,
        tag_bits: 128,
    },
    ed25519: {
        rfc: 8032,
    },
    argon2id: {
        memory_kib: 65536,
        iterations: 3,
        parallelism: 4,
    },
    hkdf_sha256: {
        rfc: 5869,
        domain_separated_info_strings_only: true,
    },
});

function cryptographicFloorViolation(candidate) {
    if (candidate === null || typeof candidate !== "object") {
        return "candidate is missing";
    }
    const checks = [
        ["X3DH profile", candidate.x3dh?.f_prefix_kdf === true
            && candidate.x3dh?.spk_descriptor === true
            && candidate.x3dh?.associated_data === true
            && candidate.x3dh?.all_zero_checks === true],
        ["Double Ratchet profile", candidate.double_ratchet?.root_chain_kdf === "HKDF-SHA256"
            && candidate.double_ratchet?.exact_eccp_wire_encoding === true],
        ["AES-256-GCM", candidate.aes_256_gcm?.key_bits === 256
            && candidate.aes_256_gcm?.nonce_bits === 96
            && candidate.aes_256_gcm?.tag_bits === 128],
        ["Ed25519", candidate.ed25519?.rfc === 8032],
        ["Argon2id", candidate.argon2id?.memory_kib === 65536
            && candidate.argon2id?.iterations === 3
            && candidate.argon2id?.parallelism === 4],
        ["HKDF-SHA256", candidate.hkdf_sha256?.rfc === 5869
            && candidate.hkdf_sha256?.domain_separated_info_strings_only === true],
    ];
    return checks.find(([, valid]) => !valid)?.[0] ?? null;
}

function cryptographicFloorCandidateForStartup() {
    const testFault = process.env.M2_CRYPTOGRAPHIC_FLOOR_TEST_FAULT ?? "";
    if (testFault.length === 0) {
        return REQUIRED_CRYPTOGRAPHIC_FLOOR;
    }
    if (process.env.NODE_ENV !== "test") {
        throw configurationError("cryptographic floor test fault is unavailable outside test mode");
    }
    if (testFault === "aes_128_gcm") {
        return {
            ...REQUIRED_CRYPTOGRAPHIC_FLOOR,
            aes_256_gcm: {
                ...REQUIRED_CRYPTOGRAPHIC_FLOOR.aes_256_gcm,
                key_bits: 128,
            },
        };
    }
    throw configurationError("unknown cryptographic floor test fault");
}

function validateCryptographicFloor(candidate) {
    const violation = cryptographicFloorViolation(candidate);
    if (violation !== null) {
        throw configurationError(`cryptographic floor violation: ${violation}`);
    }
    return deepFreeze(candidate);
}

function isPublishedTypedSnapshot(snapshot) {
    return snapshot !== null
        && typeof snapshot === "object"
        && Object.isFrozen(snapshot)
        && typeof snapshot.source_sha256 === "string"
        && /^[0-9a-f]{64}$/.test(snapshot.source_sha256)
        && AXIS_VALUES.governance_profile.has(snapshot.governance_profile)
        && AXIS_VALUES.security_posture.has(snapshot.security_posture)
        && AXIS_VALUES.hardware_profile.has(snapshot.hardware_profile)
        && Number.isInteger(snapshot.batch_interval_seconds)
        && snapshot.batch_interval_seconds >= BATCH_INTERVAL_MINIMUM_SECONDS
        && snapshot.batch_interval_seconds <= BATCH_INTERVAL_MAXIMUM_SECONDS
        && Number.isInteger(snapshot.max_fanout_devices_per_account)
        && snapshot.max_fanout_devices_per_account >= FANOUT_DEVICE_CAP_MINIMUM
        && snapshot.max_fanout_devices_per_account <= FANOUT_DEVICE_CAP_MAXIMUM
        && isDeepFrozen(snapshot.cryptographic_floor)
        && cryptographicFloorViolation(snapshot.cryptographic_floor) === null;
}

export function loadTypedConfigurationSnapshot({ configurationPath = process.env.M2_SYNCELIUM_CONFIG_PATH ?? DEFAULT_CONFIGURATION_PATH } = {}) {
    if (typeof configurationPath !== "string" || configurationPath.length === 0) {
        throw configurationError("configuration path is required");
    }

    let source;
    try {
        source = readFileSync(configurationPath, "utf8");
    } catch {
        throw configurationError("unable to read syncelium.yaml");
    }

    const parsed = parseSynceliumYaml(source);
    const governanceProfile = requireAxis(parsed, "governance_profile", parsed.chronospect.governance_profile);
    const securityPosture = requireAxis(parsed, "security_posture", parsed.security_posture);
    const hardwareProfile = requireAxis(parsed, "hardware_profile", parsed.hardware_profile);
    const batchIntervalSeconds = parseBatchInterval(parsed.chronospect.batch_interval_seconds);
    const fanoutDeviceCap = parseFanoutDeviceCap(parsed.sovereign_room.max_fanout_devices_per_account);
    const cryptographicFloor = validateCryptographicFloor(cryptographicFloorCandidateForStartup());

    return deepFreeze({
        source_sha256: createHash("sha256").update(source, "utf8").digest("hex"),
        governance_profile: governanceProfile,
        security_posture: securityPosture,
        hardware_profile: hardwareProfile,
        batch_interval_seconds: batchIntervalSeconds,
        max_fanout_devices_per_account: fanoutDeviceCap,
        cryptographic_floor: cryptographicFloor,
    });
}

function probeSnapshotMutation(snapshot, enabled) {
    if (!enabled) {
        return false;
    }
    const original = snapshot.security_posture;
    const attempted = original === "standard" ? "elevated" : "standard";
    const originalAesKeyBits = snapshot.cryptographic_floor.aes_256_gcm.key_bits;
    let configurationMutationRejected = false;
    let cryptographicFloorMutationRejected = false;
    try {
        snapshot.security_posture = attempted;
    } catch (error) {
        configurationMutationRejected = error instanceof TypeError && snapshot.security_posture === original;
    }
    try {
        snapshot.cryptographic_floor.aes_256_gcm.key_bits = 128;
    } catch (error) {
        cryptographicFloorMutationRejected = error instanceof TypeError
            && snapshot.cryptographic_floor.aes_256_gcm.key_bits === originalAesKeyBits;
    }
    return configurationMutationRejected && cryptographicFloorMutationRejected;
}

function describeSnapshot(snapshot, mutationAttemptRejected) {
    return Object.freeze({
        governance_profile: snapshot.governance_profile,
        security_posture: snapshot.security_posture,
        hardware_profile: snapshot.hardware_profile,
        batch_interval_seconds: snapshot.batch_interval_seconds,
        max_fanout_devices_per_account: snapshot.max_fanout_devices_per_account,
        snapshot_frozen: Object.isFrozen(snapshot),
        mutation_attempt_rejected: mutationAttemptRejected,
        cryptographic_floor: snapshot.cryptographic_floor,
    });
}

export function createTypedConfigurationReadFacade(snapshot, { mutationProbe = false } = {}) {
    if (!isPublishedTypedSnapshot(snapshot)) {
        throw configurationError("a validated frozen snapshot is required");
    }

    const healthConsumerSnapshot = snapshot;
    const runtimeConsumerSnapshot = snapshot;
    const mutationAttemptRejected = probeSnapshotMutation(healthConsumerSnapshot, mutationProbe);
    if (mutationProbe && !mutationAttemptRejected) {
        throw configurationError("configuration snapshot mutation was not rejected");
    }

    return Object.freeze({
        readForHealth() {
            return describeSnapshot(healthConsumerSnapshot, mutationAttemptRejected);
        },
        readForRuntimeEndpoint() {
            return describeSnapshot(runtimeConsumerSnapshot, mutationAttemptRejected);
        },
        consumersShareSnapshot() {
            return Object.is(healthConsumerSnapshot, runtimeConsumerSnapshot);
        },
    });
}

// PREVIEW：兩個正式 Node 入口共用；候選的驗證與發布由服務同步完成。
export function installTypedConfigurationReloadHandler(server) {
    const reload = () => {
        try {
            server.reloadConfiguration();
            process.stdout.write('{"configuration_reload":"accepted"}\n');
        } catch (error) {
            process.stderr.write(`configuration reload rejected: ${error.code ?? "EC_CONFIG_INVALID"}\n`);
        }
    };
    process.on("SIGHUP", reload);
    server.once("close", () => process.off("SIGHUP", reload));
}
