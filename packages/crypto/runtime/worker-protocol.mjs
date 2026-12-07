import { workerResultFields, workerTaskTypes } from "../src/contracts.mjs";

const TASK_FIELDS = new Set([
    "id",
    "priority",
    "type",
    "payload",
    "keyRef",
    "roomId",
    "conversationId",
    "dpsId",
    "targetDeviceId",
    "nonce",
]);
const RESULT_FIELDS = new Set(workerResultFields);
const KEY_REF_FIELDS = new Set(["kind", "keyRef", "scopeId", "permittedTaskType"]);
const KEY_REF_KINDS = new Set([
    "recovery_signing",
    "recovery_derivation_root",
    "local_kek",
    "device_seal",
    "backup",
    "implicit",
    "prk",
    "transfer",
    "imported_secret",
    "ratchet_send_state",
    "ratchet_receive_state",
    "device_identity",
    "signed_prekey",
    "one_time_prekey",
]);

function hasOnlyFields(value, allowedFields) {
    return Object.keys(value).every((field) => allowedFields.has(field));
}

function isKeyRef(value) {
    return value !== null
        && typeof value === "object"
        && hasOnlyFields(value, KEY_REF_FIELDS)
        && KEY_REF_KINDS.has(value.kind)
        && typeof value.keyRef === "string"
        && (value.permittedTaskType === undefined || workerTaskTypes.includes(value.permittedTaskType));
}

export function validateTaskEnvelope(task) {
    if (task === null || typeof task !== "object" || !workerTaskTypes.includes(task.type)) {
        return { accepted: false, violation: "unknown_task" };
    }
    if (!hasOnlyFields(task, TASK_FIELDS)) {
        return { accepted: false, violation: "unknown_field" };
    }
    if (
        typeof task.id !== "string"
        || ![0, 1, 2].includes(task.priority)
        || !(task.payload instanceof ArrayBuffer)
    ) {
        return { accepted: false, violation: "invalid_task_shape" };
    }
    if (
        ["ratchet_encrypt", "ratchet_decrypt"].includes(task.type)
        && (typeof task.keyRef !== "string" || typeof task.dpsId !== "string")
    ) {
        return { accepted: false, violation: "ratchet_task_missing_binding" };
    }
    if (
        ["x3dh_initiate", "x3dh_respond"].includes(task.type)
        && (typeof task.keyRef !== "string" || typeof task.dpsId !== "string")
    ) {
        return { accepted: false, violation: "x3dh_task_missing_binding" };
    }
    return { accepted: true };
}

export function validateResultEnvelope(result) {
    if (result === null || typeof result !== "object" || !hasOnlyFields(result, RESULT_FIELDS)) {
        return { accepted: false, violation: "unknown_field" };
    }
    if (typeof result.id !== "string" || typeof result.success !== "boolean") {
        return { accepted: false, violation: "invalid_result_shape" };
    }
    if (!result.success && (Object.hasOwn(result, "output") || Object.hasOwn(result, "keyRefs"))) {
        return { accepted: false, violation: "failed_result_contains_secret_bearing_fields" };
    }
    if (result.output !== undefined && !(result.output instanceof ArrayBuffer)) {
        return { accepted: false, violation: "invalid_result_shape" };
    }
    if (result.keyRefs !== undefined && (!Array.isArray(result.keyRefs) || !result.keyRefs.every(isKeyRef))) {
        return { accepted: false, violation: "invalid_result_shape" };
    }
    return { accepted: true };
}

export function encodeEnvelope(value) {
    const json = JSON.stringify(value, (_key, entry) => {
        if (entry instanceof ArrayBuffer) {
            return { __arrayBufferBase64: Buffer.from(entry).toString("base64") };
        }
        return entry;
    });
    return new TextEncoder().encode(json);
}

export function decodeEnvelope(bytes) {
    return JSON.parse(new TextDecoder().decode(bytes), (_key, entry) => {
        if (
            entry !== null
            && typeof entry === "object"
            && Object.keys(entry).length === 1
            && typeof entry.__arrayBufferBase64 === "string"
        ) {
            return Uint8Array.from(Buffer.from(entry.__arrayBufferBase64, "base64")).buffer;
        }
        return entry;
    });
}
