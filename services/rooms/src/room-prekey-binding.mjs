// PREVIEW：只驗證既有發行紀錄與持久綁定，不負責設備探索或建立信任。
import { parseUuidV7 } from "./eccp-identifiers.mjs";

export function validateRoomPrekeyIssue({ bundleId, issue, creatorAccountId, creatorDeviceId, counterpartAccountId, targetDevice, consumed }) {
    if (!parseUuidV7(bundleId) || !issue || issue.resultHttpStatus !== 200 || consumed !== false
        || issue.initiatorAccountId !== creatorAccountId || issue.initiatorDeviceId !== creatorDeviceId
        || issue.responderAccountId !== counterpartAccountId
        || typeof issue.responderDeviceId !== "string" || issue.responderDeviceId.trim().length === 0
        || !targetDevice || targetDevice.state !== "active" || targetDevice.notRevoked !== true
        || !Buffer.isBuffer(issue.identityKeyPublic) || issue.identityKeyPublic.length !== 32
        || !Buffer.isBuffer(targetDevice.identityKeyPublic)
        || !issue.identityKeyPublic.equals(targetDevice.identityKeyPublic)) return null;
    return { counterpart_prekey_bundle_id: bundleId, creator_device_id: creatorDeviceId, counterpart_device_id: issue.responderDeviceId };
}

/** null 只表示三欄均缺失的既有未綁定 PREVIEW；部分缺失一律拒絕。 */
export function matchesRoomPrekeyBinding(room, { bundleId, counterpartAccountId, counterpartDeviceId, creatorDeviceId }) {
    const fields = [room.counterpart_prekey_bundle_id, room.creator_device_id, room.counterpart_device_id];
    if (fields.every((value) => value === null)) return null;
    return fields.every((value) => typeof value === "string" && value.length > 0)
        && room.counterpart_prekey_bundle_id === bundleId
        && room.counterpart_account_id === counterpartAccountId
        && room.counterpart_device_id === counterpartDeviceId
        && room.creator_device_id === creatorDeviceId;
}
