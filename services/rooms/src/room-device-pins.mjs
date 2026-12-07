import { readLiveAuthority } from "./live-authorization.mjs";
import { canonicalizeJcsBytes } from "./rfc8785-jcs.mjs";
import { verifySovereignAcceptSignature } from "./sovereign-accept-signature.mjs";
import { parseUuidV7 } from "./eccp-identifiers.mjs";

const domain = Buffer.from("ECCP-ROOM-PEER-PIN-PREVIEW-v1");
const fields = ["version", "purpose", "source", "source_id", "opaque_room_ref", "signer_account_id",
    "signer_device_id", "signer_ik", "subject_account_id", "subject_device_id", "subject_ik"];
const deny = (httpStatus, errcode) => ({ accepted: false, httpStatus, errcode, rollback: true });
const forbidden = () => deny(403, "EC_SOVEREIGN_MEMBER_FORBIDDEN");
const invalid = () => deny(400, "EC_INVALID_REQUEST");

function bytes(value, length) {
    if (typeof value !== "string") return null;
    const decoded = Buffer.from(value, "base64url");
    return decoded.length === length && decoded.toString("base64url") === value ? decoded : null;
}

// Only the two joined accounts in this active room are visible. Lock the current authority
// and key rows in the same transaction as publication or lookup.
async function readContext(client, raw, authentication) {
    const live = await readLiveAuthority(client, authentication);
    if (!live.accepted) return { ...live, rollback: true };
    const members = await client.query(`SELECT m.account_id FROM sovereign_rooms r
        JOIN sovereign_room_members m USING (opaque_room_ref)
        WHERE r.opaque_room_ref=$1 AND r.state='active' AND m.membership_epoch=r.membership_epoch
          AND m.membership_state='joined' FOR SHARE OF r,m`, [raw]);
    const accounts = members.rows.map(row => row.account_id);
    if (accounts.length !== 2 || !accounts.includes(authentication.accountId)) return forbidden();
    const devices = await client.singleNodeIdentity.devices(client, accounts, "pins");
    return { accepted: true, devices };
}

function liveKey(devices, accountId, deviceId, key) {
    return devices.some(device => device.account_id === accountId && device.device_id === deviceId && device.identity_key === key);
}

export async function roomDevicePins(client, { raw, authentication, body, readOnly }) {
    const context = await readContext(client, raw, authentication);
    if (!context.accepted) return context;
    return applyRoomDevicePins(client, {raw, authentication, body, readOnly, devices:context.devices});
}

function currentPin(devices,pin) {
    return liveKey(devices, pin.signer_account_id, pin.signer_device_id, pin.signer_ik)
        && liveKey(devices, pin.subject_account_id, pin.subject_device_id, pin.subject_ik);
}

export function pinRefusal({raw,authentication,body,devices}) {
    if (!body || typeof body !== "object" || Object.keys(body).length !== fields.length+1
        || !fields.every(k => Object.hasOwn(body, k)) || !bytes(body.signature, 64) || body.version !== 1
        || body.purpose !== "room_peer_pin" || body.source !== "direct_oob" || !parseUuidV7(body.source_id)
        || body.opaque_room_ref !== "osr_" + raw.toString("base64url")) return invalid();
    if (body.signer_account_id !== authentication.accountId || body.signer_device_id !== authentication.deviceId
        || body.subject_account_id === authentication.accountId || !currentPin(devices,body)) return forbidden();
    const { signature, ...statement } = body;
    if (!verifySovereignAcceptSignature({ identityKeyPublic: bytes(body.signer_ik, 32), signature: bytes(signature, 64),
        preimage: Buffer.concat([domain, canonicalizeJcsBytes(statement)]) })) return forbidden();
    return null;
}

export async function applyRoomDevicePins(client, {raw, authentication, body, readOnly, devices}) {
    if (readOnly) {
        const result = await client.query(`SELECT statement FROM sovereign_room_device_pins
            WHERE opaque_room_ref=$1 AND signer_account_id=$2 ORDER BY signer_device_id,subject_device_id`,
        [raw, authentication.accountId]);
        return { accepted: true, responseBody: { devices, pins: result.rows.map(row => row.statement).filter(pin => currentPin(devices,pin)) } };
    }
    const refused = pinRefusal({raw,authentication,body,devices});
    if (refused) return refused;
    const key = [raw, body.signer_account_id, body.signer_device_id, body.subject_account_id, body.subject_device_id];
    const insert = await client.query(`INSERT INTO sovereign_room_device_pins
        (opaque_room_ref,signer_account_id,signer_device_id,subject_account_id,subject_device_id,statement)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, [...key, body]);
    if (!insert.rowCount) {
        const replay = await client.query(`SELECT 1 FROM sovereign_room_device_pins WHERE
            (opaque_room_ref,signer_account_id,signer_device_id,subject_account_id,subject_device_id)=($1,$2,$3,$4,$5)
            AND statement=$6::jsonb`, [...key, body]);
        if (!replay.rowCount) return deny(409, "EC_IDEMPOTENCY_CONFLICT");
    }
    return { accepted: true, httpStatus: insert.rowCount ? 201 : 200, responseBody: {} };
}
