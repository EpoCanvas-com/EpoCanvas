// PREVIEW HS-1：寄存不是訊息入列；只有既有 accept 與 fan-out 可推進其各自狀態。
import { createHash } from "node:crypto";
import { isMessageId, parseUuidV7 } from "./eccp-identifiers.mjs";
import { listActiveDevicesForShare, readDeviceIdentityForShare, readPrekeyBundleIssueForShare } from "./authority-reader.mjs";
import { matchesRoomPrekeyBinding } from "./room-prekey-binding.mjs";
import { resolveBlindRoutingLimits } from "./blind-route-guard.mjs";

// PREVIEW CP2: bounded recovery of a single uncommitted room handshake.
export const MAX_HANDSHAKE_GENERATIONS = 5n;

const refuse = (status = 403, errcode = "EC_SOVEREIGN_ACCEPTANCE_INVALID") => ({ accepted: false, httpStatus: status, errcode, rollback: true });
const success = (body) => ({ accepted: true, httpStatus: 200, responseBody: body });
const bytes = (value, length) => {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/u.test(value)) return null;
    const result = Buffer.from(value, "base64url");
    return result.length === length && result.toString("base64url") === value ? result : null;
};
export async function latestHandshake(client, roomRaw) {
    return (await client.query("SELECT * FROM sovereign_handshake_escrows WHERE opaque_room_ref=$1 ORDER BY handshake_generation DESC LIMIT 1", [roomRaw])).rows[0] ?? null;
}
function exposed(row, room, roomReference, receipt = null) {
    return { room_reference: roomReference, opaque_room_ref: `osr_${Buffer.from(row.opaque_room_ref).toString("base64url")}`,
        creator_account_id: row.creator_account_id, creator_device_id: row.creator_device_id,
        counterpart_account_id: row.counterpart_account_id, counterpart_device_id: row.counterpart_device_id,
        prekey_bundle_id: row.prekey_bundle_id, message_id: row.message_id,
        initial_message_base64: Buffer.from(row.initial_message).toString("base64url"),
        dps_id_32: Buffer.from(row.dps_id).toString("base64url"), handshake_id: Buffer.from(row.handshake_id).toString("base64url"),
        handshake_generation: String(row.handshake_generation), expires_at_ms: Number(row.expires_at_ms),
        state: row.enqueued_at_ms !== null ? "enqueued" : room.state === "active" ? "accepted_pending" : "prepared",
        invite_redemption_jti: receipt?.jti ?? null };
}
function owns(row, auth) {
    return (row.creator_account_id === auth.accountId && row.creator_device_id === auth.deviceId)
        || (row.counterpart_account_id === auth.accountId && row.counterpart_device_id === auth.deviceId);
}

// 呼叫方必須持有房間 FOR UPDATE；入列、回執與世代追加使用相同鎖。
async function hasCommittedHandshake(client, roomRaw) {
    return (await client.query(`SELECT
        EXISTS (SELECT 1 FROM sovereign_handshake_escrows WHERE opaque_room_ref=$1 AND enqueued_at_ms IS NOT NULL)
        OR EXISTS (SELECT 1 FROM sovereign_fanout_envelopes WHERE opaque_room_ref=$1 AND handshake_id IS NOT NULL)
        OR EXISTS (SELECT 1 FROM sovereign_x3dh_acceptance_receipts WHERE opaque_room_ref=$1 AND outcome='accepted') AS committed`, [roomRaw])).rows[0].committed;
}

/** Only an authenticated, exact escrow match with no committed handshake grants retry. */
export async function recordHandshakeRejection({ authentication, roomRaw, body, idempotencyKey, runSerializable, readLiveAuthority, nowMs, refusal }) {
    if (![400, 413].includes(refusal.httpStatus) || !body || typeof body !== "object") return refusal;
    return runSerializable(async (client) => {
        if (!(await readLiveAuthority(client, authentication)).accepted) return refusal;
        const room = (await client.query("SELECT * FROM sovereign_rooms WHERE opaque_room_ref=$1 FOR UPDATE", [roomRaw])).rows[0];
        const row = room && await latestHandshake(client, roomRaw);
        if (!row || room.state !== "active" || room.selected_counterpart_device_id !== row.counterpart_device_id
            || row.creator_account_id !== authentication.accountId || row.creator_device_id !== authentication.deviceId
            || body.sender_account_id !== authentication.accountId || body.sender_device_id !== authentication.deviceId
            || body.message_id !== row.message_id || Number(row.expires_at_ms) <= nowMs
            || await hasCommittedHandshake(client, roomRaw)) return refusal;
        const initial = Array.isArray(body.envelopes) && body.envelopes.length === 1 && body.envelopes[0];
        if (!initial || initial.target_account_id !== row.counterpart_account_id || initial.target_device_id !== row.counterpart_device_id
            || initial.ciphertext !== Buffer.from(row.initial_message).toString("base64url")
            || initial.dps_id_32 !== Buffer.from(row.dps_id).toString("base64url")
            || initial.handshake_id !== Buffer.from(row.handshake_id).toString("base64url")
            || initial.handshake_generation !== String(row.handshake_generation)) return refusal;
        await client.query(`INSERT INTO sovereign_handshake_rejections
            (opaque_room_ref,handshake_generation,request_hash,idempotency_key,created_at_ms)
            VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
        [roomRaw, row.handshake_generation, createHash("sha256").update(JSON.stringify(body)).digest(), idempotencyKey, nowMs]);
        // 拒絕仍回原碼，僅提交拒絕憑據；此交易沒有信封或入列標記寫入。
        return { ...refusal, rollback: false, errorFields: { ...refusal.errorFields,
            handshake_retry_allowed: BigInt(row.handshake_generation) < MAX_HANDSHAKE_GENERATIONS } };
    });
}

async function authorizeNextGeneration(client, room, current, body, authentication, dps, bundle, target, nowMs, readIssue) {
    if (room.state !== "active" || BigInt(body.handshake_generation) > MAX_HANDSHAKE_GENERATIONS
        || BigInt(body.handshake_generation) !== BigInt(current.handshake_generation) + 1n
        || !Buffer.from(current.dps_id).equals(dps) || await hasCommittedHandshake(client, room.opaque_room_ref)) return false;
    const denied = await client.query("SELECT 1 FROM sovereign_handshake_rejections WHERE opaque_room_ref=$1 AND handshake_generation=$2", [room.opaque_room_ref, current.handshake_generation]);
    if (!denied.rowCount) return false;
    const trusted = bytes(body.counterpart_identity_key, 32);
    const original = await readIssue(client, room.counterpart_prekey_bundle_id);
    if (!room.selected_counterpart_device_id || room.selected_counterpart_device_id !== body.counterpart_device_id
        || room.counterpart_device_id !== body.counterpart_device_id || current.counterpart_device_id !== body.counterpart_device_id
        || room.creator_device_id !== authentication.deviceId || !original || !trusted
        || !original.identityKeyPublic.equals(trusted) || !bundle.identityKeyPublic.equals(trusted)
        || !target.identityKeyPublic.equals(trusted)) return false;
    const used = await client.query(`SELECT 1 FROM sovereign_rooms WHERE counterpart_prekey_bundle_id=$1
        UNION ALL SELECT 1 FROM sovereign_accept_prekey_consumptions WHERE prekey_bundle_id=$1
        UNION ALL SELECT 1 FROM sovereign_handshake_retry_bindings WHERE prekey_bundle_id=$1`, [body.prekey_bundle_id]);
    if (used.rowCount) return false;
    await client.query(`INSERT INTO sovereign_handshake_retry_bindings
        (opaque_room_ref,handshake_generation,previous_generation,prekey_bundle_id,counterpart_identity_key,created_at_ms)
        VALUES ($1,$2,$3,$4,$5,$6)`, [room.opaque_room_ref, body.handshake_generation, current.handshake_generation, body.prekey_bundle_id, trusted, nowMs]);
    return true;
}

export async function accessHandshake({ runSerializable, readLiveAuthority, ...options }) {
    return runSerializable(async (client) => {
        const live = await readLiveAuthority(client, options.authentication);
        if (!live.accepted) return { ...live, rollback: true };
        return accessHandshakeOnClient(client, options);
    });
}

export async function accessHandshakeOnClient(client, { authentication, roomRaw, roomReference, body, nowMs,
    readDevice = readDeviceIdentityForShare, readIssue = readPrekeyBundleIssueForShare,
    candidateDevices,
    maxPayloadBytes = resolveBlindRoutingLimits("standard").maxPayloadBytes }) {
        const room = (await client.query("SELECT /* hs1-escrow */ * FROM sovereign_rooms WHERE opaque_room_ref=$1 FOR UPDATE", [roomRaw])).rows[0];
        if (!room || ![room.creator_account_id, room.counterpart_account_id].includes(authentication.accountId)) return refuse();
        if (!["initializing", "active"].includes(room.state)) return refuse(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");
        const current = await latestHandshake(client, roomRaw);
        if (current && !owns(current, authentication)) return refuse();
        if (current && current.enqueued_at_ms === null && Number(current.expires_at_ms) <= nowMs) return refuse(410, "EC_INVITE_EXPIRED");
        const creator = room.creator_account_id === authentication.accountId;
        if (body !== undefined) {
            if (!creator || (current && current.creator_device_id !== authentication.deviceId)) return refuse();
            const route = await client.query("SELECT 1 FROM sovereign_device_routes WHERE opaque_room_ref=$1 AND account_id=$2 AND device_id=$3 AND route_state='active'", [roomRaw, authentication.accountId, authentication.deviceId]);
            if (route.rowCount !== 1) return refuse();
            const g = body.handshake_generation;
            const container = typeof body.initial_message_base64 === "string" ? Buffer.from(body.initial_message_base64, "base64url") : null;
            const dps = bytes(body.dps_id_32, 32), id = bytes(body.handshake_id, 32);
            if (!container || container.length < 1 || container.toString("base64url") !== body.initial_message_base64 || !dps || !id || !isMessageId(body.message_id)
                || typeof g !== "string" || !/^[1-9][0-9]{0,19}$/u.test(g) || BigInt(g) > 18446744073709551615n
                || !parseUuidV7(body.prekey_bundle_id) || typeof body.counterpart_device_id !== "string") return refuse(400, "EC_INVALID_REQUEST");
            if ((!current || room.state !== "active") && matchesRoomPrekeyBinding(room, {
                bundleId: body.prekey_bundle_id, counterpartAccountId: room.counterpart_account_id,
                counterpartDeviceId: body.counterpart_device_id, creatorDeviceId: authentication.deviceId }) === false) return refuse();
            if (current && String(current.handshake_generation) === g) {
                if (current.counterpart_device_id !== body.counterpart_device_id || current.prekey_bundle_id !== body.prekey_bundle_id
                    || current.message_id !== body.message_id || !Buffer.from(current.initial_message).equals(container)
                    || !Buffer.from(current.dps_id).equals(dps) || !Buffer.from(current.handshake_id).equals(id)) return refuse(409);
                const retry = (await client.query("SELECT counterpart_identity_key FROM sovereign_handshake_retry_bindings WHERE opaque_room_ref=$1 AND handshake_generation=$2", [roomRaw, g])).rows[0];
                if (retry && !retry.counterpart_identity_key.equals(bytes(body.counterpart_identity_key, 32) ?? Buffer.alloc(0))) return refuse();
                return success(exposed(current, room, roomReference));
            }
            if (container.length > maxPayloadBytes) return { ...refuse(413, "EC_PAYLOAD_TOO_LARGE"), errorFields: { max_bytes: maxPayloadBytes } };
            if (BigInt(g) > MAX_HANDSHAKE_GENERATIONS) return refuse();
            if ((!current && room.state !== "initializing") || (current && room.state !== "active")) return refuse(409);
            if (!current && room.selected_counterpart_device_id && room.selected_counterpart_device_id !== body.counterpart_device_id) return refuse();
            const target = await readDevice(client, room.counterpart_account_id, body.counterpart_device_id);
            const bundle = await readIssue(client, body.prekey_bundle_id);
            if (!target || target.state !== "active" || !target.notRevoked || !bundle || bundle.resultHttpStatus !== 200
                || bundle.initiatorAccountId !== authentication.accountId || bundle.initiatorDeviceId !== authentication.deviceId
                || bundle.responderAccountId !== room.counterpart_account_id || bundle.responderDeviceId !== body.counterpart_device_id
                || bundle.handshakeGeneration !== g || !bundle.dpsId.equals(dps)
                || !bundle.identityKeyPublic.equals(target.identityKeyPublic)) return refuse();
            if (current && !await authorizeNextGeneration(client, room, current, body, authentication, dps, bundle, target, nowMs, readIssue)) return refuse();
            const result = await client.query(`INSERT INTO sovereign_handshake_escrows
                (opaque_room_ref,creator_account_id,creator_device_id,counterpart_account_id,counterpart_device_id,handshake_generation,
                 prekey_bundle_id,message_id,initial_message,dps_id,handshake_id,created_at_ms,expires_at_ms)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING *`,
            [roomRaw, authentication.accountId, authentication.deviceId, room.counterpart_account_id, body.counterpart_device_id, g,
                body.prekey_bundle_id, body.message_id, container, dps, id, nowMs, nowMs + 3_600_000]);
            return success(exposed(result.rows[0], room, roomReference));
        }
        if (!current) {
            const route = await client.query("SELECT 1 FROM sovereign_device_routes WHERE opaque_room_ref=$1 AND account_id=$2 AND device_id=$3 AND route_state='active'", [roomRaw, authentication.accountId, authentication.deviceId]);
            if (route.rowCount !== 1) return refuse();
            // 既有已啟用房間沒有寄存列；不能因升級而阻斷原會話。
            if (room.state === "active") return success({ state: "missing", counterpart_device_ids: [] });
            if (!creator) return refuse();
            if (candidateDevices) return success({ state:"missing", counterpart_device_ids:candidateDevices(room.counterpart_account_id) });
            const candidates = await listActiveDevicesForShare(client, [room.counterpart_account_id]);
            const targets = [];
            for (const d of candidates) {
                const identity = await readDeviceIdentityForShare(client, d.accountId, d.deviceId);
                if (identity?.notRevoked && identity.state === "active") targets.push(d.deviceId);
            }
            return success({ state: "missing", counterpart_device_ids: targets });
        }
        const receipt = (await client.query("SELECT jti FROM sovereign_invite_redemptions WHERE opaque_room_ref=$1 AND invitee_account_id=$2 AND status='authorized_pending' AND expires_at_ms>$3 ORDER BY redeemed_at_ms DESC LIMIT 1", [roomRaw, current.counterpart_account_id, nowMs])).rows[0];
        const denied = await client.query("SELECT 1 FROM sovereign_handshake_rejections WHERE opaque_room_ref=$1 AND handshake_generation=$2", [roomRaw, current.handshake_generation]);
        const retryAllowed = room.state === "active" && BigInt(current.handshake_generation) < MAX_HANDSHAKE_GENERATIONS
            && denied.rowCount > 0 && !await hasCommittedHandshake(client, roomRaw);
        return success({ ...exposed(current, room, roomReference, receipt), handshake_retry_allowed: retryAllowed });
}

export async function listHandshakeTasks({ authentication, runSerializable, readLiveAuthority, roomReferenceOf, nowMs }) {
    return runSerializable(async (client) => {
        const live = await readLiveAuthority(client, authentication);
        if (!live.accepted) return { ...live, rollback: true };
        return listHandshakeTasksOnClient(client,{authentication,roomReferenceOf,nowMs});
    });
}

export async function listHandshakeTasksOnClient(client,{authentication,roomReferenceOf,nowMs}) {
        const rows = (await client.query(`SELECT e.*, r.state FROM sovereign_handshake_escrows e JOIN sovereign_rooms r USING(opaque_room_ref)
            WHERE ((e.creator_account_id=$1 AND e.creator_device_id=$2) OR (e.counterpart_account_id=$1 AND e.counterpart_device_id=$2))
            AND e.enqueued_at_ms IS NULL AND e.expires_at_ms>$3 AND r.state IN ('initializing','active')
            AND NOT EXISTS (SELECT 1 FROM sovereign_handshake_escrows newer WHERE newer.opaque_room_ref=e.opaque_room_ref AND newer.handshake_generation>e.handshake_generation)
            ORDER BY e.opaque_room_ref`, [authentication.accountId, authentication.deviceId, nowMs])).rows;
        const pending = [];
        for (const row of rows) {
            const receipt = (await client.query("SELECT jti FROM sovereign_invite_redemptions WHERE opaque_room_ref=$1 AND invitee_account_id=$2 AND status='authorized_pending' AND expires_at_ms>$3 ORDER BY redeemed_at_ms DESC,jti LIMIT 1", [row.opaque_room_ref, row.counterpart_account_id, nowMs])).rows[0];
            const creator = row.creator_account_id === authentication.accountId;
            pending.push({ ...exposed(row, row, roomReferenceOf(row.opaque_room_ref), receipt), role: creator ? "creator" : "invitee", peer_account_id: creator ? row.counterpart_account_id : row.creator_account_id, redeemed: Boolean(receipt) });
        }
        return success({ pending });
}

export async function checkHandshakeAccept(client, roomRaw, body, nowMs, requireDeposit = false) {
    const row = await latestHandshake(client, roomRaw);
    if (!row) return requireDeposit ? refuse() : null;
    if (Number(row.expires_at_ms) <= nowMs) return refuse(410, "EC_INVITE_EXPIRED");
    if (row.counterpart_account_id !== body.counterpart_account_id || row.counterpart_device_id !== body.counterpart_device_id
        || row.prekey_bundle_id !== body.prekey_bundle_id
        || createHash("sha256").update(row.initial_message).digest("base64url") !== body.x3dh_initial_message_hash) return refuse();
    return null;
}

export async function checkHandshakeFanout(client, roomRaw, auth, body, envelopes, nowMs) {
    const row = await latestHandshake(client, roomRaw);
    if (row && envelopes.some((e) => e.dpsId?.equals(row.dps_id)
        && (e.handshakeGeneration !== String(row.handshake_generation) || !e.handshakeId?.equals(row.handshake_id)))) return refuse();
    if (!row || row.enqueued_at_ms !== null) return null;
    if (Number(row.expires_at_ms) <= nowMs) return refuse(410, "EC_INVITE_EXPIRED");
    if (row.creator_account_id !== auth.accountId || row.creator_device_id !== auth.deviceId || row.message_id !== body.message_id) return refuse();
    const initial = envelopes.find((e) => e.target_account_id === row.counterpart_account_id && e.target_device_id === row.counterpart_device_id);
    if (!initial || !initial.handshakeId || !initial.dpsId || !initial.ciphertext.equals(row.initial_message)
        || !initial.handshakeId.equals(row.handshake_id) || !initial.dpsId.equals(row.dps_id)
        || initial.handshakeGeneration !== String(row.handshake_generation)) return refuse();
    await client.query("UPDATE sovereign_handshake_escrows SET enqueued_at_ms=$3 WHERE opaque_room_ref=$1 AND handshake_generation=$2", [roomRaw, row.handshake_generation, nowMs]);
    return null;
}
