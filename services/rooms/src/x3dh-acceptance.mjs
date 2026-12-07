// PREVIEW：GAP-02 簽章回執。伺服器依登記公鑰驗證；發起設備另以帶外可信公鑰驗證。
import { createHash } from "node:crypto";
import { readDeviceIdentityForShare, readPrekeyBundleIssueForShare } from "./authority-reader.mjs";
import { latestHandshake } from "./handshake-escrow.mjs";
import { newUuidV7 } from "./eccp-identifiers.mjs";
import { databaseTime } from "./envelope-lifecycle.mjs";
import { deriveLogRedactionKey, insertAuditOutbox, roomLogRef } from "./linear-silo-audit-outbox.mjs";
import { readLiveAuthority } from "./live-authorization.mjs";
import { canonicalizeJcsBytes } from "./rfc8785-jcs.mjs";
import { verifySovereignAcceptSignature } from "./sovereign-accept-signature.mjs";

const DOMAIN = Buffer.from("ECCP-X3DH-ACCEPTANCE-v1", "utf8");
const FIELDS = ["decided_at_ms", "dps_id_32", "errcode", "handshake_generation", "handshake_id",
    "initial_message_hash", "initiator_device_id", "jti", "opaque_room_ref", "outcome", "responder_device_id"];
const NEGATIVE = new Set(["EC_X3DH_METADATA_MISSING", "EC_X3DH_METADATA_MISMATCH", "EC_X3DH_AEAD_AUTH_FAILED",
    "EC_X3DH_DPS_ALREADY_ESTABLISHED", "EC_X3DH_INITIAL_MESSAGE_INVALID", "EC_X3DH_ALL_ZERO_DH"]);
const THIRTY_DAYS = 30 * 86400000;
const U64_MAX = 18446744073709551615n;
const reject = (httpStatus, errcode) => ({ accepted: false, httpStatus, errcode, rollback: true });
export const invalidReceipt = () => reject(400, "EC_INVALID_REQUEST");
const forbidden = () => reject(403, "EC_SOVEREIGN_MEMBER_FORBIDDEN");
const conflict = () => reject(409, "EC_IDEMPOTENCY_CONFLICT");
const hash = (bytes) => createHash("sha256").update(bytes).digest();

function binary(value, length) {
    if (typeof value !== "string") return null;
    const bytes = Buffer.from(value, "base64url");
    return bytes.length === length && bytes.toString("base64url") === value ? bytes : null;
}
function validDevice(id) {
    return typeof id === "string" && id.length > 0 && Buffer.byteLength(id) <= 255
        && id.isWellFormed() && id.normalize("NFC") === id && !id.includes("\0");
}
function validFields(b) {
    const missing = b.errcode === "EC_X3DH_METADATA_MISSING";
    const gen = b.handshake_generation;
    return Number.isSafeInteger(b.decided_at_ms) && b.decided_at_ms >= 0
        && validDevice(b.responder_device_id) && validDevice(b.initiator_device_id) && b.responder_device_id !== b.initiator_device_id
        && (b.outcome === "accepted" ? b.errcode === null : b.outcome === "rejected" && NEGATIVE.has(b.errcode))
        && (missing && gen === null || typeof gen === "string" && /^[1-9][0-9]{0,19}$/u.test(gen) && BigInt(gen) <= U64_MAX)
        && (missing && b.dps_id_32 === null || binary(b.dps_id_32, 32))
        && (missing && b.handshake_id === null || binary(b.handshake_id, 32))
        && (b.initial_message_hash === null || binary(b.initial_message_hash, 32))
        && [b.dps_id_32, gen, b.handshake_id, b.initial_message_hash].some((v) => v !== null)
        && binary(b.jti, 32) && binary(b.device_signature, 64);
}

export function receiptPreimage(body) {
    const fields = Object.fromEntries(FIELDS.map(key=>[key,body[key]]));
    return Buffer.concat([DOMAIN,canonicalizeJcsBytes(fields)]);
}

export async function readSignedReceipt(request) {
    const chunks = [];
    let length = 0;
    for await (const chunk of request.iterator({ destroyOnReturn: false })) {
        length += chunk.length;
        if (length > 16384) return null;
        chunks.push(chunk);
    }
    const bytes = Buffer.concat(chunks);
    try {
        const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
        const body = JSON.parse(raw, (key, value, ctx) => {
            if (typeof value === "number" && !/^(0|[1-9][0-9]*)$/u.test(ctx.source)) throw new SyntaxError();
            return value;
        });
        if (!body || Object.keys(body).length !== FIELDS.length + 1 || !Object.hasOwn(body, "device_signature")
            || !FIELDS.every((key) => Object.hasOwn(body, key)) || !validFields(body)) return null;
        // 此封閉物件只接受純量。走訪所有字串 token，以鍵後冒號計數；含跳脫的同名鍵亦會計入。
        const keys = Array.from(raw.matchAll(/"(?:\\.|[^"\\])*"([ \t\r\n]*:)?/gu)).filter((m) => m[1]);
        if (keys.length !== FIELDS.length + 1) return null;
        return { body, requestHash: hash(bytes), preimage: receiptPreimage(body) };
    } catch (error) {
        if (error instanceof SyntaxError || error instanceof TypeError) return null;
        throw error;
    }
}

async function readReceiptRoom(client, raw, authentication, write) {
    const room = (await client.query("SELECT r.*, m.membership_state FROM sovereign_rooms r JOIN sovereign_room_members m USING (opaque_room_ref) "
        + "WHERE r.opaque_room_ref=$1 AND m.account_id=$2 AND m.membership_epoch=r.membership_epoch FOR SHARE OF m "
        + (write ? "FOR UPDATE OF r" : "FOR SHARE OF r"), [raw, authentication.accountId])).rows[0];
    if (!room) return forbidden();
    if (write && room.state !== "active") return reject(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");
    if (room.membership_state !== "joined") return forbidden();
    return { accepted: true, room };
}

function receiptBody(row, jti, purgeAfter = Number(row.purge_after_ms)) {
    const b64 = (bytes) => bytes?.toString("base64url") ?? null;
    return { receipt_id: row.receipt_id, receipt_seq: String(row.receipt_seq),
        opaque_room_ref: "osr_" + b64(row.opaque_room_ref), decided_at_ms: Number(row.decided_at_ms),
        dps_id_32: b64(row.dps_id_32), errcode: row.errcode, handshake_generation: row.handshake_generation,
        handshake_id: b64(row.handshake_id), initial_message_hash: b64(row.initial_message_hash),
        initiator_device_id: row.initiator_device_id, jti, outcome: row.outcome, responder_device_id: row.responder_device_id,
        device_signature: b64(row.device_signature), stored_at_ms: Number(row.stored_at_ms), purge_after_ms: purgeAfter };
}

export async function getReceipts(client, options) {
    const live = await readLiveAuthority(client,options.authentication);
    return live.accepted ? getReceiptsOnClient(client,options) : {...live,rollback:true};
}

// Both the dependency page and the delivered page must use the same durable fence.
export const liveReceiptDps = `NOT EXISTS (SELECT FROM room_dps_endpoint_revocations f
    WHERE f.dps_id=r.dps_id_32 AND (f.account_id,f.device_id) IN
    ((r.initiator_account_id,r.initiator_device_id),(r.responder_account_id,r.responder_device_id)))`;

export async function receiptPage(client,{raw,authentication,params,split=false}) {
    const dps = params.has("dps_id") ? binary(params.get("dps_id"), 32) : null;
    const after = params.get("after_seq") ?? "0";
    const limit = params.get("limit") ?? "100";
    for (const key of params.keys()) {
        if (!["dps_id", "after_seq", "limit"].includes(key) || params.getAll(key).length !== 1) return invalidReceipt();
    }
    if ((params.has("dps_id") && !dps) || !/^(?:0|[1-9][0-9]{0,19})$/u.test(after) || BigInt(after) > U64_MAX
        || !/^(?:[1-9][0-9]?|100)$/u.test(limit)) return invalidReceipt();
    const now = await databaseTime(client);
    const { rows } = await client.query(`SELECT r.*, n.wrap_kid, n.wrap FROM sovereign_x3dh_acceptance_receipts r
        LEFT JOIN sovereign_x3dh_receipt_nonces n USING (receipt_id)
        WHERE r.opaque_room_ref=$1 AND r.initiator_account_id=$2 AND r.initiator_device_id=$3
          AND r.receipt_seq > $4::numeric AND ($5::bytea IS NULL OR r.dps_id_32=$5) AND r.purge_after_ms>$6
          ${split ? "AND "+liveReceiptDps : ""}
        ORDER BY r.receipt_seq LIMIT $7`, [raw, authentication.accountId, authentication.deviceId, after, dps, now, Number(limit)]);
    return {accepted:true,rows,after};
}

export async function getReceiptsOnClient(client, { raw, authentication, params, unseal, split=false }) {
    const access = await readReceiptRoom(client, raw, authentication, false);
    if (!access.accepted) return access;
    const { room } = access;
    if (!["active", "suspended"].includes(room.state)) return reject(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");

    const page = await receiptPage(client,{raw,authentication,params,split});
    if (!page.accepted) return page;
    const {rows,after} = page;
    const receipts = [];
    for (const row of rows) {
        const nonce = unseal(row);
        if (!nonce) return reject(409, "EC_SOVEREIGN_REPLAY_INCONSISTENT");
        receipts.push(receiptBody(row, nonce.toString("base64url")));
    }
    return { accepted: true, responseBody: { receipts, next_after_seq: receipts.at(-1)?.receipt_seq ?? after } };
}

function contextText(text) {
    const bytes = Buffer.from(text);
    const length = Buffer.alloc(2);
    length.writeUInt16BE(bytes.length);
    return Buffer.concat([length, bytes]);
}

async function receiptInitiator(client, room, auth, b, responder, cap, authority) {
    const raw = room.opaque_room_ref;
    const initialHash = binary(b.initial_message_hash, 32);
    const dps = binary(b.dps_id_32, 32);
    const handshake = binary(b.handshake_id, 32);
    if (!initialHash) return null;
    let sender;
    let bundleId;
    let expectedDps;
    let generation;
    let container;
    const original = auth.accountId === room.counterpart_account_id && auth.deviceId === room.counterpart_device_id
        && b.initiator_device_id === room.creator_device_id;
    if (original) {
        const row = await latestHandshake(client, raw);
        if (!row || row.creator_account_id !== room.creator_account_id || row.creator_device_id !== b.initiator_device_id
            || row.counterpart_account_id !== auth.accountId || row.counterpart_device_id !== auth.deviceId
            || !hash(row.initial_message).equals(initialHash) || (dps && !dps.equals(row.dps_id))
            || (handshake && !handshake.equals(row.handshake_id))
            || (b.handshake_generation && b.handshake_generation !== String(row.handshake_generation))) return null;
        sender = row.creator_account_id;
        bundleId = row.prekey_bundle_id;
        expectedDps = row.dps_id;
        generation = String(row.handshake_generation);
    } else {
        // The admitted envelope fixes the sender and target, including a same-account self-sync.
        const result = await client.query(`SELECT e.sender_account_id,e.ciphertext_bytes,e.dps_id_32,e.handshake_id,e.handshake_generation
            FROM sovereign_fanout_envelopes e JOIN sovereign_room_members m
              ON m.opaque_room_ref=e.opaque_room_ref AND m.account_id=e.sender_account_id
            WHERE e.opaque_room_ref=$1 AND e.sender_device_id=$2 AND e.target_account_id=$3 AND e.target_device_id=$4
              AND e.handshake_id IS NOT NULL AND m.membership_state='joined' AND m.membership_epoch=$5
              AND ($6::bytea IS NULL OR e.handshake_id=$6) AND sha256(e.ciphertext_bytes)=$7
              AND ($8::bytea IS NULL OR e.dps_id_32=$8) AND ($9::numeric IS NULL OR e.handshake_generation=$9)
            LIMIT 2 FOR SHARE OF e,m`, [raw, b.initiator_device_id, auth.accountId, auth.deviceId, room.membership_epoch,
            handshake, initialHash, dps, b.handshake_generation]);
        if (result.rowCount !== 1) return null;
        const row = result.rows[0];
        sender = row.sender_account_id;
        container = row.ciphertext_bytes;
        if (container.length < 186 || container[0] !== 2 || (container[7] >> 4) !== 7 || (container[9] >> 6) !== 2) return null;
        const uuid = container.subarray(1, 17);
        bundleId = uuid.toString("hex").replace(/^(........)(....)(....)(....)(............)$/u, "$1-$2-$3-$4-$5");
        generation = String(row.handshake_generation);
        if (container.readBigUInt64BE(17).toString() !== generation) return null;
        const ids = [Buffer.from(b.initiator_device_id), Buffer.from(auth.deviceId)].sort(Buffer.compare);
        expectedDps = hash(Buffer.concat([Buffer.from(b.opaque_room_ref), Buffer.alloc(1), ids[0], Buffer.alloc(1), ids[1]]));
        const contextHash = hash(Buffer.concat([contextText(b.opaque_room_ref), expectedDps, contextText(b.initiator_device_id), contextText(auth.deviceId)]));
        if (!contextHash.equals(container.subarray(97, 129))) return null;
        const expectedId = hash(Buffer.concat([Buffer.from("ECCP-X3DH-ATTEMPT-v1"), expectedDps, container.subarray(17,25),
            uuid, container.subarray(57,97), initialHash]));
        if (!expectedDps.equals(row.dps_id_32) || !expectedId.equals(row.handshake_id)) return null;
        const other = await client.query(`SELECT 1 FROM sovereign_fanout_envelopes
            WHERE opaque_room_ref=$1 AND sender_account_id=$2 AND sender_device_id=$3 AND target_account_id=$4
              AND target_device_id=$5 AND dps_id_32=$6 AND handshake_generation=$7 AND handshake_id<>$8 LIMIT 1`,
            [raw, sender, b.initiator_device_id, auth.accountId, auth.deviceId, expectedDps, generation, expectedId]);
        if (other.rowCount) return null;
        for (const [account, device] of [[sender,b.initiator_device_id], [auth.accountId,auth.deviceId]]) {
            const roster = await authority.roster(client, account, cap);
            if (!roster.some(d => d.device_id === device)) return null;
        }
    }
    const issue = await authority.issue(client, bundleId);
    if (!issue || issue.resultHttpStatus !== 200 || issue.initiatorAccountId !== sender || issue.initiatorDeviceId !== b.initiator_device_id
        || issue.responderAccountId !== auth.accountId || issue.responderDeviceId !== auth.deviceId || !issue.dpsId.equals(expectedDps)
        || issue.handshakeGeneration !== generation || !issue.identityKeyPublic.equals(responder.identityKeyPublic)) return null;
    if (container && (container.readUInt32BE(89) !== issue.spkId || container.readUInt32BE(93) !== (issue.opkId ?? 0xffffffff))) return null;
    const identity = await authority.device(client, sender, b.initiator_device_id);
    if (!identity?.notRevoked || identity.state !== "active" || (container && !container.subarray(25,57).equals(identity.identityKeyPublic))) return null;
    return sender;
}

export async function postReceipt(client, options) {
    const live = await readLiveAuthority(client,options.authentication);
    return live.accepted ? postReceiptOnClient(client,options,{
        roster:(db, account, cap) => db.singleNodeIdentity.devices(db, [account], "roster", cap),
        issue:readPrekeyBundleIssueForShare,device:readDeviceIdentityForShare,
    }) : {...live,rollback:true};
}

export async function postReceiptOnClient(client, { raw, authentication, signed, key, routeKey, seal, cap },authority) {
    const access = await readReceiptRoom(client, raw, authentication, true);
    if (!access.accepted) return access;
    const { room } = access;
    const b = signed.body;
    if (!room.selected_counterpart_device_id || room.selected_counterpart_device_id !== room.counterpart_device_id
        || b.responder_device_id !== authentication.deviceId || b.initiator_device_id === authentication.deviceId)
        return reject(403, "EC_DEVICE_BINDING_INVALID");
    if (b.opaque_room_ref !== "osr_" + raw.toString("base64url")) return invalidReceipt();
    const responder = await authority.device(client, authentication.accountId, authentication.deviceId);
    if (!responder?.notRevoked || responder.state !== "active") return reject(401, "EC_DEVICE_REVOKED");
    const signature = binary(b.device_signature, 64);
    if (!verifySovereignAcceptSignature({ preimage: signed.preimage, signature, identityKeyPublic: responder.identityKeyPublic }))
        return invalidReceipt();
    const replay = (await client.query("SELECT * FROM sovereign_x3dh_acceptance_receipts WHERE responder_account_id=$1 AND responder_device_id=$2 AND idempotency_key=$3",
        [authentication.accountId, authentication.deviceId, key])).rows[0];
    if (replay) {
        if (!replay.opaque_room_ref.equals(raw) || !replay.request_hash.equals(signed.requestHash)) return conflict();
        const sender = await authority.device(client, replay.initiator_account_id, replay.initiator_device_id);
        if (!sender?.notRevoked || sender.state !== "active") return reject(403, "EC_DEVICE_BINDING_INVALID");
        return { accepted: true, httpStatus: 200, responseBody: receiptBody(replay, b.jti, Number(replay.stored_at_ms) + THIRTY_DAYS) };
    }
    const now = await databaseTime(client);
    if (Math.abs(now - b.decided_at_ms) > 300000) return invalidReceipt();
    if ((await client.query(`SELECT 1 FROM sovereign_x3dh_acceptance_receipts WHERE jti_hash=$1 OR
        (opaque_room_ref=$2 AND dps_id_32=$3 AND outcome='accepted' AND $4='accepted' AND responder_account_id=$5 AND responder_device_id=$6)`,
        [hash(binary(b.jti,32)), raw, binary(b.dps_id_32,32), b.outcome, authentication.accountId, authentication.deviceId])).rowCount) return conflict();
    const initiatorAccountId = await receiptInitiator(client, room, authentication, b, responder, cap,authority);
    if (!initiatorAccountId) return reject(403, "EC_DEVICE_BINDING_INVALID");
    const id = newUuidV7(now);
    const inserted = await client.query(
        "INSERT INTO sovereign_x3dh_acceptance_receipts(receipt_id, opaque_room_ref, dps_id_32, handshake_generation, handshake_id, initial_message_hash,"
        + " outcome, errcode, responder_account_id, responder_device_id, initiator_account_id, initiator_device_id,"
        + " decided_at_ms, jti_hash, device_signature, idempotency_key, request_hash, stored_at_ms, purge_after_ms)"
        + " VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) ON CONFLICT DO NOTHING RETURNING *",
        [id, raw, binary(b.dps_id_32, 32), b.handshake_generation, binary(b.handshake_id, 32), binary(b.initial_message_hash, 32),
            b.outcome, b.errcode, authentication.accountId, authentication.deviceId, initiatorAccountId, b.initiator_device_id,
            b.decided_at_ms, hash(binary(b.jti, 32)), signature, key, signed.requestHash, now, now + THIRTY_DAYS]);
    if (!inserted.rowCount) return conflict();
    const { kid, wrap } = seal(id, binary(b.jti, 32));
    await client.query("INSERT INTO sovereign_x3dh_receipt_nonces VALUES ($1,$2,$3)", [id, kid, wrap]);
    const ref = roomLogRef(deriveLogRedactionKey(routeKey), raw);
    await insertAuditOutbox(client, { eventType: b.outcome === "accepted" ? "X3DH_HANDSHAKE_ACCEPTED" : "X3DH_ATTEMPT_REJECTED",
        actor: authentication.accountId, subject: ref, occurredAtMs: now, metadata: {
            room_log_ref: ref, receipt_id: id, dps_id_32_or_null: b.dps_id_32, handshake_generation_or_null: b.handshake_generation,
            handshake_id_or_null: b.handshake_id, outcome: b.outcome, errcode_or_null: b.errcode, responder_device_id: b.responder_device_id,
            initiator_device_id: b.initiator_device_id, stored_at_ms: now } });
    return { accepted: true, httpStatus: 201, responseBody: receiptBody(inserted.rows[0], b.jti),
        initiatorAccountId };
}
