// PREVIEW：ALPHA-1-B03A-FANOUT-SERVER-20261027 — Sovereign 房間多設備 fan-out 與 sender
// self-sync 伺服器端（ECCP_V7_4_COMPLETE_ARCHITECTURE.md §16.2 :13705-13813、:14458、:14639、
// :14647-14649、:10320、:8290）。
// 範圍：收件設備集合解析（F1）、設備數上限與本地排除紀錄（F2）、逐設備信封原子持久化（F3）、
// 逐設備投遞讀取（F4）。伺服器只保存不透明位元組，不解密、不解析；DPS／X3DH 屬 B-03b，
// 共用稽核 outbox 接線屬 B-05，均不在本模組。
import { createHash, randomUUID } from "node:crypto";
import { checkHandshakeFanout, recordHandshakeRejection } from "./handshake-escrow.mjs";

import { listActiveDevicesForShare, readAccountAuthority, readDeviceState } from "./authority-reader.mjs";
import { leaseEnvelopes, validEnvelopeExpiry } from "./envelope-lifecycle.mjs";
import { isMessageId, newUuidV7 } from "./eccp-identifiers.mjs";

import { chargeBlindInbound } from "./blind-route-guard.mjs";

export const DEFAULT_MAX_FANOUT_DEVICES_PER_ACCOUNT = 6;
export const MIN_FANOUT_DEVICE_CAP = 1;
export const MAX_FANOUT_DEVICE_CAP = 16;
const MAX_ENVELOPES_PER_SEND = 2 * MAX_FANOUT_DEVICE_CAP - 1;
const HEADER_BYTES = 41;
const TAG_BYTES = 16;
const MAX_CIPHERTEXT_BYTES = 1024 * 1024;
const FANOUT_REQUEST_DOMAIN = "ECCP-SOVEREIGN-FANOUT-REQUEST-v1";
// PREVIEW B-03c：initial_message_v2 容器整體作為 ciphertext（ECCP :13561-13567）；§23.1 :17050-17056 每則載荷
// 上限「64 KB」取保守讀法 64000 位元組（elevated 32 KB 屬 B-01 設定軸，未強制）。
export const MAX_INITIAL_CONTAINER_BYTES = 64_000;
const UINT64_MAX = 18446744073709551615n;

/**
 * @typedef {{query: (text: string, values?: unknown[]) => Promise<{rows: any[], rowCount: number | null}>}} Queryable
 * @typedef {{accepted: boolean, httpStatus?: number, errcode?: string, rollback?: boolean,
 *   replay?: boolean, responseBody?: Record<string, unknown>, errorFields?: Record<string, unknown>,
 *   notifyTargets?: Array<{accountId: string, deviceId: string}>}} FanoutResult
 * @typedef {{accountId: string, deviceId: string, tokenVersion: bigint}} Authentication
 * @typedef {{target_account_id: string, target_device_id: string, header: Buffer | null, ciphertext: Buffer,
 *   tag: Buffer | null, dpsId: Buffer | null, handshakeGeneration: string | null, handshakeId: Buffer | null}} DecodedEnvelope
 */

/**
 * ECCP-74-R10A-FANOUT-CAP-001（:13726-13729）：cap 必須是 1..16 整數，範圍外拒絕啟動，
 * 不夾取、不替換；只有「未設定」(undefined) 取預設 6（:13739）。
 *
 * @param {unknown} value
 * @returns {number}
 */
export function resolveFanoutDeviceCap(value) {
    if (value === undefined) {
        return DEFAULT_MAX_FANOUT_DEVICES_PER_ACCOUNT;
    }
    if (typeof value !== "number"
        || !Number.isInteger(value)
        || value < MIN_FANOUT_DEVICE_CAP
        || value > MAX_FANOUT_DEVICE_CAP) {
        const error = new RangeError("max_fanout_devices_per_account must be an integer in 1..16");
        Object.assign(error, { code: "EC_FANOUT_DEVICE_CAP_INVALID" });
        throw error;
    }
    return value;
}

/**
 * @param {number} httpStatus
 * @param {string} errcode
 * @returns {FanoutResult}
 */
function refusal(httpStatus, errcode) {
    return { accepted: false, httpStatus, errcode, rollback: true };
}

/**
 * @param {unknown} value
 * @param {number} [max]
 * @returns {value is string}
 */
function isBoundedText(value, max = 256) {
    return typeof value === "string"
        && value.length > 0
        && value === value.trim()
        && Buffer.byteLength(value, "utf8") <= max
        && !/[\u0000-\u001f\u007f]/u.test(value);
}

/**
 * @param {unknown} value
 * @param {{length?: number, minLength?: number, maxLength?: number}} bounds
 * @returns {Buffer | null}
 */
function decodeOpaque(value, { length, minLength, maxLength }) {
    if (typeof value !== "string" || value.length === 0) {
        return null;
    }
    const decoded = Buffer.from(value, "base64url");
    if (decoded.toString("base64url") !== value
        || (length !== undefined && decoded.length !== length)
        || (minLength !== undefined && decoded.length < minLength)
        || (maxLength !== undefined && decoded.length > maxLength)) {
        return null;
    }
    return decoded;
}

/**
 * @param {unknown} value
 * @returns {string}
 */
function canonicalize(value) {
    if (Array.isArray(value)) {
        return `[${value.map((entry) => canonicalize(entry)).join(",")}]`;
    }
    if (value !== null && typeof value === "object") {
        const record = /** @type {Record<string, unknown>} */ (value);
        return `{${Object.keys(record).sort().map((key) => (
            `${JSON.stringify(key)}:${canonicalize(record[key])}`
        )).join(",")}}`;
    }
    return JSON.stringify(value);
}

/**
 * @param {unknown} value
 * @returns {boolean}
 */
function isAbsent(value) {
    return value === undefined || value === null;
}

/**
 * ECCP-74-R10A-HANDSHAKE-GENERATION-001（:17670-17686）：只接受無前導零、無正負號、無小數／指數之十進位字串，
 * 範圍 1..2^64-1；JSON 數字一律拒絕。回傳原字串（不做數值轉換）。
 *
 * @param {unknown} value
 * @returns {string | null}
 */
function parseHandshakeGeneration(value) {
    if (typeof value !== "string" || !/^[1-9][0-9]{0,19}$/u.test(value)) {
        return null;
    }
    return BigInt(value) <= UINT64_MAX ? value : null;
}

/**
 * 只驗證外形與長度；header/ciphertext/tag 一律視為不透明位元組，不解析內容。
 * PREVIEW B-03c：帶 `dps_id_32`／`handshake_generation`／`handshake_id` 的信封為 §16.2 initial 信封
 * （:17659-17661 四欄全有或全無；target_device_id 既有且必填），其 ciphertext 為完整 initial_message_v2，
 * header/tag 必須缺省；伺服器不檢查容器內部（版本、長度下限、UUID 由回應端 Worker 驗證）。
 *
 * @param {any} body
 * @param {Authentication} authentication
 * @returns {{accepted: true, envelopes: DecodedEnvelope[]} | FanoutResult}
 */
export function validateFanoutBody(body, authentication, maxPayloadBytes = MAX_INITIAL_CONTAINER_BYTES, nowMs = Date.now()) {
    if (body === null || typeof body !== "object" || Array.isArray(body)
        || body.sender_account_id !== authentication.accountId
        || body.sender_device_id !== authentication.deviceId
        || !isBoundedText(body.sender_account_id)
        || !isBoundedText(body.sender_device_id)
        // PREVIEW HARDEN-1 H5：16 octets 的 22 字元正規 base64url（L1344、L1549）；錯誤仍回 400 EC_INVALID_REQUEST。
        || !isMessageId(body.message_id)
        || !Number.isSafeInteger(body.created_at_ms)
        || !validEnvelopeExpiry(body)
        || Math.abs(nowMs - body.created_at_ms) > 60_000
        || !Array.isArray(body.envelopes)
        || body.envelopes.length < 1
        || body.envelopes.length > MAX_ENVELOPES_PER_SEND) {
        return refusal(400, "EC_INVALID_REQUEST");
    }
    /** @type {DecodedEnvelope[]} */
    const envelopes = [];
    for (const envelope of body.envelopes) {
        if (envelope === null || typeof envelope !== "object" || Array.isArray(envelope)
            || !isBoundedText(envelope.target_account_id)
            || !isBoundedText(envelope.target_device_id)) {
            return refusal(400, "EC_INVALID_REQUEST");
        }
        const metadataPresent = [envelope.dps_id_32, envelope.handshake_generation, envelope.handshake_id]
            .filter((value) => !isAbsent(value)).length;
        if (metadataPresent !== 0) {
            if (metadataPresent !== 3 || !isAbsent(envelope.header) || !isAbsent(envelope.tag)) {
                return refusal(400, "EC_INVALID_REQUEST");
            }
            const dpsId = decodeOpaque(envelope.dps_id_32, { length: 32 });
            const handshakeId = decodeOpaque(envelope.handshake_id, { length: 32 });
            const handshakeGeneration = parseHandshakeGeneration(envelope.handshake_generation);
            const container = decodeOpaque(envelope.ciphertext, { minLength: 1 });
            if (dpsId === null || handshakeId === null || handshakeGeneration === null || container === null) {
                return refusal(400, "EC_INVALID_REQUEST");
            }
            if (container.length > maxPayloadBytes) {
                // §23.1 :17053-17056 `413 { errcode: EC_PAYLOAD_TOO_LARGE, max_bytes }`。
                return { ...refusal(413, "EC_PAYLOAD_TOO_LARGE"), errorFields: { max_bytes: maxPayloadBytes } };
            }
            envelopes.push({
                target_account_id: envelope.target_account_id,
                target_device_id: envelope.target_device_id,
                header: null,
                ciphertext: container,
                tag: null,
                dpsId,
                handshakeGeneration,
                handshakeId,
            });
            continue;
        }
        const header = decodeOpaque(envelope.header, { length: HEADER_BYTES });
        const ciphertext = decodeOpaque(envelope.ciphertext, { minLength: 1, maxLength: MAX_CIPHERTEXT_BYTES });
        const tag = decodeOpaque(envelope.tag, { length: TAG_BYTES });
        if (header === null || ciphertext === null || tag === null) {
            return refusal(400, "EC_INVALID_REQUEST");
        }
        if (ciphertext.length > maxPayloadBytes) {
            // PREVIEW B-04：一般 Double Ratchet 信封同受 §23.1 單則載荷上限（B-03c 只套在 initial 容器）。
            return { ...refusal(413, "EC_PAYLOAD_TOO_LARGE"), errorFields: { max_bytes: maxPayloadBytes } };
        }
        envelopes.push({
            target_account_id: envelope.target_account_id,
            target_device_id: envelope.target_device_id,
            header,
            ciphertext,
            tag,
            dpsId: null,
            handshakeGeneration: null,
            handshakeId: null,
        });
    }
    return { accepted: true, envelopes };
}

/**
 * @param {string} accountId
 * @param {string} deviceId
 * @returns {string}
 */
function deviceKey(accountId, deviceId) {
    return JSON.stringify([accountId, deviceId]);
}

/**
 * @param {any} row
 * @returns {Record<string, unknown>}
 */
function sendResponse(row) {
    return {
        send_id: row.send_id,
        message_id: row.message_id,
        sequence: String(row.sequence),
        target_count: Number(row.target_count),
        created_at_ms: Number(row.created_at_ms),
        committed_at_ms: Number(row.committed_at_ms),
    };
}

/**
 * 在單一 SERIALIZABLE 交易內完成 F1～F3：live authority → 房間與成員 → 冪等 → 雙方 active 設備
 * 加鎖 → 讀取兩個成員的 M2 名冊 → 驗證 S ∈ Roster(A) →
 * RecipientDeviceSet = Roster(R) ∪ (Roster(A) \ {S}) 必須與請求目標集合完全相等 → 配發房間序號 →
 * 寫入 send、排除紀錄與每目標一封信封。COMMIT 時資料庫延遲約束再次強制信封數 = target_count。
 *
 * @param {{
 *   pool: unknown,
 *   authentication: Authentication,
 *   roomRaw: Buffer,
 *   idempotencyKey: string,
 *   body: any,
 *   maxFanoutDevicesPerAccount: number,
 *   runSerializable: (operation: (client: Queryable) => Promise<FanoutResult>) => Promise<FanoutResult>,
 *   readLiveAuthority: (client: Queryable, authentication: Authentication) => Promise<{accepted: boolean, httpStatus?: number, errcode?: string}>,
 * }} options
 * @returns {Promise<FanoutResult>}
 */
export async function sendSovereignFanout({
    authentication,
    roomRaw,
    idempotencyKey,
    body,
    maxFanoutDevicesPerAccount,
    runSerializable,
    readLiveAuthority,
    splitRoster,
    maxPayloadBytes = MAX_INITIAL_CONTAINER_BYTES,
    blindTrafficCapBytes = 50_000_000,
    nowMs = Date.now(),
}) {
    // Immutable shape checks remain before room lookup. Freshness and current
    // policy limits apply only after the committed-request lookup below.
    const shape = validateFanoutBody(body, authentication, Infinity, body?.created_at_ms);
    if (splitRoster && !shape.accepted) return shape;
    if (!shape.accepted || !("envelopes" in shape)) return recordHandshakeRejection({ authentication, roomRaw, body, idempotencyKey,
        runSerializable, readLiveAuthority, nowMs, refusal: shape });
    const requestHash = createHash("sha256")
        .update(FANOUT_REQUEST_DOMAIN, "utf8")
        .update(roomRaw)
        .update(canonicalize(body), "utf8")
        .digest();
    return runSerializable(async (client) => {
        const authority = splitRoster ? null : await readLiveAuthority(client, authentication);
        if (authority && !authority.accepted) {
            if (authority.errcode === "EC_DEVICE_BINDING_INVALID") {
                if (await readDeviceState(client, authentication.accountId, authentication.deviceId) === "revoked") {
                    // ECCP :13813 撤銷設備新信封拒絕；DR-02 `401 EC_DEVICE_REVOKED`（:8545）。
                    return refusal(401, "EC_DEVICE_REVOKED");
                }
            }
            return refusal(authority.httpStatus ?? 401, authority.errcode ?? "EC_DEVICE_BINDING_INVALID");
        }

        const roomResult = await client.query(`
            SELECT room.state, room.creator_account_id, room.counterpart_account_id,
                   member.membership_state,
                   EXISTS (SELECT FROM sovereign_room_members peer WHERE peer.opaque_room_ref=room.opaque_room_ref
                     AND peer.account_id=CASE WHEN room.creator_account_id=$2 THEN room.counterpart_account_id ELSE room.creator_account_id END
                     AND peer.membership_epoch=room.membership_epoch AND peer.membership_state='joined') AS peer_joined
            FROM sovereign_rooms AS room
            JOIN sovereign_room_members AS member
              ON member.opaque_room_ref = room.opaque_room_ref AND member.account_id = $2
              AND member.membership_epoch = room.membership_epoch
            WHERE room.opaque_room_ref = $1
            FOR UPDATE OF room
        `, [roomRaw, authentication.accountId]);
        const room = roomResult.rows[0];
        if (!room || room.membership_state !== "joined") {
            return refusal(403, "EC_ROSTER_ACCESS_DENIED");
        }
        if (!["active", "initializing"].includes(room.state)) return refusal(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");
        const senderAccountId = authentication.accountId;
        const senderDeviceId = authentication.deviceId;
        const counterpartAccountId = room.creator_account_id === senderAccountId
            ? room.counterpart_account_id
            : room.creator_account_id;

        const existing = await client.query(`
            SELECT send_id, opaque_room_ref, request_hash, message_id, sequence, target_count,
                   created_at_ms, committed_at_ms
            FROM sovereign_fanout_sends
            WHERE sender_account_id = $1 AND idempotency_key = $2
        `, [senderAccountId, idempotencyKey]);
        if (existing.rowCount !== 0) {
            const row = existing.rows[0];
            if (!Buffer.from(row.request_hash).equals(requestHash)) {
                return refusal(409, "EC_IDEMPOTENCY_CONFLICT");
            }
            // 冪等重送：回原結果，不配序號、不新增任何列（任務 F3）。
            return { accepted: true, replay: true, httpStatus: 200, responseBody: sendResponse(row), rollback: true };
        }
        // CP2: a committed request keeps its original result after the time window
        // or payload policy changes. New writes still pass every validation.
        const valid = validateFanoutBody(body, authentication, maxPayloadBytes, nowMs);
        if (!valid.accepted || !("envelopes" in valid)) {
            if (splitRoster) return valid;
            return recordHandshakeRejection({ authentication, roomRaw, body, idempotencyKey,
                runSerializable: (operation) => operation(client), readLiveAuthority, nowMs, refusal: valid });
        }
        if (room.state !== "active") return refusal(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");
        if (!room.peer_joined || ![room.creator_account_id,room.counterpart_account_id].includes(senderAccountId)) {
            return refusal(403, "EC_ROSTER_ACCESS_DENIED");
        }
        const duplicateMessage = await client.query(`
            SELECT 1 FROM sovereign_fanout_sends
            WHERE opaque_room_ref = $1 AND sender_account_id = $2 AND message_id = $3
        `, [roomRaw, senderAccountId, body.message_id]);
        if (duplicateMessage.rowCount !== 0) {
            return refusal(409, "EC_ENVELOPE_REPLAY");
        }
        const handshakeRefusal = await checkHandshakeFanout(client, roomRaw, authentication, body, valid.envelopes, nowMs);
        if (handshakeRefusal) return handshakeRefusal;
        const initialEnvelopes = valid.envelopes.filter((envelope) => envelope.handshakeId !== null);
        if (initialEnvelopes.length !== 0) {
            // PREVIEW B-03c：同一目標設備已入列過同一 handshake_id → 重放（讀法 B；部分唯一索引為最終防線）。
            const replayed = await client.query(`
                SELECT 1
                FROM sovereign_fanout_envelopes AS envelope
                JOIN unnest($1::text[], $2::text[], $3::bytea[]) AS requested(account_id, device_id, handshake_id)
                  ON envelope.target_account_id = requested.account_id
                 AND envelope.target_device_id = requested.device_id
                 AND envelope.handshake_id = requested.handshake_id
                LIMIT 1
            `, [
                initialEnvelopes.map((envelope) => envelope.target_account_id),
                initialEnvelopes.map((envelope) => envelope.target_device_id),
                initialEnvelopes.map((envelope) => envelope.handshakeId),
            ]);
            if (replayed.rowCount !== 0) {
                return refusal(409, "EC_ENVELOPE_REPLAY");
            }
        }

        // 鎖住雙方 active 設備：並發撤銷必須等本交易結束，或使本交易序列化失敗而重試（HARDEN-1 H6：經 authority-reader）。
        const activeDevices = splitRoster ? splitRoster.active.map(d => ({accountId:d.account_id,deviceId:d.device_id}))
            : await listActiveDevicesForShare(client, [senderAccountId, counterpartAccountId]);
        /** @type {Map<string, string[]>} */
        const activeByAccount = new Map([[senderAccountId, []], [counterpartAccountId, []]]);
        for (const row of activeDevices) {
            activeByAccount.get(row.accountId)?.push(row.deviceId);
        }

        const roster = splitRoster?.roster ?? await client.singleNodeIdentity.devices(client,
            [senderAccountId, counterpartAccountId], "roster", maxFanoutDevicesPerAccount);
        const counterpartRoster = {devices:roster.filter(d=>d.account_id===counterpartAccountId)};
        const selfRoster = {devices:roster.filter(d=>d.account_id===senderAccountId)};
        if (!splitRoster && (await readAccountAuthority(client,counterpartAccountId))?.accountState !== "active") {
            return refusal(403, "EC_ROSTER_ACCESS_DENIED");
        }
        if (!selfRoster.devices.some((device) => device.device_id === senderDeviceId)) {
            // 發送設備須在自身名冊（cap 窗口）內；最接近既有碼，建議新碼另登記待所有者確認。
            return refusal(403, "EC_ROSTER_ACCESS_DENIED");
        }

        /** @type {Map<string, {accountId: string, deviceId: string, role: "counterpart" | "self_sync"}>} */
        const recipientSet = new Map();
        for (const device of counterpartRoster.devices) {
            recipientSet.set(deviceKey(counterpartAccountId, device.device_id), {
                accountId: counterpartAccountId, deviceId: device.device_id, role: "counterpart",
            });
        }
        for (const device of selfRoster.devices) {
            if (device.device_id !== senderDeviceId) {
                recipientSet.set(deviceKey(senderAccountId, device.device_id), {
                    accountId: senderAccountId, deviceId: device.device_id, role: "self_sync",
                });
            }
        }
        const requested = new Map(valid.envelopes.map((envelope) => (
            [deviceKey(envelope.target_account_id, envelope.target_device_id), envelope]
        )));
        if (requested.size !== valid.envelopes.length
            || requested.size !== recipientSet.size
            || [...recipientSet.keys()].some((key) => !requested.has(key))) {
            return refusal(400, "EC_INVALID_REQUEST");
        }

        /** @type {Array<{accountId: string, deviceId: string, activeCount: number}>} */
        const exclusions = [];
        for (const [accountId, roster] of [
            [counterpartAccountId, counterpartRoster],
            [senderAccountId, selfRoster],
        ]) {
            const active = activeByAccount.get(/** @type {string} */ (accountId)) ?? [];
            const included = new Set(/** @type {typeof counterpartRoster} */ (roster).devices.map((device) => device.device_id));
            for (const deviceId of active) {
                if (!included.has(deviceId)) {
                    exclusions.push({ accountId: /** @type {string} */ (accountId), deviceId, activeCount: active.length });
                }
            }
        }

        // PREVIEW B-04：§23.1 :17012-17049 每收件設備（含 self-sync 設備）每 UTC 日入站上限；
        // 與信封寫入同一 SERIALIZABLE 交易，任一設備超限整筆拒絕（無部分 fan-out）。精確重試已於前段回傳，不重複計費。
        const overQuota = await chargeBlindInbound(client, {
            targets: [...recipientSet.entries()].map(([key, target]) => {
                const envelope = /** @type {DecodedEnvelope} */ (requested.get(key));
                return {
                    accountId: target.accountId,
                    deviceId: target.deviceId,
                    bytes: (envelope.header?.length ?? 0) + envelope.ciphertext.length + (envelope.tag?.length ?? 0),
                };
            }),
            nowMs,
            capBytes: blindTrafficCapBytes,
        });
        if (overQuota) {
            return overQuota;
        }

        const sequenceResult = await client.query(`
            UPDATE sovereign_rooms
            SET envelope_sequence = envelope_sequence + 1
            WHERE opaque_room_ref = $1 AND state = 'active'
            RETURNING envelope_sequence
        `, [roomRaw]);
        if (sequenceResult.rowCount !== 1) {
            return refusal(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");
        }
        const sequence = sequenceResult.rows[0].envelope_sequence;
        const sendId = randomUUID();
        const committedAtMs = Date.now();
        const sendRow = (await client.query(`
            INSERT INTO sovereign_fanout_sends(
                send_id, opaque_room_ref, sender_account_id, sender_device_id, counterpart_account_id,
                idempotency_key, request_hash, message_id, sequence, cap_value, target_count,
                created_at_ms, committed_at_ms
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            RETURNING send_id, message_id, sequence, target_count, created_at_ms, committed_at_ms
        `, [
            sendId, roomRaw, senderAccountId, senderDeviceId, counterpartAccountId,
            idempotencyKey, requestHash, body.message_id, sequence, maxFanoutDevicesPerAccount,
            recipientSet.size, body.created_at_ms, committedAtMs,
        ])).rows[0];
        for (const exclusion of exclusions) {
            // FANOUT_DEVICE_EXCLUDED（:10320、FD-22 :14648）：服務自有本地紀錄；不寫共用稽核 outbox（B-05）。
            await client.query(`
                INSERT INTO sovereign_fanout_device_exclusions(
                    exclusion_id, send_id, account_id, excluded_device_id,
                    active_device_count, cap_value, recorded_at_ms
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            `, [
                randomUUID(), sendId, exclusion.accountId, exclusion.deviceId,
                exclusion.activeCount, maxFanoutDevicesPerAccount, committedAtMs,
            ]);
        }
        for (const [key, target] of recipientSet) {
            const envelope = /** @type {DecodedEnvelope} */ (requested.get(key));
            await client.query(`
                INSERT INTO sovereign_fanout_envelopes(
                    envelope_id, send_id, opaque_room_ref, sender_account_id, sender_device_id,
                    target_account_id, target_device_id, target_role, message_id,
                    header_bytes, ciphertext_bytes, tag_bytes, sequence, created_at_ms,
                    dps_id_32, handshake_generation, handshake_id, expires_at_ms
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
            `, [
                newUuidV7(), sendId, roomRaw, senderAccountId, senderDeviceId,
                target.accountId, target.deviceId, target.role, body.message_id,
                envelope.header, envelope.ciphertext, envelope.tag, sequence, body.created_at_ms,
                envelope.dpsId, envelope.handshakeGeneration, envelope.handshakeId,
                body.expires_at_ms ?? body.created_at_ms + 2592000000,
            ]);
        }
        return {
            accepted: true,
            httpStatus: 201,
            responseBody: sendResponse(sendRow),
            notifyTargets: [...recipientSet.values()].map(({ accountId, deviceId }) => ({ accountId, deviceId })),
        };
    });
}

/**
 * F4：只讀取指定 (房間, 帳號, 設備) 自己的 fan-out 信封；目標設備必須仍為 active
 * （撤銷後不再投遞，:13813）。序號為房間共用序號，與既有 cursor 契約相容。
 *
 * @param {Queryable} queryable
 * @param {{roomRaw: Buffer, accountId: string, deviceId: string, afterSequence: bigint}} options
 * @returns {Promise<Array<Record<string, string | number>>>}
 */
export async function readFanoutEnvelopesAfter(queryable, { roomRaw, accountId, deviceId, afterSequence, coordinated=false, envelopeId }) {
    // PREVIEW HARDEN-1 H6：原本以 JOIN device_registrations（state = 'active'）過濾；改經 authority-reader 先查目標設備
    // 狀態，非 active 即回空集合（與原 JOIN 結果相同：所有列的目標都是同一台設備）。
    if (!coordinated && await readDeviceState(queryable, accountId, deviceId) !== "active") {
        return [];
    }
    // PREVIEW LIFECYCLE-1：游標不跳過未 ACK；資料庫 lease 確保多連線只獲一份。
    const rows = await leaseEnvelopes(queryable, { table: "sovereign_fanout_envelopes", roomRaw, accountId, deviceId, envelopeId });
    const opaque = (/** @type {Buffer | null} */ bytes) => (bytes === null ? null : Buffer.from(bytes).toString("base64url"));
    return rows.map((row) => ({
        envelope_id: row.envelope_id,
        sender_account_id: row.sender_account_id,
        sender_device_id: row.sender_device_id,
        message_id: row.message_id,
        target_account_id: row.target_account_id,
        target_device_id: row.target_device_id,
        header: opaque(row.header_bytes),
        ciphertext: Buffer.from(row.ciphertext_bytes).toString("base64url"),
        tag: opaque(row.tag_bytes),
        // PREVIEW B-03c §23.4.6 :17884-17890：投遞 metadata 原樣帶出；一般信封三欄皆為 null。
        dps_id_32: opaque(row.dps_id_32),
        handshake_generation: row.handshake_generation ?? null,
        handshake_id: opaque(row.handshake_id),
        sequence: String(row.sequence),
        created_at_ms: Number(row.created_at_ms),
    }));
}

/**
 * SSE 通知通道鍵（房間＋目標帳號＋目標設備）。
 *
 * @param {Buffer} roomRaw
 * @param {string} accountId
 * @param {string} deviceId
 * @returns {string}
 */
export function fanoutDeviceChannel(roomRaw, accountId, deviceId) {
    return `fanout:${JSON.stringify([Buffer.from(roomRaw).toString("hex"), accountId, deviceId])}`;
}
