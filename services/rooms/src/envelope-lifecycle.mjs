// PREVIEW LIFECYCLE-1：§23.4.6/7，交易內持久化租期、退避、過期及限量清除。
import { deriveLogRedactionKey, insertAuditOutbox, roomLogRef } from "./linear-silo-audit-outbox.mjs";
import { setTimeout as maintenancePause } from "node:timers/promises";

export const ENVELOPE_TABLES = Object.freeze(["sovereign_envelopes", "sovereign_fanout_envelopes"]);
export const databaseTime = async (client) => Number((await client.query("SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint AS t")).rows[0].t);
export const validEnvelopeExpiry = (body) => body.expires_at_ms === undefined || (Number.isSafeInteger(body.expires_at_ms)
    && body.expires_at_ms >= body.created_at_ms + 3600000 && body.expires_at_ms <= body.created_at_ms + 2592000000);

async function audit(client, row, routeKey, type, nowMs, extra = {}) {
    const ref = roomLogRef(deriveLogRedactionKey(routeKey), row.opaque_room_ref);
    await insertAuditOutbox(client, { eventType: type, actor: "linear-silo", subject: ref, occurredAtMs: nowMs,
        metadata: { room_log_ref: ref, envelope_id: row.envelope_id, delivery_attempts: Number(row.delivery_attempts), ...extra } });
}

async function enqueueRemoval(client,id,roomRaw,sequence) {
    const room="osr_"+roomRaw.toString("base64url");
    await client.query(`INSERT INTO room_eposync_outbox(event_id,action,room_id,room_sequence,content_bytes)
        VALUES ($1,'remove',$2,$3,$4) ON CONFLICT(event_id) DO NOTHING`,
        ["remove:"+id,room,sequence,Buffer.from(JSON.stringify({envelope_id:id,room_id:room}))]);
}

async function supersedeAppend(client,id) {
    await client.query(`UPDATE room_eposync_outbox SET content_bytes=NULL,
        status=CASE WHEN status='confirmed' THEN status ELSE 'superseded' END,
        lease_id=NULL,leased_at=NULL,lease_until=NULL WHERE event_id=$1 AND action='append' AND content_bytes IS NOT NULL`,[id]);
}

/** 同一交易，僅當前房間；期限優先於重試。崩潰後再次呼叫不重複轉態／事件。 */
export async function maintainEnvelopesInTransaction(client, { roomRaw, routeKey, split=false }) {
    // PREVIEW P2-7 A：與終態轉換共用房間鎖；終態只允許保留期工作，不能回收租約重入佇列。
    const room = (await client.query("SELECT state FROM sovereign_rooms WHERE opaque_room_ref=$1 FOR SHARE", [roomRaw])).rows[0];
    if (!room) return { purged: 0, bytes: 0 };
    const terminalRoom = room.state === "tombstoned" || room.state === "purged";
    const nowMs = await databaseTime(client);
    for (const table of ENVELOPE_TABLES) {
        const due = (await client.query(`SELECT * FROM ${table} WHERE opaque_room_ref=$1
            AND state IN ('queued','leased','delivered','delivery_failed_terminal')
            AND (expires_at_ms<=$2 OR (NOT $3::boolean AND state IN ('leased','delivered') AND lease_until_ms<=$2))
            ORDER BY envelope_id LIMIT 1000 FOR UPDATE SKIP LOCKED`, [roomRaw, nowMs, terminalRoom])).rows;
        for (const row of due) {
            if (Number(row.expires_at_ms) <= nowMs) {
                await client.query(`UPDATE ${table} SET state='expired',purge_after_ms=expires_at_ms+86400000,
                    lease_until_ms=NULL,next_eligible_at_ms=NULL,terminal_failed_at_ms=NULL WHERE envelope_id=$1 AND state=$2`, [row.envelope_id, row.state]);
                await audit(client, row, routeKey, "SOVEREIGN_ENVELOPE_EXPIRED", nowMs);
                if (split && table==="sovereign_envelopes") await enqueueRemoval(client,row.envelope_id,roomRaw,row.sequence);
                continue;
            }
            const attempts = Number(row.delivery_attempts) + 1;
            const next = nowMs + Math.min(5000 * 2 ** (attempts - 1), 3600000);
            await client.query(`UPDATE ${table} SET state=$2,delivery_attempts=$3,last_failed_at_ms=$4,
                next_eligible_at_ms=$5,terminal_failed_at_ms=$6,lease_until_ms=NULL
                WHERE envelope_id=$1 AND state=$7`, [row.envelope_id, attempts === 20 ? "delivery_failed_terminal" : "queued",
                attempts, nowMs, attempts === 20 ? null : next, attempts === 20 ? nowMs : null, row.state]);
            if ([5, 10, 15, 20].includes(attempts)) await audit(client, { ...row, delivery_attempts: attempts }, routeKey,
                attempts === 20 ? "SOVEREIGN_ENVELOPE_DELIVERY_TERMINAL" : "SOVEREIGN_ENVELOPE_DELIVERY_DEGRADED", nowMs,
                attempts === 20 ? { terminal_at_ms: nowMs, purge_after_ms: Number(row.purge_after_ms) } : { next_attempt_at_ms: next });
        }
    }
    if (terminalRoom) {
        // 沒有到期的保留列時連維護節流列都不寫；拒絕重入保持所有狀態表不變。
        let purgeDue = false;
        for (const table of ENVELOPE_TABLES) {
            const due = await client.query(`SELECT 1 FROM ${table} WHERE opaque_room_ref=$1
                AND state IN ('acked','expired','expired_revoked_device') AND purge_after_ms<=$2 LIMIT 1`, [roomRaw, nowMs]);
            purgeDue ||= due.rowCount > 0;
        }
        if (!purgeDue && !(await client.query(`SELECT 1 FROM sovereign_x3dh_acceptance_receipts
            WHERE opaque_room_ref=$1 AND purge_after_ms<=$2 LIMIT 1`, [roomRaw, nowMs])).rowCount) return { purged: 0, bytes: 0 };
    }
    // 每個房間的批次節流持久化；不在交易內等待，不形成工作者積壓。
    const slot = await client.query(`INSERT INTO sovereign_envelope_maintenance(opaque_room_ref,last_purge_at_ms) VALUES ($1,$2)
        ON CONFLICT(opaque_room_ref) DO UPDATE SET last_purge_at_ms=EXCLUDED.last_purge_at_ms
        WHERE sovereign_envelope_maintenance.last_purge_at_ms<=$2::bigint-100 RETURNING 1`, [roomRaw, nowMs]);
    let purged = 0; let bytes = 0;
    if (slot.rowCount) for (const table of ENVELOPE_TABLES) {
        const rows = (await client.query(`SELECT envelope_id,sequence,state,octet_length(ciphertext_bytes)+COALESCE(octet_length(header_bytes),0)+COALESCE(octet_length(tag_bytes),0) AS size
            FROM ${table} WHERE opaque_room_ref=$1 AND state IN ('acked','expired','expired_revoked_device') AND purge_after_ms<=$2
            ORDER BY purge_after_ms,envelope_id LIMIT $3 FOR UPDATE SKIP LOCKED`, [roomRaw, nowMs, 1000 - purged])).rows;
        for (const row of rows) {
            if (bytes + row.size > 64 * 1024 * 1024) break;
            if (split && table==="sovereign_envelopes") {
                await enqueueRemoval(client,row.envelope_id,roomRaw,row.sequence);
                await supersedeAppend(client,row.envelope_id);
            }
            const ackTable = table === "sovereign_envelopes" ? "sovereign_envelope_acks" : "sovereign_fanout_envelope_acks";
            await client.query(`SELECT envelope_id FROM ${ackTable} WHERE envelope_id=$1 FOR UPDATE`, [row.envelope_id]);
            await client.query(`UPDATE ${table} SET state='purged' WHERE envelope_id=$1 AND state=$2`, [row.envelope_id, row.state]);
            await client.query(`DELETE FROM ${ackTable} WHERE envelope_id=$1`, [row.envelope_id]);
            if (!split && table === "sovereign_envelopes") await client.singleNodeEposync.remove(client, row.envelope_id);
            await client.query(`DELETE FROM ${table} WHERE envelope_id=$1 AND state='purged'`, [row.envelope_id]);
            purged += 1; bytes += row.size;
        }
    }
    // PREVIEW：回執與信封共用每房節流、筆數與位元組上限；外鍵同步移除封裝的 nonce。
    if (slot.rowCount && purged < 1000) {
        const result = await client.query(`WITH candidates AS (
            SELECT r.receipt_id, r.purge_after_ms, pg_column_size(r) + coalesce(pg_column_size(n),0) AS size
            FROM sovereign_x3dh_acceptance_receipts r LEFT JOIN sovereign_x3dh_receipt_nonces n USING (receipt_id)
            WHERE r.opaque_room_ref=$1 AND r.purge_after_ms<=$2 ORDER BY r.purge_after_ms,r.receipt_id
            LIMIT $3 FOR UPDATE OF r SKIP LOCKED
        ), budget AS (
            SELECT receipt_id,size,sum(size) OVER (ORDER BY purge_after_ms,receipt_id) AS total FROM candidates
        )
        DELETE FROM sovereign_x3dh_acceptance_receipts r USING budget b
        WHERE r.receipt_id=b.receipt_id AND b.total<=$4 RETURNING b.size`, [roomRaw, nowMs, 1000-purged, 64*1024*1024-bytes]);
        purged += result.rowCount;
        for (const row of result.rows) bytes += row.size;
    }
    if (slot.rowCount) await client.query("UPDATE sovereign_envelope_maintenance SET last_purge_at_ms=floor(extract(epoch FROM clock_timestamp())*1000)::bigint WHERE opaque_room_ref=$1", [roomRaw]);
    return { purged, bytes };
}

export async function maintainEnvelopeLifecycle({ pool, roomRaw, routeKey, split = false }) {
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        const result = await maintainEnvelopesInTransaction(client, { roomRaw, routeKey, split });
        await client.query("COMMIT"); return result;
    } catch (error) { await client.query("ROLLBACK"); throw error; }
    finally { client.release(); }
}

/** PREVIEW：啟動即掃描，後續每秒輪詢。測試可明確限制房間，避免碰既有測資。 */
export async function sweepEnvelopeMaintenance({pool,routeKey,roomRaw,split=false,stopped=()=>false,limit=100}) {
        const rooms = roomRaw ? [roomRaw] : (await pool.query(`SELECT DISTINCT opaque_room_ref FROM (
            SELECT opaque_room_ref FROM sovereign_envelopes WHERE
                (state IN ('queued','leased','delivered','delivery_failed_terminal') AND expires_at_ms<=floor(extract(epoch FROM clock_timestamp())*1000))
                OR (state IN ('leased','delivered') AND lease_until_ms<=floor(extract(epoch FROM clock_timestamp())*1000)
                    AND EXISTS (SELECT 1 FROM sovereign_rooms r WHERE r.opaque_room_ref=sovereign_envelopes.opaque_room_ref
                        AND r.state NOT IN ('tombstoned','purged')))
                OR (state IN ('acked','expired','expired_revoked_device') AND purge_after_ms<=floor(extract(epoch FROM clock_timestamp())*1000))
            UNION ALL SELECT opaque_room_ref FROM sovereign_fanout_envelopes WHERE
                (state IN ('queued','leased','delivered','delivery_failed_terminal') AND expires_at_ms<=floor(extract(epoch FROM clock_timestamp())*1000))
                OR (state IN ('leased','delivered') AND lease_until_ms<=floor(extract(epoch FROM clock_timestamp())*1000)
                    AND EXISTS (SELECT 1 FROM sovereign_rooms r WHERE r.opaque_room_ref=sovereign_fanout_envelopes.opaque_room_ref
                        AND r.state NOT IN ('tombstoned','purged')))
                OR (state IN ('acked','expired','expired_revoked_device') AND purge_after_ms<=floor(extract(epoch FROM clock_timestamp())*1000))
            UNION ALL SELECT opaque_room_ref FROM sovereign_x3dh_acceptance_receipts
                WHERE purge_after_ms<=floor(extract(epoch FROM clock_timestamp())*1000)
            ) due LIMIT $1`,[limit])).rows.map((row) => row.opaque_room_ref);
        for (const ref of rooms) {
            if (stopped()) break;
            const batch = await maintainEnvelopeLifecycle({ pool, routeKey, roomRaw: ref, split });
            if (batch.purged > 0) await maintenancePause(100);
        }
}

export function startEnvelopeMaintenance({ pool, routeKey, roomRaw, split = false, onError = () => {}, intervalMs = 1000 }) {
    let stopped = false; let timer; let running;
    const run=()=>sweepEnvelopeMaintenance({pool,routeKey,roomRaw,split,stopped:()=>stopped});
    const tick = () => {
        running = run().catch(() => onError("EC_IDENTITY_UNAVAILABLE")).finally(() => {
            if (!stopped) { timer = setTimeout(tick, intervalMs); timer.unref(); }
        });
        return running;
    };
    const ready = tick();
    return { ready, stop: async () => { stopped = true; clearTimeout(timer); await running; } };
}

/** 已授權交易內獨占投遞；舊游標不能跳過未確認列。 */
export async function leaseEnvelopes(client, { table, roomRaw, routeHash, accountId, deviceId, envelopeId }) {
    if (!ENVELOPE_TABLES.includes(table)) throw new TypeError("unknown envelope store");
    // PREVIEW P2-7 A：直接呼叫共用租約函式也不可繞過終態守衛；鎖持續到呼叫者交易結束。
    const room = (await client.query("SELECT state FROM sovereign_rooms WHERE opaque_room_ref=$1 FOR SHARE", [roomRaw])).rows[0];
    if (!room || room.state === "tombstoned" || room.state === "purged") return [];
    const nowMs = await databaseTime(client);
    const owner = table === "sovereign_envelopes" ? "recipient_route_hash=$2" : "target_account_id=$2 AND target_device_id=$3";
    const args = table === "sovereign_envelopes" ? [roomRaw, routeHash, nowMs] : [roomRaw, accountId, deviceId, nowMs];
    const time = `$${args.length}`;
    const envelope = envelopeId === undefined ? "" : `AND envelope_id=$${args.push(envelopeId)}`;
    const rows = (await client.query(`SELECT * FROM ${table} WHERE opaque_room_ref=$1 AND ${owner}
        ${envelope} AND state='queued' AND expires_at_ms>${time} AND (next_eligible_at_ms IS NULL OR next_eligible_at_ms<=${time})
        ORDER BY sequence LIMIT 1000 FOR UPDATE SKIP LOCKED`, args)).rows;
    for (const row of rows) {
        await client.query(`UPDATE ${table} SET state='leased',leased_at_ms=$2,lease_until_ms=$2::bigint+30000,next_eligible_at_ms=NULL
            WHERE envelope_id=$1 AND state='queued'`, [row.envelope_id, nowMs]);
        await client.query(`UPDATE ${table} SET state='delivered',delivered_at_ms=$2 WHERE envelope_id=$1 AND state='leased'`, [row.envelope_id, nowMs]);
    }
    return rows;
}
