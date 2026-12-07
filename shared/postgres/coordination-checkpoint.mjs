import { check, digest } from "../internal/authority-coordination.mjs";

const incarnationSql="current_database() db,d.oid::text db_oid,current_setting('epocanvas.instance_id') instance,extract(epoch FROM pg_postmaster_start_time())::text boot";
export async function incarnation(client) {
    return (await client.query("SELECT "+incarnationSql+" FROM pg_database d WHERE d.datname=current_database()")).rows[0];
}
// Only the controller that verified the external seal owns this lock as a superuser.
export async function sealedIncarnation(client) {
    const {rows}=await client.query(`SELECT ${incarnationSql},a.application_name AS generation FROM pg_database d
        JOIN pg_locks l ON l.database=d.oid JOIN pg_stat_activity a ON a.pid=l.pid
        JOIN pg_roles r ON a.usesysid=r.oid WHERE d.datname=current_database() AND r.rolsuper
        AND l.locktype='advisory' AND l.granted AND l.classid=1162891075 AND l.objid=7401
        AND l.objsubid=2 AND l.mode='ExclusiveLock' AND EXISTS (SELECT FROM pg_db_role_setting s,
        unnest(s.setconfig) v WHERE s.setdatabase=d.oid AND s.setrole=0 AND starts_with(v,'epocanvas.seal_installation='))`);
    check(rows.length===1 && /^sealed\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(rows[0].generation),
        "sealed generation unavailable");
    return rows[0];
}
export function sameSealedRun(auth,room) {
    check(auth.generation===room.generation && auth.boot===room.boot && auth.instance===room.instance && auth.db!==room.db,
        "different recovery generations");
}
export function sameIncarnation(current,approved) {
    check(Object.keys(current).every(k=>current[k]===approved[k]),"database incarnation changed");
}

// One statement, one snapshot. WAL position and postmaster incarnation make this a
// conservative same-cluster checkpoint: even unrelated WAL may require a new cut.
export async function checkpoint(pool,domain) {
    const auth=domain==="auth";
    check(auth || domain==="room");
    const intents=auth?"authority_intents":"authority_applied";
    const success=auth?"authority_successes JOIN authority_grants USING(grant_id)":"authority_consumptions";
    const local=auth?`(SELECT coalesce(max(seq),0) FROM authority_sequence)=(SELECT count(*) FROM authority_intents)
        AND NOT EXISTS(SELECT FROM authority_intents WHERE confirmation IS NULL)
        AND NOT EXISTS(SELECT FROM eposync_stream_handoffs WHERE status='open')`:
        `NOT EXISTS(SELECT FROM (SELECT intent->'claims'->>'scope_hash' AS scope_hash,max(seq) AS max_seen_seq
            FROM authority_applied GROUP BY 1) expected FULL JOIN authority_fences f USING(scope_hash)
            WHERE expected.max_seen_seq IS DISTINCT FROM f.max_seen_seq)
        AND NOT EXISTS(SELECT FROM authority_handoffs WHERE NOT completed)`;
    const {rows:[row]}=await pool.query(`WITH pos AS MATERIALIZED (SELECT pg_current_wal_insert_lsn() lsn)
        SELECT ${incarnationSql},lsn::text wal,pg_walfile_name(lsn) segment,
        (${local}) AND (SELECT count(*)=coalesce(max(seq),0) FROM ${intents}) consistent,
        (SELECT encode(sha256(convert_to(coalesce(string_agg(encode(sha256(convert_to(
            jsonb_build_array(seq::text,intent,confirmation)::text,'UTF8')),'hex'),'' ORDER BY seq),''),'UTF8')),'hex')
            FROM ${intents}) intents,
        (SELECT encode(sha256(convert_to(coalesce(string_agg(encode(sha256(convert_to(
            jsonb_build_array(grant_id,success_grant_id,grant_digest,committed_at_ms::text,activity)::text,'UTF8')),'hex'),'' ORDER BY grant_id),''),'UTF8')),'hex')
            FROM ${success}) successes
        FROM pos,pg_database d WHERE d.datname=current_database()`);
    check(row.consistent,"incomplete coordination ledger");
    return row;
}
export function compareLedgers(a,r) {
    const matches=a.consistent && r.consistent && a.instance===r.instance && a.db!==r.db &&
        a.boot===r.boot && a.segment===r.segment && a.wal===r.wal &&
        a.intents===r.intents && a.successes===r.successes;
    if (!matches) {
        const fields=["instance","boot","segment","wal","intents","successes"].filter(key=>a[key]!==r[key]);
        console.warn("Checkpoint mismatch", {fields,consistent:Boolean(a.consistent && r.consistent),distinctDatabases:a.db!==r.db,
            authWal:a.wal,roomWal:r.wal});
    }
    check(matches,"checkpoint mismatch");
}
export function sameCheckpoint(observed,approved) {
    check(digest(observed)===digest(approved),"unverified recovery point");
}
