import {randomUUID} from "node:crypto";
import {check} from "../../../shared/internal/authority-coordination.mjs";
import {sameIncarnation,sealedIncarnation} from "../../../shared/postgres/coordination-checkpoint.mjs";
import {admit,coordinated} from "../../../shared/postgres/coordination-transaction.mjs";
import {acquireWriterDomain} from "../../../shared/postgres/transport-writer.mjs";
import {issueEposyncCursor} from "./eposync-stream.mjs";
import {readLiveAuthority} from "./local-authorization.mjs";
import {ECCP_ENVELOPE_READ,scopeClaimAllows} from "./token-scopes.mjs";
import {verifyAccessToken} from "./token-wire.mjs";

async function databasePin(client) {
    const {rows}=await client.query(`SELECT substr(value,length('epocanvas.eposync_writer_domain=')+1) pin
        FROM pg_db_role_setting s CROSS JOIN LATERAL unnest(s.setconfig) value
        WHERE s.setdatabase=(SELECT oid FROM pg_database WHERE datname=current_database()) AND s.setrole=0
        AND starts_with(value,'epocanvas.eposync_writer_domain=')`);
    check(rows.length===1,"M2 writer pin unavailable");
    return rows[0].pin;
}

export async function openEposyncWriter({pool,dir,hostPath,issuerKeyring,roomContext}) {
    const run=await sealedIncarnation(pool),pin=await databasePin(pool);
    const writer=await acquireWriterDomain({dir,hostPath,pin,domain:"eposync"});
    const active=new Set(), finished=new Map();
    let closing=false;
    async function ready(client) {
        check(!closing,"M2 writer stopped");
        writer.assertLive();
        sameIncarnation(await sealedIncarnation(client),run);
        check(await databasePin(client)===pin,"M2 writer pin changed");
    }
    function bearer(token) {
        const user=verifyAccessToken(token,issuerKeyring);
        check(user.accepted,"EpoSync bearer refused");
        return user;
    }
    async function roomAuthority(token,roomId) {
        const user=bearer(token);
        await ready(pool);
        if (!roomId.startsWith("osr_")) return {roomId,generation:run.generation};
        const proof=await roomContext.eposyncContext(user.accountId,user.deviceId,roomId);
        check(proof.generation===run.generation,"room generation changed");
        return proof;
    }
    async function permission(client,user,roomId,proof) {
        await ready(client);
        check((await readLiveAuthority(client,user)).accepted);
        if (roomId.startsWith("osr_")) check(proof.epoch && proof.roomId===roomId && proof.generation===run.generation);
        else check((await client.query("SELECT FROM eposync_room_members WHERE room_id=$1 AND account_id=$2",
            [roomId,user.accountId])).rowCount===1);
    }
    async function materialize(client,event,user) {
        const {rows:[row]}=await client.query(`SELECT payload_json FROM eposync_events WHERE event_id=$1 AND room_id=$2 AND sequence=$3`,
            [event.event_id,event.room_id,event.sequence]);
        if (!row) return null;
        const payload=JSON.parse(row.payload_json);
        if (payload.type==="ec.msg.encrypted") {
            if (payload.recipient_account_id!==user.accountId || payload.recipient_device_id!==user.deviceId) return null;
            check(scopeClaimAllows(user.scope,ECCP_ENVELOPE_READ),"envelope read scope required");
        }
        return JSON.stringify({event_id:event.event_id,room_id:event.room_id,...payload});
    }
    async function settle(row,{status,at}) {
        const subject=[[row.account_id,row.device_id]];
        await coordinated(pool,subject,true,async client=>{
            await ready(client);
            const {rows:[outcome]}=await client.query(`UPDATE eposync_stream_handoffs h SET status=$3,
                activity=($3='delivered' AND NOT EXISTS (SELECT FROM eposync_stream_handoffs prior
                    WHERE prior.activity AND (prior.account_id,prior.device_id,prior.room_id,prior.event_id)=
                    (h.account_id,h.device_id,h.room_id,h.event_id)))
                WHERE handoff_id=$1 AND writer_id=$2 AND status='open' RETURNING activity`,[row.handoff_id,row.writer_id,status]);
            if (outcome?.activity) await client.query(`UPDATE device_registrations d SET last_authenticated_at=greatest(d.last_authenticated_at,
                least(clock_timestamp(),to_timestamp($3/1000.0))) FROM ecas_accounts a WHERE a.account_id=d.account_id AND a.account_state='active' AND d.account_id=$1
                AND d.device_id=$2 AND d.state='active' AND clock_timestamp()<d.last_authenticated_at+make_interval(days=>a.device_idle_timeout_days)
                AND NOT EXISTS(SELECT FROM authority_intents WHERE account_id=$1 AND (device_id IS NULL OR device_id=$2) AND confirmation IS NULL)`,
                [...subject[0],at]);
        });
        finished.delete(row.handoff_id);
    }
    async function deliver({token,event,sink}) {
        const user=bearer(token),roomId=event.room_id,subject=[[user.accountId,user.deviceId]];
        const id=randomUUID(),row={handoff_id:id,writer_id:writer.id,account_id:user.accountId,device_id:user.deviceId};
        check(active.size+finished.size<32,"M2 writer capacity reached");
        active.add(id);
        const outcome={status:"abandoned",at:null};
        let registered=false;
        try {
            const proof=await roomAuthority(token,roomId);
            const frame=await coordinated(pool,subject,false,async client=>{
                await permission(client,user,roomId,proof);
                const data=await materialize(client,event,user);
                if (data===null) return null;
                const cursor=await issueEposyncCursor({pool:client,roomId,sequence:event.sequence});
                await client.query(`INSERT INTO eposync_stream_handoffs
                    (handoff_id,account_id,device_id,room_id,event_id,sequence,writer_host,writer_id)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,[id,user.accountId,user.deviceId,roomId,event.event_id,event.sequence,writer.host,writer.id]);
                return {data,bytes:`id: ${cursor}\ndata: ${data}\n\n`};
            },{business:true});
            if (!frame) return;
            registered=true;
            const fresh=await roomAuthority(token,roomId);
            check(fresh.epoch===proof.epoch);
            await coordinated(pool,subject,false,async client=>{
                await permission(client,bearer(token),roomId,fresh);
                check((await client.query("SELECT FROM eposync_stream_handoffs WHERE handoff_id=$1 AND writer_id=$2 AND status='open'",
                    [id,writer.id])).rowCount===1);
                check(await materialize(client,event,user)===frame.data,"event withdrawn");
            },{business:true,afterCommit:()=>{
                bearer(token);
                writer.assertLive();
                check(!closing && !sink.destroyed && !sink.writableEnded && !sink.writableNeedDrain &&
                    sink.writableLength+Buffer.byteLength(frame.bytes)<=1024*1024,"stream unavailable");
                outcome.status="unknown";
                sink.write(frame.bytes);
                outcome.status="delivered";
                outcome.at=Date.now();
            }});
        } finally {
            if (registered) finished.set(id,outcome);
            active.delete(id);
            if (registered) await admit(pool,"business",()=>settle(row,outcome));
        }
    }
    async function recover() {
        return admit(pool,"maintenance",async()=>{
            await ready(pool);
            if (finished.size) {
                const {rows}=await pool.query("SELECT handoff_id FROM eposync_stream_handoffs WHERE handoff_id=ANY($1::uuid[]) AND status<>'open'",
                    [[...finished.keys()]]);
                for (const row of rows) finished.delete(row.handoff_id);
            }
            const {rows}=await pool.query(`SELECT handoff_id,account_id,device_id,writer_id,writer_host FROM eposync_stream_handoffs
                WHERE status='open' AND NOT (handoff_id=ANY($1::uuid[])) ORDER BY handoff_id LIMIT 32`,[[...active]]);
            for (const row of rows) {
                if (active.has(row.handoff_id)) continue;
                if (row.writer_id===writer.id) await settle(row,finished.get(row.handoff_id)??{status:"abandoned"});
                else await writer.afterExit(row.writer_host,row.writer_id,()=>settle(row,{status:"unknown"}));
            }
        });
    }
    return {roomAuthority,deliver,recover,close(){closing=true;}};
}
