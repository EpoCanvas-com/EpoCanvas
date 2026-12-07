import { randomUUID } from "node:crypto";
import { check, coordCall, digest, signed, verified } from "../../../shared/internal/authority-coordination.mjs";
import { incarnation, sealedIncarnation, sameIncarnation } from "../../../shared/postgres/coordination-checkpoint.mjs";
import { admit } from "../../../shared/postgres/coordination-transaction.mjs";

async function local(pool, approval, ready, query, params) {
    return admit(pool,"maintenance",async()=>{
        const client=await pool.connect();
        let discard=false;
        try {
            await client.query("BEGIN");
            const current=approval.room.generation?await sealedIncarnation(client):await incarnation(client);
            sameIncarnation(current,approval.room);
            ready();
            const result=await client.query(query,params);
            ready();
            await client.query("COMMIT");
            return result.rows;
        } catch(error) {
            await client.query("ROLLBACK").catch(()=>{discard=true;});
            throw error;
        } finally {client.release(discard);}
    });
}

export async function deliverEposync({pool,approval,ready,transport,privateKey,publicKey,signal}) {
    if (signal?.aborted) return 0;
    const lease=randomUUID();
    const rows=await local(pool,approval,ready,`WITH candidates AS (
        SELECT o.event_id FROM room_eposync_outbox o WHERE
          ((o.status='pending' AND o.next_attempt_at<=now()) OR (o.status='leased' AND o.lease_until<=now()))
          AND NOT EXISTS (SELECT FROM room_eposync_outbox earlier WHERE earlier.room_id=o.room_id
            AND earlier.status NOT IN ('confirmed','superseded')
            AND (earlier.room_sequence,earlier.action)<(o.room_sequence,o.action))
        ORDER BY o.next_attempt_at,o.event_id LIMIT 4 FOR UPDATE OF o SKIP LOCKED
    ) UPDATE room_eposync_outbox o SET status='leased',attempts=least(attempts+1,65535),
        lease_id=$1,leased_at=now(),lease_until=now()+interval '15 seconds'
        FROM candidates c WHERE o.event_id=c.event_id RETURNING o.*`,[lease]);
    let confirmed=0;
    for (const row of rows) {
        if (signal?.aborted) break;
        ready();
        const operation={operation_id:row.event_id,action:row.action,room_id:row.room_id,room_sequence:row.room_sequence,
            content:row.content_bytes.toString("base64url"),content_sha256:row.content_sha256.toString("base64url")};
        // Include only the target incarnation in the signed request.
        const {db,db_oid,boot,instance,generation}=approval.auth;
        const claims={operation,auth:{db,db_oid,boot,instance,...(generation?{generation}:{})}};
        let status="confirmed", failure=null;
        try {
            const reply=await coordCall(transport,"eposync","eposync:write",{message:signed(privateKey,"eposync-operation",claims)});
            check(verified(publicKey,"eposync-confirmed",reply).request_digest===digest(claims));
        } catch(error) {
            // Even a reported refusal is untrusted until independently confirmed.
            status="pending";
            failure=error.errcode==="EC_IDEMPOTENCY_CONFLICT"?"identity_conflict":"unconfirmed";
        }
        const seconds=failure==="identity_conflict"?300:Math.min(300,2**Math.min(row.attempts,9));
        const settled=await local(pool,approval,ready,`UPDATE room_eposync_outbox SET status=$3,
            last_failure=$4,next_attempt_at=now()+make_interval(secs=>$5),lease_id=NULL,leased_at=NULL,lease_until=NULL
            WHERE event_id=$1 AND status='leased' AND lease_id=$2 AND lease_until>clock_timestamp()
            AND content_sha256=$6 RETURNING event_id`,[row.event_id,lease,status,failure,seconds,row.content_sha256]);
        if (status==="confirmed") confirmed+=settled.length;
    }
    return confirmed;
}
