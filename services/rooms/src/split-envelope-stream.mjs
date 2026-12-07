import { newUuidV7 } from "../../../shared/eccp/eccp-identifiers.mjs";
import { admitBusiness } from "../../../shared/postgres/coordination-transaction.mjs";
import { BusinessRefusal } from "./authority-coordination.mjs";
import { liveReceiptDps } from "./x3dh-acceptance.mjs";

export async function streamSplitEnvelopes({pool,coordination,identityClient,token,scope,response,caller,routeHash,after,
    authorizeRouteOwner,watchEnvelopeRoom,pollMs,heartbeatMs}) {
    let closed=false,timer,unsubscribe,lastReceipt,lastHeartbeat=performance.now();
    function close() {
        if (closed) return;
        closed=true;
        clearTimeout(timer);
        unsubscribe?.();
        if (!response.destroyed && response.headersSent) response.end();
    }
    unsubscribe=coordination.watchStream(([account,device])=>{
        if (account===caller.accountId && (device===null || device===caller.deviceId)) close();
    });
    response.once("close",close);
    async function owner() {
        const live=await identityClient.authorize(token,scope);
        if (!live.accepted) throw new BusinessRefusal(live.http_status,live.errcode);
        const decision=await admitBusiness(pool,()=>authorizeRouteOwner(pool,routeHash,caller));
        if (!decision.accepted) throw new BusinessRefusal(decision.httpStatus,decision.errcode);
        return decision.owner;
    }
    async function tick(room) {
        if (closed || response.destroyed) return close();
        try {
            if (response.writableNeedDrain) return close();
            if (performance.now()-lastHeartbeat>=heartbeatMs) {
                await owner();
                if (closed) return;
                response.write(": ping\n\n");
                lastHeartbeat=performance.now();
            }
            const pending=await admitBusiness(pool,()=>pool.query(`SELECT envelope_id FROM (
                SELECT envelope_id,sequence FROM sovereign_envelopes WHERE recipient_route_hash=$1 AND state='queued'
                    AND expires_at_ms>floor(extract(epoch FROM now())*1000)
                    AND coalesce(next_eligible_at_ms,0)<=floor(extract(epoch FROM now())*1000)
                UNION ALL SELECT envelope_id,sequence FROM sovereign_fanout_envelopes WHERE opaque_room_ref=$2 AND target_account_id=$3
                    AND target_device_id=$4 AND state='queued' AND expires_at_ms>floor(extract(epoch FROM now())*1000)
                    AND coalesce(next_eligible_at_ms,0)<=floor(extract(epoch FROM now())*1000)
                ) eligible ORDER BY sequence LIMIT 1`,
                [routeHash,room.roomRaw,caller.accountId,caller.deviceId]));
            if (!closed && pending.rowCount) {
                const request={id:newUuidV7(),routeHash:routeHash.toString("base64url"),after:String(after),
                    envelopeId:pending.rows[0].envelope_id,body:{}};
                const result=await coordination.executeBearer({token,operation:"envelope.stream",request,
                    deriveCandidates:()=>coordination.candidates("envelope.stream",caller,request),sink:response});
                if (!result.accepted && result.httpStatus!==204) return close();
            }
            if (closed || response.writableNeedDrain) return close();
            const hint=await admitBusiness(pool,()=>pool.query(`SELECT receipt_seq FROM sovereign_x3dh_acceptance_receipts r
                WHERE opaque_room_ref=$1 AND initiator_account_id=$2 AND initiator_device_id=$3
                AND receipt_seq>$4 AND purge_after_ms>floor(extract(epoch FROM now())*1000) AND ${liveReceiptDps}
                ORDER BY receipt_seq LIMIT 1`,
                [room.roomRaw,caller.accountId,caller.deviceId,lastReceipt]));
            if (!closed && hint.rowCount) {
                const sequence=hint.rows[0].receipt_seq;
                const operation="room.x3dh_receipt.stream";
                const request={id:newUuidV7(),routeHash:routeHash.toString("base64url"),body:{},sequence,
                    params:"after_seq="+String(BigInt(sequence)-1n)+"&limit=1"};
                const result=await coordination.executeBearer({token,operation,request,sink:response,
                    deriveCandidates:()=>coordination.candidates(operation,caller,request)});
                if (!result.accepted && result.httpStatus!==204) return close();
                lastReceipt=sequence;
            }
            if (!closed) timer=setTimeout(()=>void tick(room),pollMs);
        } catch {close();}
    }
    try {
        const room=await owner();
        const head=await admitBusiness(pool,()=>pool.query(`SELECT coalesce(max(receipt_seq),0) seq
            FROM sovereign_x3dh_acceptance_receipts WHERE opaque_room_ref=$1 AND initiator_account_id=$2 AND initiator_device_id=$3`,
            [room.roomRaw,caller.accountId,caller.deviceId]));
        lastReceipt=head.rows[0].seq;
        if (closed || response.destroyed) throw new BusinessRefusal(403,"EC_TOKEN_OBSOLETE");
        watchEnvelopeRoom(room.roomRaw);
        response.writeHead(200,{"cache-control":"no-cache","content-type":"text/event-stream; charset=utf-8",
            connection:"keep-alive","x-accel-buffering":"no"});
        response.flushHeaders();
        void tick(room);
    } catch(error) {close();throw error;}
}
