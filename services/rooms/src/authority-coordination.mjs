import { setTimeout as delay } from "node:timers/promises";
import { EventEmitter } from "node:events";
import { deliverEposync } from "./eposync-delivery.mjs";
import { isMessageId, newUuidV7 } from "../../../shared/eccp/eccp-identifiers.mjs";
import { admitBusiness,coordinated, scopeHash } from "../../../shared/postgres/coordination-transaction.mjs";
import { checkpoint,compareLedgers,sameCheckpoint,incarnation,sameIncarnation,sealedIncarnation,sameSealedRun } from "../../../shared/postgres/coordination-checkpoint.mjs";
import { check, coordCall, coordRoute, dbMillis, decimal64, dependencySpecsFor, digest, operationScopes, requestGrant, signed, uuid, verified, verifyGrant } from "../../../shared/internal/authority-coordination.mjs";

export class BusinessRefusal extends Error {
    constructor(status,errcode,errorFields) {
        super(errcode);
        this.businessRefusal=true;
        this.status=status;
        this.errcode=errcode;
        if (errorFields) this.errorFields=errorFields;
    }
}

export class DependencyMismatch extends Error {
    constructor(specs) {
        super("authority dependencies changed");
        this.specs=specs;
    }
}

function logicalRequestId(operation, request) {
    const id=request?.request_id??request?.id;
    if (operation==="room.handshake.deposit" && id===request?.body?.message_id && isMessageId(id)) return id;
    return uuid(id);
}

async function cleanup(client,intent) {
    if (!["revoke_device","terminate_account"].includes(intent.kind)) return;
    const [account,device]=intent.subject, ms=await dbMillis(client);
    await client.query(`INSERT INTO room_dps_endpoint_revocations(dps_id,account_id,device_id,seq)
        SELECT dps_id,account_id,device_id,$3 FROM room_dps_endpoints($1,$2)
        ON CONFLICT(dps_id,account_id,device_id) DO NOTHING`,[account,device,intent.seq]);
    await client.query(`UPDATE authority_response_payloads SET payload=NULL,cleared_at_ms=$2
        WHERE scopes @> ARRAY[$1::text] AND payload IS NOT NULL`,[intent.scope_hash,ms]);
    // Retain exactly the rooms affected before route revocation fires its envelope cascade.
    const rooms=(await client.query(`SELECT opaque_room_ref FROM sovereign_room_members m
        WHERE account_id=$1 AND membership_state='joined' AND ($2::text IS NULL OR EXISTS(
            SELECT FROM sovereign_device_routes r WHERE r.opaque_room_ref=m.opaque_room_ref AND r.account_id=$1
            AND r.device_id=$2 AND r.route_state='active')) ORDER BY opaque_room_ref`,[account,device])).rows;
    await client.query(`UPDATE sovereign_device_routes SET route_state='revoked',revoked_at_ms=$3
        WHERE account_id=$1 AND ($2::text IS NULL OR device_id=$2) AND route_state='active'`,[account,device,ms]);
    // The local route trigger marks outstanding envelopes in this same transaction.
    await client.query(`INSERT INTO room_eposync_outbox(event_id,action,room_id,room_sequence,content_bytes)
        SELECT 'remove:'||e.envelope_id,'remove',ref.room,e.sequence,
          convert_to(jsonb_build_object('room_id',ref.room,'envelope_id',e.envelope_id)::text,'UTF8')
        FROM sovereign_envelopes e JOIN sovereign_device_routes r ON r.route_token_hash=e.recipient_route_hash
        CROSS JOIN LATERAL (SELECT 'osr_'||rtrim(translate(encode(e.opaque_room_ref,'base64'),'+/','-_'),'=') room) ref
        WHERE r.account_id=$1 AND ($2::text IS NULL OR r.device_id=$2) AND e.state='expired_revoked_device'
        ON CONFLICT(event_id) DO NOTHING`,[account,device]);
    await client.query(`UPDATE room_eposync_outbox a SET content_bytes=NULL,
        status=CASE WHEN a.status='confirmed' THEN a.status ELSE 'superseded' END,
        lease_id=NULL,leased_at=NULL,lease_until=NULL FROM sovereign_envelopes e
        JOIN sovereign_device_routes r ON r.route_token_hash=e.recipient_route_hash
        WHERE r.account_id=$1 AND ($2::text IS NULL OR r.device_id=$2) AND e.state='expired_revoked_device'
        AND a.event_id=e.envelope_id::text AND a.action='append' AND a.content_bytes IS NOT NULL`,[account,device]);
    for (const room of rooms) {
        await client.query(`UPDATE sovereign_room_members SET membership_state='revoked',ended_at_ms=$3
            WHERE opaque_room_ref=$1 AND account_id=$2 AND membership_state='joined' AND NOT EXISTS
            (SELECT FROM sovereign_device_routes WHERE opaque_room_ref=$1 AND account_id=$2 AND route_state='active')`,
            [room.opaque_room_ref,account,ms]);
    }
    await client.query(`UPDATE sovereign_fanout_envelopes SET state='expired_revoked_device',revoked_at_ms=$3::bigint,
        purge_after_ms=$3::bigint+86400000,lease_until_ms=NULL,next_eligible_at_ms=NULL,terminal_failed_at_ms=NULL
        WHERE target_account_id=$1 AND ($2::text IS NULL OR target_device_id=$2)
        AND state IN ('queued','leased','delivered','delivery_failed_terminal')`,[account,device,ms]);
    await client.query(`UPDATE sovereign_x3dh_acceptance_receipts SET purge_after_ms=$3 WHERE purge_after_ms>$3 AND
        ((initiator_account_id=$1 AND ($2::text IS NULL OR initiator_device_id=$2)) OR
        (responder_account_id=$1 AND ($2 IS NULL OR responder_device_id=$2)))`,[account,device,ms+86400000n]);
}

export function createRoomCoordination({pool,publicKey,privateKey,identity,operations=new Map(),operatorKey,writerAuthority}) {
    const fences=new EventEmitter();
    fences.setMaxListeners(0);
    let admitted=false;
    let generation=0;
    const finishedHandoffs=new Map();
    async function settle(id,subjects,deliveredGrant) {
        await coordinated(pool,subjects,false,async db=>{
            await db.query("UPDATE authority_handoffs SET completed=true WHERE handoff_id=$1 AND NOT completed",[id]);
            if (deliveredGrant) await db.query("UPDATE authority_consumptions SET activity=true,accounted=false WHERE grant_id=$1 AND NOT activity",[deliveredGrant]);
        });
        finishedHandoffs.delete(id);
    }
    async function survey() {
        const room=await checkpoint(pool,"room"), nonce=newUuidV7();
        const message=signed(privateKey,"room-checkpoint",{nonce,room});
        const reply=await coordCall(identity,"checkpoint","authority:checkpoint",{message});
        const proof=verified(publicKey,"auth-checkpoint",reply);
        check(proof.nonce===nonce && proof.room_digest===digest(room));
        compareLedgers(proof.auth,room);
        return {room,auth:proof.auth};
    }
    async function fence({intent}) {
        const g=verified(publicKey,"intent",intent);
        uuid(g.intent_id);
        check(["revoke_device","logout_all","replace_password","terminate_account"].includes(g.kind) &&
            (g.kind==="revoke_device")===(g.subject[1]!==null) && scopeHash(g.subject)===g.scope_hash && /^[1-9][0-9]*$/u.test(g.seq));
        return coordinated(pool,[g.subject],true,async client=>{
            const prior=(await client.query("SELECT intent,confirmation FROM authority_applied WHERE intent_id=$1",[g.intent_id])).rows[0];
            if (prior) {
                check(digest(prior.intent)===digest(intent));
                return prior.confirmation;
            }
            check(!(await client.query("SELECT FROM authority_handoffs WHERE NOT completed AND scopes @> ARRAY[$1::text] LIMIT 1",[g.scope_hash])).rowCount,
                "unsettled transport handoff");
            await client.query(`INSERT INTO authority_fences VALUES ($1,$2) ON CONFLICT (scope_hash)
                DO UPDATE SET max_seen_seq=greatest(authority_fences.max_seen_seq,excluded.max_seen_seq)`,[g.scope_hash,g.seq]);
            await cleanup(client,g);
            const confirmation=signed(privateKey,"applied",{intent_id:g.intent_id,seq:g.seq,intent_digest:digest(intent),cleanup:"complete"});
            await client.query("INSERT INTO authority_applied VALUES ($1,$2,$3,$4)",[g.intent_id,g.seq,intent,confirmation]);
            await client.query(`INSERT INTO linear_silo_audit_outbox(outbox_id,event_type,actor,subject,metadata,occurred_at)
                VALUES ($1,'AUTHORITY_FENCED',$2,$3,$4,clock_timestamp())`,[g.intent_id,g.actor,g.subject[0],{intent_id:g.intent_id,seq:g.seq}]);
            return confirmation;
        },{afterCommit:()=>fences.emit("applied",g.subject)});
    }
    async function finalStatus(grant,approval) {
        const deadline=performance.now()+1000;
        let reply,nonce;
        for (let attempt=1;attempt<=3;attempt++) {
            const remaining=Math.floor(deadline-performance.now());
            check(remaining>0,"grant status deadline");
            nonce=newUuidV7();
            try {
                reply=await coordCall(identity,"status","grant:status",{grant,nonce,generation:approval.auth.generation},remaining);
                break;
            } catch (error) {
                if (attempt===3 || error.peerStatus!==503) throw error;
                await delay(Math.min(remaining,attempt*8));
            }
        }
        const status=verified(publicKey,"status",reply);
        check(status.active===true && status.nonce===nonce && status.grant_digest===digest(grant));
        check(status.source.generation===approval.auth.generation);
        sameIncarnation(status.source,approval.auth);
        check(performance.now()<deadline,"grant status deadline");
    }
    async function protectedOperation({grant,operation,request},destination,handoff,extra={}) {
        const approval=admitted;
        check(approval,"business readiness closed");
        writerAuthority.assertLive();
        const claims=verifyGrant(publicKey,grant);
        const adapter=operations.get(operation);
        const policy=adapter?.security;
        const deliver=destination!==undefined;
        check(policy?.operation_id===operation && typeof adapter.authorize==="function" &&
            (deliver || typeof adapter.execute==="function") &&
            policy.dependencies==="transactional" && policy.request_binding==="canonical-digest" &&
            policy.response==="short-lived" && policy.idempotency==="logical-request" &&
            (["write","stateful-read"].includes(policy.kind)?
                policy.activity==="commit":
                ["read","protected-read"].includes(policy.kind) && policy.activity==="delivery"),
            "missing operation security contract");
        const expires=decimal64(claims.expires_at_ms),issued=decimal64(claims.issued_at_ms);
        check(adapter && claims.operation===operation && claims.request_hash===digest(request) && expires>issued && expires-issued<=30000n);
        const bindings=claims.bindings, subjects=bindings.map(b=>b.subject);
        const grantHash=digest(grant);
        let expiryDeadline;
        const material=await adapter.prepare?.(claims,request);
        const result=await coordinated(pool,subjects,false,async (client,requireSubjects)=>{
            const sampled=performance.now();
            const now=await dbMillis(client);
            expiryDeadline=sampled+Number(expires-now);
            sameIncarnation(approval.room.generation?await sealedIncarnation(client):await incarnation(client),approval.room);
            check(admitted===approval && now>=issued && now<expires);
            if (extra.enableSeqscanOff || adapter.enableSeqscanOff) await client.query("SET LOCAL enable_seqscan = off");
            // The adapter reads actual membership/epoch and related subjects on this snapshot.
            const dependencies=await adapter.authorize(client,claims,request,material);
            const actualSpecs=dependencySpecsFor(claims.account_id,claims.device_id,dependencies);
            const actual=actualSpecs.map(s=>s.subject);
            const boundSpecs=bindings.map(b=>({subject:b.subject,role:b.role??(b.subject[1]===null?"account":"caller")}));
            if (extra.rebuildable && (digest(actual)!==digest(subjects) || digest(actualSpecs)!==digest(boundSpecs))) {
                throw new DependencyMismatch(
                    actualSpecs.filter(s=>!(s.subject[0]===claims.account_id && s.subject[1]===claims.device_id))
                        .map(s=>[s.subject[0],s.subject[1],s.role]),
                );
            }
            requireSubjects(actual);
            check(digest(actual)===digest(subjects) && digest(actualSpecs)===digest(boundSpecs));
            for (const binding of bindings) {
                const row=(await client.query("SELECT max_seen_seq FROM authority_fences WHERE scope_hash=$1",[scopeHash(binding.subject)])).rows[0];
                check((row?.max_seen_seq??"0")===binding.seq);
            }
            const prior=(await client.query("SELECT * FROM authority_consumptions WHERE grant_id=$1",[claims.grant_id])).rows[0];
            const binding=digest([claims.request_hash,bindings]);
            const scopes=subjects.map(scopeHash);
            let bytes,committed,successId,activity;
            if (prior) {
                check(prior.grant_digest===grantHash);
                committed=prior.committed_at_ms;
                successId=prior.success_grant_id;
                activity=prior.activity;
            } else {
                check(!deliver,"missing materialized response");
                const key=logicalRequestId(operation,request);
                const logical=digest([claims.account_id,claims.device_id,operation,key]);
                const previous=(await client.query("SELECT * FROM authority_consumptions WHERE logical_key=$1 AND success_grant_id=grant_id",[logical])).rows[0];
                if (previous) {
                    const prevPayload=(await client.query("SELECT request_hash FROM authority_response_payloads WHERE success_grant_id=$1",[previous.grant_id])).rows[0];
                    if (prevPayload && prevPayload.request_hash!==claims.request_hash) {
                        throw new BusinessRefusal(409,policy.conflict_errcode??"EC_IDEMPOTENCY_CONFLICT");
                    }
                    check(previous.binding_digest===binding);
                    successId=previous.grant_id;
                    committed=previous.committed_at_ms;
                } else {
                    // Older reads keyed their ledger by Grant and retained no request ID.
                    // A matching legacy actor/device/operation cannot safely start another read.
                    if (policy.activity==="delivery") {
                        const prefix=JSON.stringify([claims.account_id,claims.device_id,operation]).slice(0,-1)+',"';
                        const unknown=await client.query(`SELECT FROM authority_consumptions c
                            WHERE c.success_grant_id=c.grant_id AND NOT EXISTS
                            (SELECT FROM authority_response_payloads p WHERE p.success_grant_id=c.grant_id)
                            AND c.logical_key=rtrim(translate(encode(sha256(convert_to($1 || c.grant_id::text || '"]','UTF8')),
                            'base64'),'+/','-_'),'=') LIMIT 1`,[prefix]);
                        check(!unknown.rowCount,"legacy read material unavailable");
                    }
                    bytes=await adapter.execute(client,claims,request,material);
                    check(Buffer.isBuffer(bytes) && bytes.length<=1024*1024);
                    successId=claims.grant_id;
                    committed=String(await dbMillis(client));
                }
                activity=policy.activity==="commit" && extra.suppressActivity!==true;
                await client.query(`INSERT INTO authority_consumptions(grant_id,grant_digest,committed_at_ms,logical_key,binding_digest,success_grant_id,activity)
                    VALUES ($1,$2,$3,$4,$5,$6,$7)`,[claims.grant_id,grantHash,committed,logical,binding,successId,activity]);
                if (!previous) await client.query(`INSERT INTO authority_response_payloads
                    (success_grant_id,account_id,device_id,scopes,request_hash,binding_digest,payload,retain_until_ms)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8::bigint+86400000)`,
                    [successId,claims.account_id,claims.device_id,scopes,claims.request_hash,binding,bytes,committed]);
            }
            if (!bytes) {
                const row=(await client.query(`SELECT payload,retain_until_ms FROM authority_response_payloads WHERE success_grant_id=$1
                    AND account_id=$2 AND device_id=$3 AND scopes=$4 AND request_hash=$5 AND binding_digest=$6
                    AND payload IS NOT NULL AND retain_until_ms>floor(extract(epoch FROM clock_timestamp())*1000)`,
                    [successId,claims.account_id,claims.device_id,scopes,claims.request_hash,binding])).rows[0];
                check(row,"response material unavailable");
                expiryDeadline=Math.min(expiryDeadline,sampled+Number(BigInt(row.retain_until_ms)-now));
                bytes=row.payload;
            }
            const output={bytes,receipt:signed(privateKey,"success",{grant_id:claims.grant_id,success_grant_id:successId,grant_digest:grantHash,committed_at_ms:committed,activity})};
            if (deliver) {
                handoff.subjects=subjects;
                await client.query("INSERT INTO authority_handoffs(handoff_id,writer_host,writer_id,subjects,scopes) VALUES ($1,$2,$3,$4,$5)",
                    [handoff.id,handoff.owner.host,handoff.owner.id,JSON.stringify(subjects),subjects.map(scopeHash)]);
            }
            await finalStatus(grant,approval);
            check(admitted===approval && performance.now()<expiryDeadline && BigInt(Date.now())<expires);
            return output;
        },{
            business:!deliver && !extra.businessAdmitted,
            maxAttempts:extra.maxAttempts??3,
            retrySerialization:true,
            beforeBegin:deliver ? undefined : adapter.beforeBegin ?? extra.beforeBegin,
            simulatePreCommitDisconnect:extra.simulatePreCommitDisconnect===true,
            simulatePostCommitDisconnect:extra.simulatePostCommitDisconnect===true,
            afterCommit:deliver?({bytes,receipt})=>{
                handoff.owner.assertLive();
                check(admitted===approval && performance.now()<expiryDeadline && BigInt(Date.now())<expires && !destination.destroyed && !destination.writableEnded &&
                    !destination.writableNeedDrain && bytes.length+destination.writableLength<=1024*1024);
                // Node write transfers ownership synchronously. Never await drain while holding session locks.
                if (policy.replay_status && receipt.claims.success_grant_id !== claims.grant_id && "statusCode" in destination) {
                    destination.statusCode = policy.replay_status;
                }
                destination.write(bytes);
                handoff.deliveredGrant=receipt.claims.success_grant_id;
            }:undefined,
        });
        return extra.withBytes ? result : result.receipt;
    }
    let orphanCursor=null,accountCursor=null,recovery;
    async function page(query,key,cursor) {
        const rows=(await pool.query(query+" AND ($1::uuid IS NULL OR "+key+">$1) ORDER BY "+key+" LIMIT 16",[cursor])).rows;
        if (cursor && rows.length<16) rows.push(...(await pool.query(query+" AND "+key+"<=$1 ORDER BY "+key+" LIMIT $2",[cursor,16-rows.length])).rows);
        return rows;
    }
    async function recoverBatch() {
        let failure;
        async function attempt(work) {
            try {await work();} catch(error) {failure??=error;}
        }
        await pool.query(`UPDATE authority_response_payloads SET payload=NULL,cleared_at_ms=floor(extract(epoch FROM clock_timestamp())*1000)
            WHERE success_grant_id IN (SELECT success_grant_id FROM authority_response_payloads
            WHERE payload IS NOT NULL AND retain_until_ms<=floor(extract(epoch FROM clock_timestamp())*1000)
            ORDER BY retain_until_ms,success_grant_id LIMIT 64 FOR UPDATE SKIP LOCKED)`);
        const pending=[];
        for (const h of finishedHandoffs.values()) {pending.push(h);if (pending.length===16) break;}
        for (const h of pending) {
            finishedHandoffs.delete(h.id);
            finishedHandoffs.set(h.id,h);
            await attempt(()=>settle(h.id,h.subjects,h.deliveredGrant));
        }
        const orphaned=await page("SELECT handoff_id,writer_host,writer_id,subjects FROM authority_handoffs WHERE NOT completed","handoff_id",orphanCursor);
        for (const row of orphaned) {
            orphanCursor=row.handoff_id;
            if (writerAuthority) await attempt(()=>writerAuthority.afterExit(row.writer_host,row.writer_id,()=>settle(row.handoff_id,row.subjects)));
        }
        const rows=await page("SELECT grant_id,success_grant_id,grant_digest,committed_at_ms,activity FROM authority_consumptions WHERE NOT accounted","grant_id",accountCursor);
        for (const row of rows) await attempt(async()=>{
            accountCursor=row.grant_id;
            const receipt=signed(privateKey,"success",row);
            const ack=verified(publicKey,"accounted",await coordCall(identity,"success","grant:success",{receipt}));
            check(ack.receipt_digest===digest(receipt));
            await pool.query("UPDATE authority_consumptions SET accounted=true WHERE grant_id=$1 AND activity=$2",[row.grant_id,row.activity]);
        });
        if (failure) throw failure;
        return rows.length;
    }
    function recover() {
        recovery??=recoverBatch().finally(()=>{recovery=undefined;});
        return recovery;
    }
    const routes=new Map([["fence",["authority:fence",fence]]]);
    async function deliver(input,sink) {
        check(sink && typeof sink.write==="function");
        check(admitted,"business readiness closed");
        const handoff={id:newUuidV7(),owner:writerAuthority};
        try { return await protectedOperation(input,sink,handoff); }
        finally {
            if (handoff.subjects) {
                finishedHandoffs.set(handoff.id,handoff);
                await settle(handoff.id,handoff.subjects,handoff.deliveredGrant);
            }
        }
    }
    const deliverAdmitted=(input,sink)=>admitBusiness(pool,()=>deliver(input,sink));
    async function recoverUncertainCommit({token,operation,request,lastGrant,specs,sink,onBeforeGrantIssue}) {
        const claims=verifyGrant(publicKey,lastGrant);
        const key=logicalRequestId(operation,request);
        const logical=digest([claims.account_id,claims.device_id,operation,key]);
        const {rows:[row]}=await pool.query(`SELECT c.grant_id,c.success_grant_id,c.binding_digest,p.payload,p.request_hash
                FROM authority_consumptions c
                LEFT JOIN authority_response_payloads p ON p.success_grant_id=c.success_grant_id
                WHERE c.grant_id=$1 OR (c.logical_key=$2 AND c.success_grant_id=c.grant_id)
                ORDER BY (c.grant_id=$1) DESC LIMIT 1`,[claims.grant_id,logical]);
        check(row && row.payload!==null && row.request_hash===claims.request_hash,"uncertain coordination commit unconfirmed");
        let recoveryGrant=lastGrant;
        if (row.grant_id!==claims.grant_id || BigInt(Date.now())+150n>=decimal64(claims.expires_at_ms)) {
            onBeforeGrantIssue?.();
            recoveryGrant=await requestGrant(identity,{token,operation,request,dependencies:specs});
        }
        const verifiedOut=await protectedOperation({grant:recoveryGrant,operation,request},undefined,undefined,{maxAttempts:1,withBytes:true,businessAdmitted:true});
        const receipt=sink
            ? await deliver({grant:recoveryGrant,operation,request},sink)
            : verifiedOut.receipt;
        return {accepted:true,bytes:verifiedOut.bytes,receipt};
    }
    async function executeAdmittedBearer({
        token,operation,request,deriveCandidates,sink,beforeBegin,enableSeqscanOff=false,
        maxSerializableRetries=8,onBeforeGrantIssue,onAfterGrantIssue,
        simulatePreCommitDisconnectOnce=false,simulatePostCommitDisconnectOnce=false,
    }) {
        check(admitted,"business readiness closed");
        check(typeof token==="string" && Object.hasOwn(operationScopes,operation),"unregistered coordination operation");
        logicalRequestId(operation,request);
        const overallDeadline=Date.now()+4500;
        let specs=typeof deriveCandidates==="function" ? await deriveCandidates() : (deriveCandidates??[]);
        let preDisconnect=simulatePreCommitDisconnectOnce, postDisconnect=simulatePostCommitDisconnectOnce;
        for (let rebuild=1;rebuild<=3;rebuild++) {
            check(Date.now()<overallDeadline,"coordination deadline");
            let grant;
            try {
                onBeforeGrantIssue?.();
                grant=await requestGrant(identity,{token,operation,request,dependencies:specs});
                await onAfterGrantIssue?.(grant);
            } catch (error) {
                if (error?.coordRefusal && !error.dependencyRefusal) {
                    return {accepted:false,httpStatus:error.status,errcode:error.errcode,
                        ...(error.errorFields?{errorFields:error.errorFields}:{})};
                }
                if (error?.dependencyRefusal && rebuild<3 && typeof deriveCandidates==="function") {
                    specs=await deriveCandidates();
                    continue;
                }
                throw error;
            }
            for (let ssiAttempt=0;ssiAttempt<maxSerializableRetries;ssiAttempt++) {
                check(Date.now()<overallDeadline,"coordination deadline");
                if (ssiAttempt>0 && BigInt(Date.now())+200n>=decimal64(grant.claims.expires_at_ms)) break;
                const usePre=preDisconnect, usePost=postDisconnect;
                preDisconnect=false; postDisconnect=false;
                try {
                    const consumed=await protectedOperation({grant,operation,request},undefined,undefined,{
                        maxAttempts:1,rebuildable:true,withBytes:true,businessAdmitted:true,beforeBegin,enableSeqscanOff,
                        simulatePreCommitDisconnect:usePre,simulatePostCommitDisconnect:usePost,
                    });
                    const receipt=sink ? await deliver({grant,operation,request},sink) : consumed.receipt;
                    return {accepted:true,bytes:consumed.bytes,receipt};
                } catch (error) {
                    if (error?.businessRefusal) {
                        return {accepted:false,httpStatus:error.status,errcode:error.errcode,
                            ...(error.errorFields?{errorFields:error.errorFields}:{})};
                    }
                    if (error?.uncertainCommit) {
                        return await recoverUncertainCommit({token,operation,request,lastGrant:grant,specs,sink,onBeforeGrantIssue});
                    }
                    if (error instanceof DependencyMismatch) {
                        if (rebuild>=3) throw error;
                        specs=typeof deriveCandidates==="function" ? await deriveCandidates() : error.specs;
                        break;
                    }
                    if ((error?.code==="40001" || error?.code==="40P01") && ssiAttempt+1<maxSerializableRetries && Date.now()+25<overallDeadline) {
                        await delay(Math.min(20,4*(ssiAttempt+1)));
                        continue;
                    }
                    throw error;
                }
            }
        }
        throw new Error("authority dependencies changed");
    }
    return {fence,survey,recover,consume:input=>protectedOperation(input),deliver:deliverAdmitted,
        watchStream(listener) {
            check(admitted,"business readiness closed");
            writerAuthority.assertLive();
            fences.on("applied",listener);
            return ()=>fences.off("applied",listener);
        },
        async deliverEposync(signal) {
            const approval=admitted;
            const ready=()=>{
                check(approval && admitted===approval,"business readiness closed");
                writerAuthority.assertLive();
            };
            ready();
            return deliverEposync({pool,approval,ready,transport:identity,privateKey,publicKey,signal});
        },
        candidates:(operation,caller,request)=>operations.get(operation).candidates(caller,request),
        executeBearer:input=>admitBusiness(pool,()=>executeAdmittedBearer(input)),
        async admitSealed() {
            admitted=false;
            const attempt=++generation;
            check(writerAuthority?.host.startsWith("flock-v1/"),"pinned writer required");
            writerAuthority.assertLive();
            const room=await sealedIncarnation(pool),nonce=newUuidV7();
            const message=signed(privateKey,"sealed-room-run",{nonce,room});
            const reply=await coordCall(identity,"generation","authority:checkpoint",{message});
            const proof=verified(publicKey,"sealed-auth-run",reply);
            check(proof.nonce===nonce && proof.room_digest===digest(room));
            sameSealedRun(proof.auth,room);
            sameIncarnation(await sealedIncarnation(pool),room);
            check(attempt===generation);
            admitted={room,auth:proof.auth};
        },
        async admit(approval) {
            admitted=false;
            const attempt=++generation;
            check(writerAuthority,"protected writer unavailable");
            writerAuthority.assertLive();
            const approved=verified(operatorKey,"offline-checkpoint",approval);
            const observed=await survey();
            sameCheckpoint(observed,approved);
            sameCheckpoint(await checkpoint(pool,"room"),approved.room);
            check(attempt===generation);
            admitted=observed;
        },close:()=>{generation++;admitted=false;},route:(m,p)=>coordRoute(m,p,routes)};
}
