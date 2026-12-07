import { createHmac,createPublicKey,generateKeyPairSync } from "node:crypto";
import { admit, admitBusiness, authoritySequenceKey, coordinated, scopeHash } from "../../../shared/postgres/coordination-transaction.mjs";
import { checkpoint,compareLedgers,incarnation,sealedIncarnation,sameSealedRun } from "../../../shared/postgres/coordination-checkpoint.mjs";
import { check, coordCall, coordRoute, dbMillis, decimal64, dependencySpecsFor, digest, operationScopes, signed, subjectsFor, uuid, verified, verifyGrant } from "../../../shared/internal/authority-coordination.mjs";
import { newUuidV7 } from "../../../shared/eccp/eccp-identifiers.mjs";
import { readLiveAuthority } from "./local-authorization.mjs";
import { verifyAccessToken } from "./token-wire.mjs";
import { invalidationScopes,scopeClaimAllows } from "./token-scopes.mjs";
import { hashAccountPassword, verifyPasswordStep } from "./password-verifier.mjs";
import { validDevice } from "../../../shared/internal/service-http.mjs";
import { deviceSnapshot } from "./internal-identity.mjs";
import { receiveEposync } from "./eposync-operations.mjs";

async function operationRoster(client, operation, bindings) {
    const receipt = operation === "room.x3dh_receipt.post";
    const pins = operation.startsWith("room.device_pins.") || operation === "envelope.ack" || receipt;
    if (!pins && operation !== "envelope.fanout" && operation !== "envelope.fanout.initial") return;
    const accounts = bindings.filter(b => b.subject[1] === null).map(b => b.subject[0]).sort();
    const snapshot = async purpose => {
        const result = await deviceSnapshot(client, {accounts, purpose, cap:16}, 16);
        check(result.status === 200);
        return result.body.devices;
    };
    if (pins) return {pins_digest:digest(await snapshot("pins")), ...(receipt ? {ranked:await snapshot("roster")} : {})};
    return {active_digest:digest(await snapshot("active")), ranked:await snapshot("roster")};
}

// Include all finalized intents in the subject clock. A pending intent closes it.
async function inspect(client,target,deadlines) {
    const spec=Array.isArray(target)?{subject:target,role:target[1]===null?"account":"caller"}:target;
    const {subject,role}=spec;
    const [account,device]=subject;
    check(device===null?role==="account":["caller","active","signer","passive"].includes(role));
    const {rows:[row]}=await client.query(`SELECT a.account_state,a.token_version,
        d.device_id,d.state,d.revoked_at,d.key_version::text AS key_version,
        octet_length(d.device_encryption_key_public) AS enc_len,
        octet_length(i.identity_key_public) AS ik_len,
        clock_timestamp() < d.last_authenticated_at+make_interval(days=>a.device_idle_timeout_days) fresh,
        floor(extract(epoch FROM d.last_authenticated_at+make_interval(days=>a.device_idle_timeout_days))*1000)::bigint idle_deadline,
        (SELECT max(seq) FROM authority_intents WHERE scope_hash=$3) seq,
        EXISTS(SELECT FROM authority_intents WHERE account_id=$1
            AND (device_id IS NULL OR ($2::text IS NOT NULL AND device_id=$2)) AND confirmation IS NULL) pending
        FROM ecas_accounts a
        LEFT JOIN device_registrations d ON d.account_id=a.account_id AND d.device_id=$2
        LEFT JOIN x3dh_device_identities i ON i.account_id=d.account_id AND i.device_id=d.device_id
        WHERE a.account_id=$1 FOR SHARE OF a`,[account,device,scopeHash(subject)]);
    const requireFresh=role==="caller" || role==="active";
    const requireSignerKey=role==="signer";
    const ok=row?.account_state==="active" && !row.pending && (device===null || (
        row.device_id===device && row.state==="active" && !row.revoked_at && row.enc_len===32 &&
        (!requireSignerKey || (row.ik_len===32 && row.key_version!==null)) &&
        (!requireFresh || row.fresh)
    ));
    if (!ok) {
        if (role!=="caller") {
            throw Object.assign(new Error("authorization refused"),{
                coordRefusal:true,dependencyRefusal:true,status:409,errcode:"EC_TOKEN_VERSION_RACE"
            });
        }
        check(false);
    }
    if (device!==null && requireFresh && deadlines) deadlines.push(decimal64(String(row.idle_deadline)));
    return device===null
        ? {subject,role,seq:row.seq??"0",token_version:String(row.token_version)}
        : {subject,role,seq:row.seq??"0",token_version:String(row.token_version),key_version:String(row.key_version)};
}

export function createAuthorityCoordination({pool,issuerKeyring,privateKey,peerKey}) {
    const publicKey=createPublicKey(privateKey);
    const grantKeys=generateKeyPairSync("ed25519");
    const certificate=signed(privateKey,"grant-verification-key",{spki:grantKeys.publicKey.export({type:"spki",format:"der"}).toString("base64url")});
    const authenticate=token=>{
        const user=verifyAccessToken(token,issuerKeyring);
        check(user.accepted);
        return user;
    };
    async function issueDigest({token,request_hash,operation,dependencies}) {
        check(typeof request_hash==="string" && /^[A-Za-z0-9_-]{43}$/u.test(request_hash) &&
            Buffer.from(request_hash,"base64url").toString("base64url")===request_hash);
        const user=verifyAccessToken(token,issuerKeyring);
        if (!user.accepted) {
            throw Object.assign(new Error("authorization refused"),{
                coordRefusal:true,status:401,errcode:user.invalidVersion?"EC_TOKEN_VERSION_INVALID":"EC_ACCESS_TOKEN_INVALID"
            });
        }
        check(Object.hasOwn(operationScopes,operation));
        if (!scopeClaimAllows(user.scope,operationScopes[operation])) {
            throw Object.assign(new Error("authorization refused"),{
                coordRefusal:true,status:403,errcode:"EC_INTERNAL_SCOPE_REQUIRED"
            });
        }
        const specs=dependencySpecsFor(user.accountId,user.deviceId,dependencies);
        const subjects=specs.map(s=>s.subject);
        try {
            return await coordinated(pool,subjects,false,async client=>{
                const live=await readLiveAuthority(client,user);
                if (!live.accepted) {
                    throw Object.assign(new Error("authorization refused"),{
                        coordRefusal:true,status:live.httpStatus,errcode:live.errcode,errorFields:live.errorFields
                    });
                }
                const bindings=[],deadlines=[];
                for (const spec of specs) bindings.push(await inspect(client,spec,deadlines));
                if (!verifyAccessToken(token,issuerKeyring).accepted) {
                    throw Object.assign(new Error("authorization refused"),{
                        coordRefusal:true,status:401,errcode:"EC_ACCESS_TOKEN_INVALID"
                    });
                }
                const now=await dbMillis(client);
                const tokenExpiry=BigInt(JSON.parse(Buffer.from(token.split(".")[1],"base64url")).exp)*1000n;
                const expires=[tokenExpiry,...deadlines].reduce((a,b)=>a<b?a:b,now+30000n);
                check(expires>now);
                const claims={grant_id:newUuidV7(),account_id:user.accountId,device_id:user.deviceId,token_version:String(user.tokenVersion),
                    operation,request_hash,bindings,issued_at_ms:String(now),expires_at_ms:String(expires)};
                const roster = await operationRoster(client, operation, bindings);
                if (roster) claims.device_snapshot = roster;
                const grant={...signed(grantKeys.privateKey,"grant",claims),certificate};
                await client.query("INSERT INTO authority_grants VALUES ($1,$2,$3,$4)",[claims.grant_id,digest(grant),claims,expires]);
                return grant;
            },{business:true,retrySerialization:true});
        } catch (error) {
            if (error?.errcode==="EC_DEVICE_IDLE_EXPIRED" && !error.dependencyRefusal) {
                await admitBusiness(pool,()=>pool.query(`UPDATE ecas_access_sessions SET state='revoked',revoked_at=clock_timestamp()
                    WHERE account_id=$1 AND device_id=$2 AND state='active'`,[user.accountId,user.deviceId])).catch(()=>{});
            }
            throw error;
        }
    }
    async function status({grant,nonce,generation}) {
        uuid(nonce);
        const claims=verifyGrant(publicKey,grant);
        let source;
        const active=await coordinated(pool,claims.bindings.map(b=>b.subject),false,async client=>{
            source=generation===undefined?await incarnation(client):await sealedIncarnation(client);
            check(generation===source.generation);
            const {rows}=await client.query("SELECT FROM authority_grants WHERE grant_id=$1 AND grant_digest=$2 AND expires_at_ms>floor(extract(epoch from clock_timestamp())*1000)",
                [claims.grant_id,digest(grant)]);
            if (!rows.length) return false;
            const roster = await operationRoster(client, claims.operation, claims.bindings);
            if (roster && digest(roster) !== digest(claims.device_snapshot)) return false;
            for (const binding of claims.bindings) {
                try {
                    const current=await inspect(client,{subject:binding.subject,role:binding.role??(binding.subject[1]===null?"account":"caller")});
                    if (digest(current)!==digest(binding)) return false;
                }
                catch (error) { if (error.message==="authorization refused") return false; throw error; }
            }
            return decimal64(claims.expires_at_ms)>await dbMillis(client);
        });
        return signed(privateKey,"status",{nonce,grant_digest:digest(grant),active,source});
    }
    const pendingAccounts=new Set();
    async function beginIntent(input,publicRequest) {
        const user=authenticate(input.token);
        check(Object.hasOwn(invalidationScopes,input.kind) && scopeClaimAllows(user.scope,invalidationScopes[input.kind]),"missing invalidation permission");
        return admitBusiness(pool,async()=>{
            if (pendingAccounts.has(user.accountId) || pendingAccounts.size>=4) throw new Error("intent admission saturated");
            pendingAccounts.add(user.accountId);
            try {return await allocateIntent(input,user,publicRequest);}
            finally {pendingAccounts.delete(user.accountId);}
        });
    }
    async function allocateIntent(input,user,publicRequest) {
        const {token,intent_id,kind,target_device=null,currentPassword,newPassword,client_request_id}=input;
        const fields=["token","intent_id","kind","target_device"];
        if (kind==="replace_password") fields.push("currentPassword","newPassword");
        if (kind==="revoke_device" && client_request_id!==undefined) fields.push("client_request_id");
        check(Object.keys(input).every(k=>fields.includes(k)));
        uuid(intent_id);
        const account=user.accountId, actor=user.deviceId;
        check(["logout_all","revoke_device","terminate_account","replace_password"].includes(kind));
        check(kind==="revoke_device"?target_device!==null && target_device!==actor:target_device===null);
        const subject=[account,target_device];
        const hash=scopeHash(subject);
        let replacement=null,checkedVerifier=null;
        const request={intent_id,kind,account,actor,target_device,token_version:String(user.tokenVersion)};
        if (publicRequest) request.public_request=publicRequest;
        if (client_request_id!==undefined) request.client_request_id=client_request_id;
        if (kind==="replace_password") {
            check(typeof newPassword==="string" && Buffer.byteLength(newPassword)>=8 && Buffer.byteLength(newPassword)<=1024 &&
                typeof currentPassword==="string" && Buffer.byteLength(currentPassword)<=1024 && newPassword!==currentPassword);
            request.password_binding=createHmac("sha256",privateKey.export({type:"pkcs8",format:"der"}))
                .update(digest(["credential-transition-v1",intent_id,account,actor,currentPassword,newPassword])).digest("base64url");
            const found=await pool.query("SELECT request_hash FROM authority_intents WHERE intent_id=$1",[intent_id]);
            if (!found.rowCount) {
                const row=(await pool.query("SELECT password_hash FROM ecas_account_passwords WHERE account_id=$1",[account])).rows[0];
                check(row && await verifyPasswordStep(pool,account,row.password_hash,currentPassword,{admitted:true,
                    authorize:async db=>{check((await readLiveAuthority(db,user)).accepted);await inspect(db,[account,null]);await inspect(db,[account,actor]);}}));
                checkedVerifier=row.password_hash;
            }
            const salt=Buffer.from(digest(["password-intent",account,intent_id]),"base64url").subarray(0,16);
            replacement=await hashAccountPassword(newPassword,salt);
            request.replacement_digest=digest(replacement);
        }
        return coordinated(pool,[[account,actor],subject],true,async client=>{
            const prior=(await client.query(`SELECT intent FROM authority_intents WHERE intent_id=$1 OR
                ($2::text IS NOT NULL AND account_id=$3 AND intent->'claims'->>'public_request'=$2)`,[intent_id,publicRequest??null,account])).rows[0];
            if (prior) {
                request.intent_id=prior.intent.claims.intent_id;
                if (digest(request)!==prior.intent.claims.request_hash) {
                    if (kind==="revoke_device" && client_request_id!==undefined) {
                        throw Object.assign(new Error("idempotency key reused"),{status:409,errcode:"EC_IDEMPOTENCY_KEY_REUSED"});
                    }
                    check(false);
                }
                return prior.intent.claims;
            }
            const live=await readLiveAuthority(client,user);
            if (!live.accepted) {
                throw Object.assign(new Error("authorization refused"),{status:live.httpStatus,errcode:live.errcode,errorFields:live.errorFields});
            }
            if (kind==="revoke_device" && client_request_id!==undefined) {
                const priorReq=(await client.query("SELECT account_id,initiator_device_id,target_device_id FROM ecas_revocation_requests WHERE request_id=$1",[client_request_id])).rows[0];
                if (priorReq && (priorReq.account_id!==account || priorReq.initiator_device_id!==actor || priorReq.target_device_id!==target_device)) {
                    throw Object.assign(new Error("idempotency key reused"),{status:409,errcode:"EC_IDEMPOTENCY_KEY_REUSED"});
                }
            }
            for (const dep of subjectsFor(account,actor,[subject])) {
                // Target revocation also applies to an idle device.
                if (target_device!==null && dep[1]===target_device) {
                    const targetRow=(await client.query(`SELECT state,
                        EXISTS(SELECT FROM authority_intents WHERE scope_hash=$3 AND confirmation IS NULL) AS pending
                        FROM device_registrations d WHERE account_id=$1 AND device_id=$2 FOR SHARE`,
                        [account,target_device,hash])).rows[0];
                    if (!targetRow) throw Object.assign(new Error("authorization refused"),{status:404,errcode:"EC_DEVICE_NOT_FOUND"});
                    if (targetRow.state!=="active") throw Object.assign(new Error("authorization refused"),{status:409,errcode:"EC_DEVICE_REVOKED_STATE_INVALID"});
                    check(!targetRow.pending);
                } else await inspect(client,dep);
            }
            // Do not overlap a broad credential transition with a device-specific mutation.
            if (target_device===null) check(!(await client.query("SELECT FROM authority_intents WHERE account_id=$1 AND confirmation IS NULL LIMIT 1",[account])).rowCount);
            if (kind==="replace_password") {
                const row=(await client.query("SELECT password_hash FROM ecas_account_passwords WHERE account_id=$1 FOR UPDATE",[account])).rows[0];
                check(checkedVerifier && row?.password_hash===checkedVerifier);
                check(!(await client.query("SELECT FROM authority_password_attempts WHERE account_id=$1 AND locked_until>clock_timestamp()",[account])).rowCount);
            }
            authenticate(token);
            const {rows:[{seq}]}=await client.query(`INSERT INTO authority_sequence VALUES (true,1)
                ON CONFLICT (singleton) DO UPDATE SET seq=authority_sequence.seq+1 RETURNING seq`);
            const claims={intent_id,seq,kind,subject,scope_hash:hash,request_hash:digest(request),actor,token_version:String(user.tokenVersion)};
            if (publicRequest) claims.public_request=publicRequest;
            if (client_request_id!==undefined) claims.client_request_id=client_request_id;
            await client.query(`INSERT INTO authority_intents(intent_id,seq,account_id,device_id,kind,scope_hash,request_hash,token_version,intent,replacement_verifier)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,[intent_id,seq,account,target_device,kind,hash,claims.request_hash,
                claims.token_version,signed(privateKey,"intent",claims),replacement]);
            return claims;
        },{extraLocks:[{key:authoritySequenceKey,exclusive:true}]});
    }
    async function resume(id,transport) {
        uuid(id);
        const {rows:[record]}=await pool.query(`SELECT intent,confirmation,EXISTS (
            SELECT FROM eposync_stream_handoffs h WHERE h.status='open' AND h.account_id=i.account_id
            AND (i.device_id IS NULL OR i.device_id=h.device_id)) AS writer_open
            FROM authority_intents i WHERE intent_id=$1`,[id]);
        check(record);
        check(record.confirmation || !record.writer_open,"EpoSync transport handoff unsettled");
        const intent=verified(publicKey,"intent",record.intent);
        // Local checkout is returned before waiting for the peer.
        const ack=record.confirmation??await coordCall(transport,"fence","authority:fence",{intent:record.intent});
        const applied=verified(peerKey,"applied",ack);
        check(applied.intent_digest===digest(record.intent) && applied.intent_id===id && applied.seq===intent.seq && applied.cleanup==="complete");
        if (record.confirmation) return ack;
        const [account,device]=intent.subject;
        return coordinated(pool,[intent.subject,[account,intent.actor]],true,async client=>{
            const {rows:[row]}=await client.query("SELECT * FROM authority_intents WHERE intent_id=$1 FOR UPDATE",[id]);
            if (row.confirmation) return row.confirmation;
            check(digest(row.intent)===applied.intent_digest);
            if (intent.kind==="revoke_device") {
                const changed=await client.query(`UPDATE device_registrations SET state='revoked',revoked_at=clock_timestamp(),revocation_epoch=revocation_epoch+1
                    WHERE account_id=$1 AND device_id=$2 AND state='active' RETURNING floor(extract(epoch FROM revoked_at)*1000)::bigint ms`,[account,device]);
                check(changed.rowCount===1);
                await client.query("INSERT INTO ecas_device_revocations VALUES ($1,$2,$3,$4)",[account,device,row.token_version,changed.rows[0].ms]);
                await client.query(`INSERT INTO ecas_revocation_requests(request_id,account_id,initiator_device_id,target_device_id,
                    token_version,token_version_retry_count,committed_at_ms) VALUES ($1,$2,$3,$4,$5,0,$6)`,
                    [intent.client_request_id??id,account,intent.actor,device,row.token_version,changed.rows[0].ms]);
            } else {
                check((await client.query(`UPDATE ecas_accounts SET token_version=token_version+1,
                    account_state=CASE WHEN $3='terminate_account' THEN 'terminal' ELSE account_state END
                    WHERE account_id=$1 AND token_version=$2 AND account_state='active'`,[account,row.token_version,intent.kind])).rowCount===1);
                if (intent.kind==="replace_password") check((await client.query("UPDATE ecas_account_passwords SET password_hash=$2 WHERE account_id=$1",
                    [account,row.replacement_verifier])).rowCount===1);
            }
            await client.query(`UPDATE ecas_access_sessions SET state='revoked',revoked_at=clock_timestamp()
                WHERE account_id=$1 AND ($2::text IS NULL OR device_id=$2) AND state='active'`,[account,device]);
            if (device===null) await client.query("DELETE FROM account_access_issuances WHERE account_id=$1 AND materialized_at IS NULL",[account]);
            await client.query("UPDATE authority_intents SET confirmation=$2,replacement_verifier=NULL WHERE intent_id=$1",[id,ack]);
            await client.query(`UPDATE device_registrations d SET last_authenticated_at=greatest(d.last_authenticated_at,clock_timestamp())
                FROM ecas_accounts a WHERE a.account_id=$1 AND d.account_id=a.account_id AND d.device_id=$2 AND d.state='active'
                AND clock_timestamp()<d.last_authenticated_at+make_interval(days=>a.device_idle_timeout_days)
                AND NOT EXISTS(SELECT FROM authority_intents WHERE account_id=$1 AND (device_id IS NULL OR device_id=$2) AND confirmation IS NULL)`,
                [account,intent.actor]);
            return ack;
        });
    }
    async function recordSuccess({receipt}) {
        const {grant_id,success_grant_id,grant_digest,committed_at_ms,activity}=verified(peerKey,"success",receipt);
        check(typeof activity==="boolean");
        const {rows:[row]}=await pool.query("SELECT claims FROM authority_grants WHERE grant_id=$1 AND grant_digest=$2",[uuid(grant_id),grant_digest]);
        const at=decimal64(committed_at_ms);
        check(row);
        const g=row.claims;
        return coordinated(pool,[[g.account_id,g.device_id]],true,async client=>{
            check(at<=await dbMillis(client));
            if (grant_id===success_grant_id) check(decimal64(g.issued_at_ms)<=at && at<decimal64(g.expires_at_ms));
            const result=await client.query(`INSERT INTO authority_successes VALUES ($1,$2,$3,$4)
                ON CONFLICT (grant_id) DO UPDATE SET activity=true WHERE excluded.activity AND NOT authority_successes.activity
                AND authority_successes.success_grant_id=excluded.success_grant_id AND authority_successes.committed_at_ms=excluded.committed_at_ms`,
                [grant_id,uuid(success_grant_id),committed_at_ms,activity]);
            if (!result.rowCount) check((await client.query(`SELECT FROM authority_successes
                WHERE grant_id=$1 AND success_grant_id=$2 AND committed_at_ms=$3`,[grant_id,success_grant_id,committed_at_ms])).rowCount===1);
            if (result.rowCount && activity && grant_id===success_grant_id) await client.query(`UPDATE device_registrations d SET last_authenticated_at=greatest(d.last_authenticated_at,to_timestamp($3/1000.0))
                FROM ecas_accounts a WHERE d.account_id=a.account_id AND a.account_id=$1 AND d.device_id=$2 AND d.state='active' AND a.account_state='active'
                AND a.token_version=$4 AND to_timestamp($3/1000.0)<=clock_timestamp()
                AND d.last_authenticated_at+make_interval(days=>a.device_idle_timeout_days)>clock_timestamp()
                AND NOT EXISTS(SELECT FROM authority_intents WHERE account_id=$1 AND (device_id IS NULL OR device_id=$2) AND confirmation IS NULL)`,
                [g.account_id,g.device_id,committed_at_ms,g.token_version]);
            return signed(privateKey,"accounted",{receipt_digest:digest(receipt)});
        });
    }
    async function reconcile({message}) {
        const {nonce,room}=verified(peerKey,"room-checkpoint",message);
        uuid(nonce);
        const auth=await checkpoint(pool,"auth");
        compareLedgers(auth,room);
        return signed(privateKey,"auth-checkpoint",{nonce,room_digest:digest(room),auth});
    }
    async function verifyRun({message}) {
        const {nonce,room}=verified(peerKey,"sealed-room-run",message);
        uuid(nonce);
        const auth=await sealedIncarnation(pool);
        sameSealedRun(auth,room);
        return signed(privateKey,"sealed-auth-run",{nonce,room_digest:digest(room),auth});
    }
    const getStatus=input=>admit(pool,"status",()=>status(input));
    const accountSuccess=input=>admit(pool,"maintenance",()=>recordSuccess(input));
    const advance=(id,transport)=>admit(pool,"progress",()=>resume(id,transport));
    async function verifyRoomCaller(token) {
        const user=authenticate(token);
        check(scopeClaimAllows(user.scope,"eccp:room:read"));
        return coordinated(pool,[[user.accountId,user.deviceId]],false,async client=>{
            check((await readLiveAuthority(client,user)).accepted);
            await inspect(client,[user.accountId,null]);await inspect(client,[user.accountId,user.deviceId]);
            authenticate(token);
        },{business:true});
    }
    async function transitionSession(token,kind,body,transport) {
        check(["logout_all","terminate_account","revoke_device"].includes(kind));
        const revoke=kind==="revoke_device",user=authenticate(token);
        check(Object.hasOwn(invalidationScopes,kind) && scopeClaimAllows(user.scope,invalidationScopes[kind]),"missing invalidation permission");
        const validRequestId=value=>typeof value==="string" && value.length>0 && value.length<=512 && !/[\u0000-\u001f\u007f]/u.test(value);
        check(body && typeof body==="object" && !Array.isArray(body) &&
            (revoke?Object.keys(body).length===2 && validRequestId(body.request_id) && typeof body.target_device_id==="string" &&
                body.target_device_id.length>0 && body.target_device_id.length<=512 && !/[\u0000-\u001f\u007f]/u.test(body.target_device_id):
                Object.keys(body).length===0),"invalid transition request");
        if (revoke && body.target_device_id===user.deviceId) {
            throw Object.assign(new Error("invalid target device"),{status:400,errcode:"EC_DEVICE_TARGET_INVALID"});
        }
        if (revoke && !validDevice(body.target_device_id)) {
            throw Object.assign(new Error("authorization refused"),{status:404,errcode:"EC_DEVICE_NOT_FOUND"});
        }
        const publicRequest=digest(["session-transition-v1",user.accountId,user.deviceId,String(user.tokenVersion),kind,body.request_id??null]);
        let claims;
        try {
            claims=await beginIntent({
                token,
                kind,
                intent_id:newUuidV7(),
                target_device:body.target_device_id??null,
                ...(revoke?{client_request_id:body.request_id}:{}),
            },publicRequest);
        } catch(error) {
            if (error?.errcode==="EC_DEVICE_IDLE_EXPIRED") {
                await admitBusiness(pool,()=>pool.query(`UPDATE ecas_access_sessions SET state='revoked',revoked_at=clock_timestamp()
                    WHERE account_id=$1 AND device_id=$2 AND state='active'`,[user.accountId,user.deviceId])).catch(()=>{});
            }
            throw error;
        }
        await advance(claims.intent_id,transport);
        return revoke?{device_id:body.target_device_id,token_version:claims.token_version,token_version_retry_count:0}:
            {token_version:String(BigInt(claims.token_version)+1n),...(kind==="terminate_account"?{account_state:"terminal"}:{})};
    }
    const routes=new Map([["issue",["grant:issue",issueDigest]],["status",["grant:status",getStatus]],["success",["grant:success",accountSuccess]],
        ["eposync",["eposync:write",input=>admit(pool,"maintenance",()=>receiveEposync(pool,peerKey,privateKey,input))]],
        ["checkpoint",["authority:checkpoint",input=>admit(pool,"maintenance",()=>reconcile(input))]],
        ["generation",["authority:checkpoint",input=>admit(pool,"maintenance",()=>verifyRun(input))]]]);
    let cursor="0";
    async function recover(transport) {
        const {rows}=await admit(pool,"progress",()=>pool.query(`SELECT seq,intent_id FROM authority_intents WHERE confirmation IS NULL
            ORDER BY (seq<=$1),seq LIMIT 16`,[cursor]));
        let failed=false;
        for (const row of rows) {
            try { await advance(row.intent_id,transport); } catch { failed=true; }
            cursor=row.seq;
        }
        check(!failed,"pending coordination work");
        return rows.length;
    }
    return {issue:({token,operation,dependencies,request})=>issueDigest({token,operation,dependencies,request_hash:digest(request)}),
        beginIntent:input=>beginIntent(input),transitionSession,verifyRoomCaller,resume:advance,recover,status:getStatus,recordSuccess:accountSuccess,route:(m,p)=>coordRoute(m,p,routes)};
}
