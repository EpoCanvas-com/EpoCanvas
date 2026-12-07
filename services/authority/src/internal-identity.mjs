import { internalServer, identityRead, bearerCheck, bundleRead, exact, validAccount, validDevice } from "../../../shared/internal/service-http.mjs";
import { readLiveAuthority } from "./local-authorization.mjs";
import { verifyAccessToken } from "./token-wire.mjs";
import { scopeClaimAllows } from "./token-scopes.mjs";
import { parseUuidV7 } from "../../../shared/eccp/eccp-identifiers.mjs";
import { admitBusiness } from "../../../shared/postgres/coordination-transaction.mjs";

const ok = body => ({status:200,body});
const error = (status,errcode) => ({status,body:{errcode}});
const invalid = () => error(400,"EC_INVALID_REQUEST");
const operations = new Set(["eccp:room:read","eccp:room:write","eccp:envelope:read","eccp:envelope:write"]);

function transaction(pool,work) {
    return admitBusiness(pool,()=>localTransaction(pool,work));
}

async function localTransaction(pool, work) {
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        await client.query("SET LOCAL statement_timeout='1200ms'");
        const result = await work(client);
        await client.query("COMMIT");
        return result;
    } catch (cause) {
        await client.query("ROLLBACK").catch(() => {});
        throw cause;
    } finally { client.release(); }
}

async function authorize(client, issuerKeyring, body) {
    if (!exact(body,["access_token","operation_scope"]) || typeof body.access_token!=="string" ||
        !operations.has(body.operation_scope)) return invalid();
    const user = verifyAccessToken(body.access_token,issuerKeyring);
    const deny = (http_status,errcode) => ok({accepted:false,http_status,errcode});
    if (!user.accepted) return deny(401,user.invalidVersion?"EC_TOKEN_VERSION_INVALID":"EC_ACCESS_TOKEN_INVALID");
    if ((await client.query(`SELECT FROM authority_intents WHERE account_id=$1 AND (device_id IS NULL OR device_id=$2)
        AND confirmation IS NULL LIMIT 1`,[user.accountId,user.deviceId])).rowCount) return deny(403,"EC_TOKEN_OBSOLETE");
    const live = await readLiveAuthority(client,user);
    if (!live.accepted) {
        const refusal = deny(live.httpStatus,live.errcode);
        if (live.errcode==="EC_DEVICE_IDLE_EXPIRED") {
            await client.query(`UPDATE ecas_access_sessions SET state='revoked',revoked_at=clock_timestamp()
                WHERE account_id=$1 AND device_id=$2 AND state='active'`,[user.accountId,user.deviceId]);
            refusal.body.error_fields=live.errorFields;
        }
        return refusal;
    }
    if (!scopeClaimAllows(user.scope,body.operation_scope)) return deny(403,"EC_INTERNAL_SCOPE_REQUIRED");
    if (!verifyAccessToken(body.access_token,issuerKeyring).accepted) return deny(401,"EC_ACCESS_TOKEN_INVALID");
    return ok({accepted:true,account_id:user.accountId,device_id:user.deviceId});
}

async function resource(client, account, device, homeDomain) {
    const {rows:[row]} = await client.query(`SELECT a.account_state,d.device_id,d.state,d.key_version,d.revoked_at,
        EXISTS(SELECT FROM authority_intents WHERE account_id=a.account_id AND (device_id IS NULL OR device_id=$2) AND confirmation IS NULL) pending,
        CASE WHEN d.state='active' THEN d.device_encryption_key_public END AS encryption_key,
        CASE WHEN d.state='active' THEN i.identity_key_public END AS identity_key
        FROM ecas_accounts a LEFT JOIN device_registrations d ON d.account_id=a.account_id AND d.device_id=$2
        LEFT JOIN x3dh_device_identities i ON i.account_id=d.account_id AND i.device_id=d.device_id
        WHERE a.account_id=$1`,[account,device??null]);
    if (!row) return error(404,"EC_ACCOUNT_NOT_FOUND");
    if (row.pending) return error(403,"EC_TOKEN_OBSOLETE");
    if (device===undefined) {
        const state = row.account_state==="terminal"?"deactivated":row.account_state;
        if (!["active","locked","deactivated"].includes(state)) throw new Error("unknown authority state");
        return ok({account_id:account,exists:true,state,local:account.endsWith("#"+homeDomain)});
    }
    if (!row.device_id) return error(404,"EC_DEVICE_NOT_FOUND");
    const version=Number(row.key_version);
    if (!Number.isSafeInteger(version) || version<1) throw new Error("invalid key version");
    const value={account_id:account,device_id:device,state:row.state,revoked:row.state==="revoked",key_version:version};
    if (value.revoked && row.revoked_at) return ok({...value,revoked_at:row.revoked_at.toISOString()});
    if (value.state!=="active" || row.revoked_at || row.identity_key?.length!==32 || row.encryption_key?.length!==32) throw new Error("incomplete device identity");
    return ok({...value,device_encryption_key_public:row.encryption_key.toString("base64url"),
        device_identity_key_public:row.identity_key.toString("base64url")});
}

export async function deviceSnapshot(client, body, rosterCap) {
    return readDeviceSnapshot(client, body, rosterCap, false);
}

// The single-node service uses this InternalApi read on its current transaction.
// The legacy schema fences revocation with row locks.
export async function singleNodeDevices(client, accounts, purpose, cap = 16) {
    const result = await readDeviceSnapshot(client, {accounts, purpose, cap}, cap, true);
    if (result.status !== 200) throw new Error("invalid single-node device snapshot");
    return result.body.devices;
}

async function readDeviceSnapshot(client, body, rosterCap, singleNode) {
    if (!exact(body,["accounts","purpose","cap"]) || !Array.isArray(body.accounts) || body.accounts.length<1 ||
        body.accounts.length>2 || !body.accounts.every(validAccount) || new Set(body.accounts).size!==body.accounts.length ||
        !["active","pins","roster"].includes(body.purpose) || !Number.isInteger(body.cap) ||
        body.cap<1 || body.cap>16) return invalid();
    const pins=body.purpose==="pins", roster=body.purpose==="roster";
    const cap=roster?Math.min(body.cap,rosterCap):32;
    const issueJoin=pins?"JOIN x3dh_device_identities i USING (account_id,device_id)":"";
    const keyColumn=pins?", i.identity_key_public":"";
    const order=roster?'d.registered_at DESC, d.device_id COLLATE "C"':'d.device_id COLLATE "C"';
    const eligible = singleNode ? "" : `AND NOT EXISTS(SELECT FROM authority_intents p WHERE p.account_id=d.account_id
                AND (p.device_id IS NULL OR p.device_id=d.device_id) AND p.confirmation IS NULL)`;
    const locks = singleNode ? (pins ? "FOR SHARE OF d,a,i" : "FOR SHARE OF d,a") : "";
    const {rows}=await client.query(`SELECT selected.*, scope.account_id FROM unnest($1::text[]) scope(account_id)
        CROSS JOIN LATERAL (SELECT d.device_id, d.registered_at ${keyColumn}
            FROM device_registrations d JOIN ecas_accounts a USING (account_id) ${issueJoin}
            WHERE d.account_id=scope.account_id AND a.account_state='active' AND d.state='active' AND d.revoked_at IS NULL
            ${eligible}
            ORDER BY ${order} LIMIT $2 ${locks}) selected
        ORDER BY scope.account_id COLLATE "C", ${roster?'selected.registered_at DESC,':''} selected.device_id COLLATE "C"`,
        [body.accounts, roster?cap:cap+1]);
    if (!roster && body.accounts.some(account=>rows.filter(row=>row.account_id===account).length>cap)) throw new Error("device snapshot exceeds bound");
    const devices=rows.map(row=>({
        account_id:row.account_id,device_id:row.device_id,...(pins?{identity_key:row.identity_key_public.toString("base64url")}:{})
    }));
    return ok({accounts:body.accounts,purpose:body.purpose,cap:body.cap,devices});
}

async function issuedBundle(client, id) {
    const {rows:[row]}=await client.query(`SELECT bundle_id,initiator_account_id,initiator_device_id,responder_account_id,
        responder_device_id,result_http_status,dps_id,handshake_generation::text,identity_key_public,spk_id,opk_id
        FROM x3dh_bundle_issues WHERE bundle_id=$1`,[id]);
    if (!row) return error(404,"EC_NOT_FOUND");
    if (row.result_http_status===null) throw new Error("allocation unfinished");
    return ok({...row,dps_id:row.dps_id.toString("base64url"),identity_key_public:row.identity_key_public.toString("base64url"),
        spk_id:Number(row.spk_id),opk_id:row.opk_id===null?null:Number(row.opk_id)});
}

export function createInternalIdentityServer({pool,issuerKeyring,publicKey,homeDomain,maxFanoutDevicesPerAccount=16,coordination}) {
    if (!validAccount("authority#"+homeDomain) || !homeDomain || !issuerKeyring?.active) throw new Error("invalid identity service configuration");
    return internalServer({issuer:"linear-silo",audience:"authentication",publicKey,localHealth:()=>admitBusiness(pool,()=>pool.query("SELECT 1")),route(method,path) {
        const control=coordination?.route(method,path);
        if (control) return control;
        if (method==="POST" && path==="/_internal/v1/identity/device-snapshot") {
            return {scope:identityRead,run:body=>transaction(pool,client=>deviceSnapshot(client,body,maxFanoutDevicesPerAccount))};
        }
        const prefix="/_internal/v1/prekeys/issues/";
        if (method==="GET" && path.startsWith(prefix)) {
            const id=path.slice(prefix.length);
            return {scope:bundleRead,run:()=>parseUuidV7(id)===id?transaction(pool,client=>issuedBundle(client,id)):invalid()};
        }
        if (method==="POST" && path==="/_internal/v1/auth/authorize-bearer") {
            return {scope:bearerCheck,run:body=>transaction(pool,client=>authorize(client,issuerKeyring,body))};
        }
        const match = method==="GET" && /^\/_internal\/v1\/accounts\/([^/?]+)(?:\/devices\/([^/?]+))?$/u.exec(path);
        if (!match) return null;
        return {scope:identityRead,run:async () => {
            let account,device;
            try {
                account=decodeURIComponent(match[1]);
                if (match[2]!==undefined) device=decodeURIComponent(match[2]);
            } catch { return invalid(); }
            if (!validAccount(account) || encodeURIComponent(account)!==match[1] ||
                (device!==undefined && (!validDevice(device) || encodeURIComponent(device)!==match[2]))) return invalid();
            return transaction(pool,client=>resource(client,account,device,homeDomain));
        }};
    }});
}
