import { bearerCheck, bundleRead, exact, identityRead, internalTransport, validAccount, validDevice } from "../../../shared/internal/service-http.mjs";
import { parseUuidV7 } from "./eccp-identifiers.mjs";

const unavailable = () => Object.assign(new Error("identity unavailable"),{status:503,code:"EC_IDENTITY_UNAVAILABLE"});
const publicKey = value => typeof value==="string" && /^[A-Za-z0-9_-]{43}$/u.test(value) &&
    Buffer.from(value,"base64url").toString("base64url")===value;
const denied = new Map([
    ["EC_ACCESS_TOKEN_INVALID",401],["EC_TOKEN_VERSION_INVALID",401],["EC_ACCOUNT_STATE_INVALID",401],
    ["EC_TOKEN_OBSOLETE",403],["EC_DEVICE_REVOKED",401],["EC_DEVICE_BINDING_INVALID",401],
    ["EC_DEVICE_IDLE_EXPIRED",401],["EC_INTERNAL_SCOPE_REQUIRED",403],
]);

export function createIdentityClient({origin,privateKey}) {
    const send = internalTransport({origin,privateKey,issuer:"linear-silo",audience:"authentication",serviceHost:"mvp2-authority"});
    async function request(path,scope,body,missing=[]) {
        let result;
        try { result=await send(path,scope,body); } catch { throw unavailable(); }
        if (result.status===404 && exact(result.body,["errcode"]) && missing.includes(result.body.errcode)) {
            throw Object.assign(new Error("unknown identity"),{status:404,code:result.body.errcode});
        }
        if (result.status!==200) throw unavailable();
        return result.body;
    }
    return {
        async devices(accounts,purpose,cap=16) {
            if (!Array.isArray(accounts) || accounts.length<1 || accounts.length>2 || !accounts.every(validAccount) ||
                new Set(accounts).size!==accounts.length || !["active","pins","roster"].includes(purpose) ||
                !Number.isInteger(cap) || cap<1 || cap>16) throw unavailable();
            const r=await request("/_internal/v1/identity/device-snapshot",identityRead,{accounts,purpose,cap});
            if (!exact(r,["accounts","purpose","cap","devices"]) || JSON.stringify(r.accounts)!==JSON.stringify(accounts) ||
                r.purpose!==purpose || r.cap!==cap || !Array.isArray(r.devices) || r.devices.length>64) throw unavailable();
            const fields=purpose==="pins"?["account_id","device_id","identity_key"]:["account_id","device_id"];
            const seen=new Set();
            let previous;
            for (const d of r.devices) {
                if (!exact(d,fields) || !accounts.includes(d.account_id) || !validDevice(d.device_id) ||
                    (purpose==="pins" && !publicKey(d.identity_key))) throw unavailable();
                if (previous) {
                    const byAccount=Buffer.compare(Buffer.from(previous.account_id),Buffer.from(d.account_id));
                    // Within a roster M2 orders by registration time. Pins and active lists use bytewise device order.
                    if (byAccount>0 || (byAccount===0 && purpose!=="roster" &&
                        Buffer.compare(Buffer.from(previous.device_id),Buffer.from(d.device_id))>=0)) throw unavailable();
                }
                const pair=JSON.stringify([d.account_id,d.device_id]);
                if (seen.has(pair)) throw unavailable();
                seen.add(pair);
                previous=d;
            }
            if (accounts.some(a=>r.devices.filter(d=>d.account_id===a).length>(purpose==="roster"?cap:32))) throw unavailable();
            return r.devices;
        },
        async issuedBundle(id) {
            if (typeof id!=="string" || parseUuidV7(id)!==id) throw unavailable();
            const r=await request("/_internal/v1/prekeys/issues/"+id,bundleRead,undefined,["EC_NOT_FOUND"]);
            const u32=x=>Number.isInteger(x) && x>=0 && x<=4294967295;
            if (!exact(r,["bundle_id","initiator_account_id","initiator_device_id","responder_account_id","responder_device_id",
                "result_http_status","dps_id","handshake_generation","identity_key_public","spk_id","opk_id"]) || r.bundle_id!==id ||
                !validAccount(r.initiator_account_id) || !validAccount(r.responder_account_id) || !validDevice(r.initiator_device_id) ||
                !validDevice(r.responder_device_id) || ![200,400].includes(r.result_http_status) ||
                !publicKey(r.dps_id) || !publicKey(r.identity_key_public) || typeof r.handshake_generation!=="string" ||
                !/^[1-9][0-9]{0,19}$/u.test(r.handshake_generation) || BigInt(r.handshake_generation)>18446744073709551615n ||
                !u32(r.spk_id) || (r.opk_id!==null && (!u32(r.opk_id) || r.opk_id===4294967295))) throw unavailable();
            return r;
        },
        async account(id) {
            if (!validAccount(id)) throw unavailable();
            const r=await request("/_internal/v1/accounts/"+encodeURIComponent(id),identityRead,undefined,["EC_ACCOUNT_NOT_FOUND"]);
            if (!exact(r,["account_id","exists","state","local"]) || r.account_id!==id || r.exists!==true ||
                typeof r.local!=="boolean" || !["locked","active","deactivated"].includes(r.state)) throw unavailable();
            return r;
        },
        async device(id,deviceId) {
            if (!validAccount(id) || !validDevice(deviceId)) throw unavailable();
            const r=await request("/_internal/v1/accounts/"+encodeURIComponent(id)+"/devices/"+encodeURIComponent(deviceId),
                identityRead,undefined,["EC_ACCOUNT_NOT_FOUND","EC_DEVICE_NOT_FOUND"]);
            if (r?.account_id!==id || r.device_id!==deviceId || !Number.isSafeInteger(r.key_version) || r.key_version<1) throw unavailable();
            const fields=["account_id","device_id","state","key_version","revoked"];
            if (r.revoked===true && r.state==="revoked" && exact(r,[...fields,"revoked_at"]) &&
                typeof r.revoked_at==="string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/u.test(r.revoked_at) &&
                Number.isFinite(Date.parse(r.revoked_at))) return r;
            if (r.revoked===false && r.state==="active" && exact(r,[...fields,"device_encryption_key_public","device_identity_key_public"]) &&
                publicKey(r.device_encryption_key_public) && publicKey(r.device_identity_key_public)) return r;
            throw unavailable();
        },
        async authorize(accessToken,scope) {
            const r=await request("/_internal/v1/auth/authorize-bearer",bearerCheck,{access_token:accessToken,operation_scope:scope});
            if (r?.accepted===true && exact(r,["accepted","account_id","device_id"]) && validDevice(r.device_id) && validAccount(r.account_id)) return r;
            if (r?.accepted!==false || !denied.has(r.errcode) || denied.get(r.errcode)!==r.http_status) throw unavailable();
            const fields=["accepted","errcode","http_status"];
            if (r.errcode==="EC_DEVICE_IDLE_EXPIRED") {
                if (!exact(r.error_fields,["reauthentication"]) || r.error_fields.reauthentication!=="password_totp") throw unavailable();
                fields.push("error_fields");
            }
            if (!exact(r,fields)) throw unavailable();
            return r;
        },
    };
}
