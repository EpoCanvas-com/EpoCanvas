import { sign, verify } from "node:crypto";
import { createServer } from "node:http";

const header = Buffer.from(JSON.stringify({alg:"EdDSA",typ:"epocanvas-service+jwt"})).toString("base64url");
const nowSeconds = () => Math.floor(Date.now()/1000);
export const identityRead = "urn:ecas:internal:identity:read";
export const bearerCheck = "urn:ecas:internal:auth:authorize";
export const bundleRead = "urn:ecas:internal:prekey:read";
export const roomRead = "urn:ecas:internal:room:read";
export const validDevice = value => typeof value==="string" && value.length>0 && Buffer.byteLength(value)<=256 &&
    value===value.trim() && value!=="." && value!==".." && !/[\u0000-\u001f\u007f/\\?#]/u.test(value);
export const validAccount = value => typeof value==="string" && Buffer.byteLength(value)<=256 &&
    value!=="." && value!==".." && (value.includes("#")
        ? /^[^\s\u0000-\u001f\u007f/\\?#]+#[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/u.test(value) &&
          value.split("#")[1].split(".").every(label => label.length<=63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(label))
        : /^[^\s\u0000-\u001f\u007f/\\?#]+$/u.test(value));
export const exact = (obj,keys) => !!obj && typeof obj === "object" && !Array.isArray(obj) &&
    Object.keys(obj).length === keys.length && keys.every(key => Object.hasOwn(obj,key));

export function issueServiceToken({privateKey,issuer,audience,scope,now=nowSeconds()}) {
    if (privateKey?.asymmetricKeyType !== "ed25519" || privateKey.type !== "private") throw new Error("invalid service signing key");
    const claims = {iss:issuer,aud:audience,scope,iat:now,exp:now+20};
    const prefix = header+"."+Buffer.from(JSON.stringify(claims)).toString("base64url");
    return prefix+"."+sign(null,Buffer.from(prefix),privateKey).toString("base64url");
}

function authorized(authorization, publicKey, issuer, audience, scope) {
    if (typeof authorization !== "string" || authorization.length>2048 || !authorization.startsWith("Bearer ")) return false;
    try {
        const parts = authorization.slice(7).split(".");
        if (parts.length!==3 || parts[0]!==header) return false;
        const claims = Buffer.from(parts[1],"base64url"), signature = Buffer.from(parts[2],"base64url");
        if (claims.toString("base64url")!==parts[1] || signature.length!==64 || signature.toString("base64url")!==parts[2] ||
            !verify(null,Buffer.from(parts[0]+"."+parts[1]),publicKey,signature)) return false;
        const c = JSON.parse(claims.toString("utf8")), now = nowSeconds();
        return exact(c,["iss","aud","scope","iat","exp"]) && c.iss===issuer && c.aud===audience && c.scope===scope &&
            Number.isSafeInteger(c.iat) && Number.isSafeInteger(c.exp) && c.iat<=now && c.exp>now && c.exp-c.iat<=30;
    } catch { return false; }
}

async function boundedJson(stream, maxBytes) {
    const chunks = [];
    let size = 0;
    for await (const chunk of stream) {
        size += chunk.length;
        if (size > maxBytes) throw new Error("internal message too large");
        chunks.push(chunk);
    }
    return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks)));
}

export function internalServer({publicKey, issuer, audience, route, localHealth}) {
    if (publicKey?.asymmetricKeyType !== "ed25519" || publicKey.type !== "public") throw new Error("invalid peer verification key");
    return createServer({maxHeaderSize:8192,requestTimeout:3000,headersTimeout:3000}, async (req,res) => {
        const timer = setTimeout(() => res.destroy(),3500);
        const reply = (status,body) => {
            res.writeHead(status,{"content-type":"application/json","cache-control":"no-store"});
            res.end(JSON.stringify(body));
        };
        try {
            if (localHealth && req.method==="GET" && req.url==="/live") {
                await localHealth();
                return reply(200,{local_healthy:true,business_ready:false});
            }
            const handler = route(req.method,req.url);
            if (!handler) return reply(404,{errcode:"EC_NOT_FOUND"});
            if (!authorized(req.headers.authorization,publicKey,issuer,audience,handler.scope)) return reply(403,{errcode:"EC_INTERNAL_SCOPE_REQUIRED"});
            let body;
            if (req.method==="POST") {
                if (req.headers["content-type"]!=="application/json") return reply(400,{errcode:"EC_INVALID_REQUEST"});
                try { body = await boundedJson(req,handler.maxBytes??8192); } catch { return reply(400,{errcode:"EC_INVALID_REQUEST"}); }
            }
            const result = await handler.run(body);
            reply(result.status,result.body);
        } catch {
            if (!res.headersSent && !res.destroyed) reply(503,{errcode:"EC_IDENTITY_UNAVAILABLE"});
        } finally { clearTimeout(timer); }
    });
}

export function internalTransport({origin,privateKey,issuer,audience,serviceHost}) {
    const base = new URL(origin);
    if (origin!==base.origin || !["http:","https:"].includes(base.protocol) ||
        !["127.0.0.1","[::1]",serviceHost].includes(base.hostname)) throw new Error("invalid internal origin");
    return async (path,scope,body,timeoutMs=2000) => {
        const url = new URL(path,base);
        if (url.origin!==base.origin || !url.pathname.startsWith("/_internal/v1/") || url.search || url.hash) throw new Error("invalid internal path");
        if (!Number.isInteger(timeoutMs) || timeoutMs<1 || timeoutMs>2000) throw new Error("invalid internal deadline");
        const deadline = AbortSignal.timeout(timeoutMs);
        const controller = new AbortController();
        try {
            const response = await fetch(url,{method:body===undefined?"GET":"POST",redirect:"error",
                signal:AbortSignal.any([deadline,controller.signal]),headers:{"content-type":"application/json",
                    authorization:"Bearer "+issueServiceToken({privateKey,issuer,audience,scope})},
                body:body===undefined?undefined:JSON.stringify(body)});
            if (response.headers.get("content-type")!=="application/json") throw new Error("invalid internal response type");
            return {status:response.status,body:await boundedJson(response.body,path.startsWith("/_internal/v1/coordination/")?65536:32768)};
        } finally { controller.abort(); }
    };
}
