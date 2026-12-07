import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { canonicalizeJcsBytes } from "../eccp/rfc8785-jcs.mjs";
import { parseUuidV7 } from "../eccp/eccp-identifiers.mjs";
import { scopeHash } from "../postgres/coordination-transaction.mjs";

export const digest = value=>createHash("sha256").update(canonicalizeJcsBytes(value)).digest("base64url");
export function check(condition,reason="authorization refused") { if (!condition) throw new Error(reason); }
export function signed(key,purpose,claims) {
    check(key?.asymmetricKeyType==="ed25519" && key.type==="private");
    const bytes=canonicalizeJcsBytes(["EpoCanvas/coordination/v1",purpose,claims]);
    return {claims,signature:sign(null,bytes,key).toString("base64url")};
}
export function verified(key,purpose,record) {
    const {claims,signature}=record??{};
    check(key?.asymmetricKeyType==="ed25519" && key.type==="public" && typeof signature==="string");
    const sig=Buffer.from(signature,"base64url");
    check(sig.length===64 && sig.toString("base64url")===signature &&
        verify(null,canonicalizeJcsBytes(["EpoCanvas/coordination/v1",purpose,claims]),key,sig));
    return claims;
}
export function verifyGrant(authorityKey,grant) {
    const {spki}=verified(authorityKey,"grant-verification-key",grant?.certificate);
    const encoded=Buffer.from(spki,"base64url");
    check(encoded.length===44 && encoded.toString("base64url")===spki);
    return verified(createPublicKey({key:encoded,format:"der",type:"spki"}),"grant",grant);
}
const ROLE_RANK=Object.freeze({account:0,passive:1,signer:2,active:3,caller:4});
export function dependencySpecsFor(account,device,dependencies) {
    check(Array.isArray(dependencies) && dependencies.length<=64);
    const map=new Map();
    const record=(subject,role)=>{
        check(Array.isArray(subject) && subject.length===2);
        const key=scopeHash(subject);
        const prev=map.get(key);
        if (!prev || ROLE_RANK[role]>ROLE_RANK[prev.role]) map.set(key,{subject,role});
        const parent=[subject[0],null],parentKey=scopeHash(parent);
        if (!map.has(parentKey)) map.set(parentKey,{subject:parent,role:"account"});
    };
    record([account,device],"caller");
    for (const entry of dependencies) {
        check(Array.isArray(entry) && (entry.length===2 || entry.length===3));
        const subject=[entry[0],entry[1]];
        let role;
        if (subject[1]===null) {
            check(entry.length===2 || entry[2]==="account");
            role="account";
        } else if (entry.length===2) {
            role="active";
        } else {
            role=entry[2];
            check(["passive","signer","active","caller"].includes(role));
            if (role==="caller") check(subject[0]===account && subject[1]===device);
        }
        record(subject,role);
    }
    return [...map.keys()].sort().map(key=>map.get(key));
}
export function subjectsFor(account,device,dependencies) {
    return dependencySpecsFor(account,device,dependencies).map(spec=>spec.subject);
}
export const operationScopes=Object.freeze({
    "room.read":"eccp:room:read",
    "room.mutate":"eccp:room:write",
    "room.create":"eccp:room:write",
    "room.list":"eccp:room:read",
    "room.invite.issue":"eccp:room:write",
    "room.invite.redeem":"eccp:room:write",
    "room.invite.revoke":"eccp:room:write",
    "room.accept":"eccp:room:write",
    "room.depart":"eccp:room:write",
    "room.route.issue":"eccp:room:write",
    "room.route.recover":"eccp:room:write",
    "room.handshake.list":"eccp:room:read",
    "room.handshake.read":"eccp:room:read",
    "room.handshake.deposit":"eccp:envelope:write",
    "room.device_pins.read":"eccp:room:read",
    "room.device_pins.publish":"eccp:room:write",
    "room.x3dh_receipt.read":"eccp:envelope:read",
    "room.x3dh_receipt.stream":"eccp:envelope:read",
    "room.x3dh_receipt.post":"eccp:envelope:write",
    "envelope.read":"eccp:envelope:read",
    "envelope.fetch":"eccp:envelope:read",
    "envelope.stream":"eccp:envelope:read",
    "envelope.ack":"eccp:envelope:write",
    "envelope.send":"eccp:envelope:write",
    "envelope.fanout":"eccp:envelope:write",
    "envelope.fanout.initial":"eccp:envelope:write",
});
const DIRECT_M4_ROUTE_OPERATIONS=Object.freeze({
    "rooms.create":"room.create",
    "rooms.list":"room.list",
    "rooms.invites.issue":"room.invite.issue",
    "invites.redeem":"room.invite.redeem",
    "invites.revoke":"room.invite.revoke",
    "rooms.accept":"room.accept",
    "rooms.depart":"room.depart",
    "rooms.route.issue":"room.route.issue",
    "rooms.route.recover":"room.route.recover",
    "rooms.handshakes.list":"room.handshake.list",
    "rooms.handshake.read":"room.handshake.read",
    "rooms.handshake.deposit":"room.handshake.deposit",
    "rooms.device-pins.read":"room.device_pins.read",
    "rooms.receipts.get":"room.x3dh_receipt.read",
    "envelopes.send":"envelope.send",
    "envelopes.fetch":"envelope.fetch",
    "envelopes.stream":"envelope.stream",
});
export function classifyM4Operation(routeName,payload) {
    if (typeof routeName!=="string") return null;
    if (Object.hasOwn(DIRECT_M4_ROUTE_OPERATIONS,routeName)) return DIRECT_M4_ROUTE_OPERATIONS[routeName];
    if (routeName==="rooms.fanout") {
        if (payload && typeof payload==="object" && payload.initial===true) return "envelope.fanout.initial";
        return "envelope.fanout";
    }
    if (routeName==="envelopes.ack") {
        return payload && typeof payload==="object" && payload.type==="envelope_ack" ? "envelope.ack" : null;
    }
    if (routeName==="rooms.device-pins.publish") {
        return payload && typeof payload==="object" && payload.purpose==="room_peer_pin" ? "room.device_pins.publish" : null;
    }
    if (routeName==="rooms.receipts.post") {
        return payload && typeof payload==="object" && ["accepted","rejected"].includes(payload.outcome)
            ? "room.x3dh_receipt.post" : null;
    }
    return null;
}
export function uuid(id) { check(typeof id==="string" && parseUuidV7(id)===id); return id; }
export function decimal64(value) {
    check(typeof value==="string" && /^(0|[1-9][0-9]{0,18})$/u.test(value) && BigInt(value)<=9223372036854775807n);
    return BigInt(value);
}
export const dbMillis=async client=>decimal64((await client.query("SELECT floor(extract(epoch from clock_timestamp())*1000)::bigint ms")).rows[0].ms);

export function coordRoute(method,path,routes) {
    const prefix="/_internal/v1/coordination/";
    if (method!=="POST" || !path.startsWith(prefix)) return null;
    const route=routes.get(path.slice(prefix.length));
    if (!route) return null;
    return {scope:"urn:ecas:internal:"+route[0],maxBytes:65536,run:async body=>{
        try {
            return {status:200,body:await route[1](body)};
        } catch (error) {
            if (error?.coordRefusal===true) {
                return {status:200,body:{refused:true,http_status:error.status,errcode:error.errcode,
                    ...(error.dependencyRefusal?{dependency_refusal:true}:{}),
                    ...(error.errorFields?{error_fields:error.errorFields}:{})}};
            }
            throw error;
        }
    }};
}
export function requestGrant(transport,{token,operation,request,dependencies}) {
    return coordCall(transport,"issue","grant:issue",{token,operation,request_hash:digest(request),dependencies});
}
export async function coordCall(transport,action,scope,body,timeoutMs=1000) {
    const reply=await transport("/_internal/v1/coordination/"+action,"urn:ecas:internal:"+scope,body,timeoutMs);
    if (reply.status!==200) throw Object.assign(new Error("coordination peer unavailable"),{peerStatus:reply.status});
    if (reply.body?.refused===true) {
        throw Object.assign(new Error("authorization refused"),{
            coordRefusal:true,
            status:reply.body.http_status,
            errcode:reply.body.errcode,
            ...(reply.body.dependency_refusal?{dependencyRefusal:true}:{}),
            ...(reply.body.error_fields?{errorFields:reply.body.error_fields}:{}),
        });
    }
    return reply.body;
}
