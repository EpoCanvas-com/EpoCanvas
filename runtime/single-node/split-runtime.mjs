import { createPrivateKey, createPublicKey } from "node:crypto";
import { once } from "node:events";
import { splitPool, splitTarget, verifySplitDatabase } from "../../shared/postgres/split-database.mjs";
import { validateSplitDeploymentProfile } from "../../shared/internal/deployment-profile.mjs";
import { internalTransport,validAccount } from "../../shared/internal/service-http.mjs";
import { admit } from "../../shared/postgres/coordination-transaction.mjs";

function decode(value,length) {
    if (typeof value!=="string") throw new Error("missing key");
    const bytes=Buffer.from(value,"base64");
    if (bytes.length!==length || bytes.toString("base64")!==value) throw new Error("invalid key");
    return bytes;
}

// The private listener and its recovery work share one shutdown boundary.
export function startSplitRecovery({server,pool,recover,deliver,close,handleSignals=true}) {
    const stopping=new AbortController();
    let timer,inFlight;
    const tick=()=>{
        if (stopping.signal.aborted) return;
        inFlight=(async()=>{
            try {await recover(stopping.signal);} catch { /* retry persisted control work next pass */ }
            if (deliver && !stopping.signal.aborted) {
                try {await deliver(stopping.signal);} catch { /* readiness or local recovery remains closed */ }
            }
        })().finally(()=>{
            if (!stopping.signal.aborted) timer=setTimeout(tick,1000);
        });
    };
    const stop=async()=>{
        if (stopping.signal.aborted) return;
        stopping.abort();
        clearTimeout(timer);
        // A stuck socket or unavailable database cannot hold the service open forever.
        const deadline=setTimeout(()=>process.exit(1),8000);
        deadline.unref();
        try {
            await Promise.all([inFlight,new Promise(resolve=>server.close(resolve))]);
            close?.();
            await pool.end();
        } finally {
            clearTimeout(deadline);
            process.removeListener("SIGTERM",stop);
            process.removeListener("SIGINT",stop);
        }
    };
    if (handleSignals) {
        process.once("SIGTERM",stop);
        process.once("SIGINT",stop);
    }
    tick();
    return stop;
}

export function authorityRecovery(coordination,peer,writer) {
    return async () => { await writer?.recover(); await coordination.recover(peer); };
}

export async function roomRecovery(pool,routeKey,coordination,verifyRun) {
    const {sweepEnvelopeMaintenance}=await import("../../services/rooms/src/envelope-lifecycle.mjs");
    return async signal => {
        await admit(pool,"maintenance",()=>sweepEnvelopeMaintenance({pool,routeKey,split:true,limit:4,stopped:()=>signal.aborted}));
        await coordination.recover();
        if (verifyRun) {
            await coordination.admitSealed();
            verifyRun=false;
            console.log("Protected coordination generation verified.");
        }
    };
}

export async function startSplitControl(s,role,probe) {
    validateSplitDeploymentProfile({
        profile: process.env.EPOCANVAS_SPLIT_PROFILE,
        publicIngress: process.env.EPOCANVAS_PUBLIC_INGRESS === "1",
    });
    if (s?.format!=="epocanvas-split/v1" || s.role!==role || !validAccount("local#"+s.homeDomain) ||
        !/^[A-Za-z0-9_-]{43}$/u.test(s.postgres_password??"") || s.instanceId!==process.env.SPLIT_POSTGRES_INSTANCE_ID) throw new Error("invalid service identity");
    const authority=role==="authority", target=splitTarget(authority?"auth":"room",s.instanceId);
    const privateKey=createPrivateKey({key:decode(s.service_private_der,48),type:"pkcs8",format:"der"});
    const publicKey=createPublicKey({key:decode(s.peer_public_der,44),type:"spki",format:"der"});
    const ownPublic=createPublicKey(privateKey);
    if (privateKey.asymmetricKeyType!=="ed25519" || publicKey.asymmetricKeyType!=="ed25519" || ownPublic.equals(publicKey)) throw new Error("invalid directional keys");
    const secrets=[privateKey.export({format:"jwk"}).d,s.postgres_password];
    let issuerKeyring;
    if (authority) {
        const {readIssuerKeyringFromEnvironment}=await import("../../services/authority/src/issuer-keyring.mjs");
        issuerKeyring=readIssuerKeyringFromEnvironment(s);
        for (const key of [issuerKeyring.active,...issuerKeyring.verifyOnly]) secrets.push(key.secret.toString("base64url"));
    } else {
        if (Object.keys(s).some(k=>k.startsWith("M2_")) || s.M4_HOME_SERVER_DOMAIN!==s.homeDomain ||
            !/^[a-zA-Z0-9._-]{1,128}$/u.test(s.M4_ROUTE_WRAP_ACTIVE_KID??"")) throw new Error("invalid room key purposes");
        const previous=JSON.parse(s.M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON);
        if (!Array.isArray(previous)) throw new Error("invalid wrap keyring");
        for(const key of [s.M4_ROUTE_HASH_KEY_BASE64,s.M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64,...previous.map(k=>k.secret_base64)]) {
            secrets.push(decode(key,32).toString("base64url"));
        }
    }
    if (new Set(secrets).size!==secrets.length) throw new Error("reused key purpose");
    const url=new URL("postgresql://postgres:5432/"+target.database);
    url.username=target.runtime; url.password=s.postgres_password;
    const pool=splitPool(target,url.href);
    try {
        await verifySplitDatabase(pool,target);
        if (probe) {
            const health=await fetch("http://127.0.0.1:"+(authority?8081:8091)+"/live",{signal:AbortSignal.timeout(1500)});
            if (!health.ok || (await health.json()).local_healthy!==true) throw new Error("local listener unavailable");
            await pool.end();
            return;
        }
        let server,recover,deliver,close;
        const host=authority?"mvp4-sovereign-room":"mvp2-authority";
        const peer=internalTransport({serviceHost:host,origin:"http://"+host+":"+(authority?8091:8081),privateKey,
            issuer:authority?"authentication":"linear-silo",audience:authority?"linear-silo":"authentication"});
        if (authority) {
            const {loadTypedConfigurationSnapshot}=await import("../../services/authority/src/typed-configuration.mjs");
            const {createInternalIdentityServer}=await import("../../services/authority/src/internal-identity.mjs");
            const {createAuthorityCoordination}=await import("../../services/authority/src/authority-coordination.mjs");
            const coordination=createAuthorityCoordination({pool,issuerKeyring,privateKey,peerKey:publicKey});
            let eposyncWriter;
            if (process.env.EPOCANVAS_EPOSYNC_WRITER_DOMAIN==="pinned") {
                const {openEposyncWriter}=await import("../../services/authority/src/eposync-handoff.mjs");
                const {createRoomContextClient}=await import("../../services/authority/src/internal-room-client.mjs");
                eposyncWriter=await openEposyncWriter({pool,issuerKeyring,dir:"/run/epocanvas-eposync-writer",
                    hostPath:"/run/epocanvas-host-id",roomContext:createRoomContextClient({origin:"http://"+host+":8091",privateKey})});
            }
            recover=authorityRecovery(coordination,peer,eposyncWriter);
            close=()=>eposyncWriter?.close();
            server=createInternalIdentityServer({pool,issuerKeyring,publicKey,homeDomain:s.homeDomain,coordination,
                maxFanoutDevicesPerAccount:loadTypedConfigurationSnapshot().max_fanout_devices_per_account});
        } else {
            const {createRoomContextServer}=await import("../../services/rooms/src/internal-room-context.mjs");
            const {createRoomCoordination}=await import("../../services/rooms/src/authority-coordination.mjs");
            const routeKey=decode(s.M4_ROUTE_HASH_KEY_BASE64,32);
            let writerAuthority;
            if (process.env.EPOCANVAS_WRITER_DOMAIN==="pinned") {
                // Read the operator's persistent database setting, never a per-session GUC override.
                const {rows}=await pool.query(`SELECT substr(value,length('epocanvas.writer_domain=')+1) pin
                    FROM pg_db_role_setting s CROSS JOIN LATERAL unnest(s.setconfig) value
                    WHERE s.setdatabase=(SELECT oid FROM pg_database WHERE datname=current_database()) AND s.setrole=0
                    AND starts_with(value,'epocanvas.writer_domain=')`);
                if (rows.length!==1) throw new Error("writer domain has no installed pin");
                const {acquireWriterDomain}=await import("../../services/rooms/src/transport-handoff.mjs");
                writerAuthority=await acquireWriterDomain({dir:"/run/epocanvas-writer",hostPath:"/run/epocanvas-host-id",pin:rows[0].pin});
            }
            const coordination=createRoomCoordination({pool,publicKey,privateKey,identity:peer,writerAuthority});
            deliver=signal=>coordination.deliverEposync(signal);
            close=coordination.close;
            recover=await roomRecovery(pool,routeKey,coordination,process.env.EPOCANVAS_SEALED_RUN==="required");
            server=createRoomContextServer({pool,publicKey,coordination});
        }
        server.listen(authority?8081:8091,"0.0.0.0");
        await once(server,"listening");
        startSplitRecovery({server,pool,recover,deliver,close});
        console.log("Private control listener ready.");
    } catch(error) {
        await pool.end();
        throw error;
    }
}
