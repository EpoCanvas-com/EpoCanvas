import { createHash } from "node:crypto";
import { canonicalizeJcsBytes } from "../eccp/rfc8785-jcs.mjs";
import { validAccount, validDevice } from "../internal/service-http.mjs";

export function scopeHash([account,device]) {
    if (!validAccount(account) || (device !== null && !validDevice(device))) throw new Error("invalid authority subject");
    return createHash("sha256").update(canonicalizeJcsBytes(["eccp.authority.scope.v1",account,device])).digest("base64url");
}

export function lockKeys(subjects) {
    const keys = new Set();
    for (const subject of subjects) {
        if (!Array.isArray(subject) || subject.length!==2) throw new Error("invalid subject tuple");
        for (const hash of [scopeHash(subject),scopeHash([subject[0],null])]) {
            keys.add(Buffer.from(hash,"base64url").readBigInt64BE());
        }
    }
    if (!keys.size || keys.size>128) throw new Error("invalid coordination lock count");
    return [...keys].sort((a,b)=>a<b?-1:a>b?1:0).map(String);
}

const inUse = new WeakMap();
const capacities=Object.freeze({business:8,status:2,progress:1,maintenance:1});
export async function admit(pool,lane,work) {
    if (!Object.hasOwn(capacities,lane)) throw new Error("unknown admission class");
    let counts=inUse.get(pool);
    if (!counts) {counts=new Map();inUse.set(pool,counts);}
    const used=counts.get(lane)??0;
    if (used>=capacities[lane]) throw new Error(lane+" admission saturated");
    counts.set(lane,used+1);
    try {return await work();}
    finally {counts.set(lane,counts.get(lane)-1);}
}
export const authoritySequenceKey=createHash("sha256").update("eccp.authority.sequence.v1").digest().readBigInt64BE().toString();

function orderedLocks(subjects,exclusive,extraLocks) {
    const modes=new Map(lockKeys(subjects).map(key=>[key,exclusive]));
    for (const {key,exclusive:write} of extraLocks) {
        if (key!==authoritySequenceKey || typeof write!=="boolean") throw new Error("unknown internal coordination lock");
        modes.set(key,Boolean(modes.get(key)) || write);
    }
    return [...modes].sort(([a],[b])=>BigInt(a)<BigInt(b)?-1:1);
}
// Charge before pool.connect(), including sessions waiting for their first lock.
export async function admitBusiness(pool, work) {
    return admit(pool,"business",work);
}

class Expand extends Error {
    constructor(subjects) { super("authority dependencies changed"); this.subjects=subjects; }
}

export async function coordinated(pool, subjects, exclusive, work, {
    business=false,extraLocks=[],beforeBegin,afterCommit,maxAttempts=3,retrySerialization=false,
    simulatePreCommitDisconnect=false,simulatePostCommitDisconnect=false,
}={}) {
    const run=async()=>{
        let keys=orderedLocks(subjects,exclusive,extraLocks);
        const deadline=Date.now()+4500;
        for (let attempt=1;attempt<=maxAttempts;attempt++) {
            const client=await pool.connect();
            const acquired=[];
            let open=false, discarded=false, committing=false, uncertain=false;
            const discard=()=>{if (!discarded) { discarded=true; client.release(true); }};
            const disconnect=()=>{uncertain=true;};
            client.on("error",disconnect);
            let timer;
            const bounded=new Promise((_,reject)=>{
                timer=setTimeout(()=>{discard();reject(new Error("coordination deadline"));},Math.max(1,deadline-Date.now()));
            });
            let prior;
            const guarded=async()=>{
                prior=(await client.query("SHOW statement_timeout")).rows[0].statement_timeout;
                await client.query("SET statement_timeout='1200ms'");
                async function acquire(write,params,signature) {
                    const suffix=write?"":"_shared";
                    uncertain=true;
                    await client.query("SELECT pg_advisory_lock"+suffix+signature,params);
                    acquired.push({suffix,signature,params});
                    uncertain=false;
                }
                for (const [key,write] of keys) await acquire(write,[key],"($1::bigint)");
                if (beforeBegin) {
                    let accepting=true, pending;
                    const lock=(a,b)=>{
                        if (!accepting || pending || discarded || ![a,b].every(n=>Number.isInteger(n) && (n|0)===n)) {
                            throw new Error("invalid H3 acquisition");
                        }
                        pending=acquire(true,[a,b],"($1::int,$2::int)").finally(()=>{pending=undefined;});
                        return pending;
                    };
                    try { await beforeBegin(lock,client.processID); }
                    finally { accepting=false;await pending; }
                }
                if (discarded || uncertain) throw new Error("unknown coordination session");
                uncertain=true;
                await client.query("BEGIN ISOLATION LEVEL SERIALIZABLE");
                uncertain=false;
                open=true;
                await client.query("SET LOCAL synchronous_commit=on");
                const requireSubjects=next=>{
                    if (lockKeys(next).some(k=>!keys.some(([key])=>key===k))) throw new Expand(next);
                };
                const result=await work(client,requireSubjects);
                if (discarded || uncertain || Date.now()>=deadline) throw new Error("unknown coordination session");
                committing=true;
                if (simulatePreCommitDisconnect) {
                    uncertain=true;
                    discard();
                    throw Object.assign(new Error("unknown coordination session"),{uncertainCommit:true});
                }
                const end=await client.query("COMMIT");
                if (end.command!=="COMMIT") throw Object.assign(new Error("coordination commit refused"),{uncertainCommit:true});
                committing=false;
                open=false;
                if (simulatePostCommitDisconnect) {
                    uncertain=true;
                    discard();
                    throw Object.assign(new Error("unknown coordination session"),{uncertainCommit:true});
                }
                if (discarded || uncertain || Date.now()>=deadline) {
                    throw Object.assign(new Error("coordination deadline"),{uncertainCommit:true});
                }
                if (afterCommit) afterCommit(result);
                return result;
            };
            try {
                // Keep a connection with any uncertain protocol state out of the pool.
                return await Promise.race([guarded(),bounded]);
            } catch (error) {
                // A PostgreSQL ErrorResponse with 40001 at COMMIT explicitly aborts the transaction.
                // Lost replies and connection errors still take the uncertain-commit path.
                if (retrySerialization && committing && error.code==="40001" && error.severity==="ERROR"
                    && !uncertain && !discarded) committing=false;
                if (committing) error.uncertainCommit=true;
                if (!discarded && open && !uncertain && !committing) {
                    try { await Promise.race([client.query("ROLLBACK"),bounded]); }
                    catch { uncertain=true; error.uncertainCommit=true; }
                }
                if (uncertain || discarded || error.uncertainCommit || attempt>=maxAttempts) throw error;
                if (error instanceof Expand) {
                    subjects=[...subjects,...error.subjects];
                    keys=orderedLocks(subjects,exclusive,extraLocks);
                } else if (!(open && retrySerialization && error.code==="40001")) throw error;
            } finally {
                try {
                    if (discarded || committing || uncertain) discard();
                    else {
                        for (const {suffix,signature,params} of acquired.reverse()) {
                            const q=await Promise.race([client.query("SELECT pg_advisory_unlock"+suffix+signature+" ok",params),bounded]);
                            if (!q.rows[0]?.ok) throw new Error("coordination unlock failed");
                        }
                        if (prior===undefined) discard();
                        else {
                            await Promise.race([client.query("SELECT set_config('statement_timeout',$1,false)",[prior]),bounded]);
                            client.release();
                        }
                    }
                } catch (error) { discard(); throw error; }
                finally {clearTimeout(timer);client.off("error",disconnect);}
            }
        }
    };
    return business?admitBusiness(pool,run):run();
}
