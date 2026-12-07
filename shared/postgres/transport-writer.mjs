import { open,readFile,realpath,stat } from "node:fs/promises";
import {constants,lstatSync} from "node:fs";
import {spawnSync} from "node:child_process";
import { createServer } from "node:net";
import { once } from "node:events";
import { randomUUID } from "node:crypto";
import { digest,check } from "../internal/authority-coordination.mjs";

// The kernel owns this address until the writer exits. Loss of a SQL session
// cannot release it. An observer in another boot or network namespace has no proof.
async function namespace() {
    check(process.platform==="linux","transport owner evidence unavailable");
    const boot=(await readFile("/proc/sys/kernel/random/boot_id","utf8")).trim();
    const ns=await stat("/proc/self/ns/net",{bigint:true});
    return digest([boot,String(ns.dev),String(ns.ino)]);
}
async function bind(id) {
    check(/^[0-9a-f-]{36}$/u.test(id));
    const server=createServer(socket=>socket.destroy());
    const ready=once(server,"listening");
    server.listen("\0epocanvas-handoff-"+id);
    await ready;
    server.unref();
    return server;
}
export async function transportWriter() {
    const id=randomUUID(),host=await namespace();
    const guard=await bind(id);
    return {id,host,assertLive:()=>check(guard.listening,"transport writer closed")};
}
export async function afterWriterExit(host,id,settle) {
    if (host!==await namespace()) return false;
    let guard;
    try {guard=await bind(id);}
    catch(error) {if (error.code==="EADDRINUSE") return false;throw error;}
    try {await settle();return true;}
    finally {await new Promise(resolve=>guard.close(resolve));}
}

// The writer retains its own open file description until process exit. The short
// flock command only applies LOCK_EX to an inherited duplicate of that description.
const heldDomains=new Set();
export async function acquireWriterDomain({dir,hostPath,pin,domain="room"}) {
    check(domain==="room" || domain==="eposync","unknown writer domain");
    check(process.platform==="linux" && dir===await realpath(dir),"invalid writer directory");
    const {O_RDONLY,O_NOFOLLOW,O_DIRECTORY,O_NONBLOCK}=constants;
    const directory=await open(dir,O_RDONLY|O_NOFOLLOW|O_DIRECTORY);
    let file;
    try {
        const d=await directory.stat({bigint:true});
        check(d.uid===0n && !(d.mode&0o027n),"unsafe writer directory");
        file=await open("/proc/self/fd/"+directory.fd+"/writer.lock",O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        const s=await file.stat({bigint:true});
        check(s.isFile() && s.nlink===1n && s.uid===0n && !(s.mode&0o337n) && s.size===36n,"unsafe writer lock");
        const nonce=await file.readFile("utf8");
        const host=(await readFile(hostPath,"utf8")).trim();
        const boot=(await readFile("/proc/sys/kernel/random/boot_id","utf8")).trim();
        const uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u;
        check(/^[0-9a-f]{32}$/u.test(host) && uuid.test(boot) && uuid.test(nonce),"invalid writer identity");
        const purpose=domain==="room"?"writer-domain-v1":"eposync-writer-domain-v1";
        check(pin===digest([purpose,host,nonce,String(s.dev),String(s.ino)]),"unexpected writer domain");
        const result=spawnSync("/usr/bin/flock",["--exclusive","--nonblock","3"],{
            stdio:["ignore","ignore","ignore",file.fd],timeout:1000
        });
        check(!result.error && result.status===0,"writer domain occupied or unavailable");
        function assertLive() {
            const at=lstatSync(dir+"/writer.lock",{bigint:true}),parent=lstatSync(dir,{bigint:true});
            check(parent.dev===d.dev && parent.ino===d.ino && parent.mode===d.mode && parent.uid===0n &&
                at.dev===s.dev && at.ino===s.ino && at.nlink===1n && at.uid===0n && at.mode===s.mode,"writer domain changed");
        }
        assertLive();
        const id=randomUUID();
        const label=(epoch,writer)=>["flock-v1",pin,epoch,digest([pin,epoch,writer])].join("/");
        const live={id,host:label(boot,id),assertLive,async afterExit(previous,writer,settle) {
            assertLive();
            const epoch=previous?.split("/")[2];
            if (writer===id || !uuid.test(writer) || !uuid.test(epoch) || previous!==label(epoch,writer)) return false;
            await settle();
            return true;
        }};
        heldDomains.add(file);
        return Object.freeze(live);
    } catch(error) {
        await file?.close();throw error;
    } finally {await directory.close();}
}
