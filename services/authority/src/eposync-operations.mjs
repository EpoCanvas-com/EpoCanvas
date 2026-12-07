import { createHash } from "node:crypto";
import { check, decimal64, digest, signed, verified } from "../../../shared/internal/authority-coordination.mjs";
import { exact, validAccount, validDevice } from "../../../shared/internal/service-http.mjs";
import { envelopeNotification } from "../../../shared/internal/eposync-event.mjs";
import { incarnation, sameIncarnation, sealedIncarnation } from "../../../shared/postgres/coordination-checkpoint.mjs";

function decode(operation) {
    check(exact(operation, ["operation_id","room_id","room_sequence","content","content_sha256","action"]));
    const {action, operation_id:id, room_id:room, room_sequence:seq, content} = operation;
    check(["append","remove"].includes(action) && typeof id==="string" && /^osr_[A-Za-z0-9_-]{43}$/u.test(room));
    check("osr_"+Buffer.from(room.slice(4),"base64url").toString("base64url")===room && decimal64(seq)>0n);
    const eventId = action==="remove" ? id.slice(7) : id;
    check((action==="append" || id==="remove:"+eventId) && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(eventId));
    check(typeof content==="string" && content.length<=10923);
    const bytes=Buffer.from(content,"base64url");
    check(bytes.length>=2 && bytes.length<=8192 && bytes.toString("base64url")===content);
    const hash=createHash("sha256").update(bytes).digest();
    check(operation.content_sha256===hash.toString("base64url"));
    const payload=new TextDecoder("utf-8",{fatal:true}).decode(bytes), value=JSON.parse(payload);
    check(value.room_id===room && value.envelope_id===eventId);
    if (action==="remove") check(exact(value,["envelope_id","room_id"]));
    else {
        check(validAccount(value.recipient_account_id) && validDevice(value.recipient_device_id));
        check(digest(value)===digest(envelopeNotification(eventId,room,value.recipient_account_id,value.recipient_device_id)));
    }
    return {eventId,action,room,seq,payload,hash};
}

function consistent(matches) {
    if (!matches) {
        console.warn("EpoSync operation identity conflict");
        throw Object.assign(new Error("EpoSync operation conflict"),{coordRefusal:true,status:409,errcode:"EC_IDEMPOTENCY_CONFLICT"});
    }
}

async function apply(client, {eventId,action,room,seq,payload,hash}) {
    // Serialize conflicting identities and room positions, including when neither row exists yet.
    await client.query("SELECT pg_advisory_xact_lock(1129317711,hashtext($1))",[eventId]);
    await client.query("SELECT pg_advisory_xact_lock(1129317712,hashtext($1))",[room]);
    const {rows}=await client.query(`SELECT event_id,room_id,room_sequence,action,content_sha256 FROM eposync_operations
        WHERE event_id=$1 OR (room_id=$2 AND room_sequence=$3)`,[eventId,room,seq]);
    consistent(rows.every(row=>row.event_id===eventId && row.room_id===room && row.room_sequence===seq));
    const previous=rows.find(row=>row.action===action);
    if (previous) {
        consistent(previous.content_sha256.equals(hash));
        return;
    }
    // Existing events may have arrived in the initial single-node restore.
    const {rows:existing}=await client.query(`SELECT event_id,room_id,sequence,payload_json FROM eposync_events
        WHERE event_id=$1 OR (room_id=$2 AND sequence=$3)`,[eventId,room,seq]);
    consistent(existing.every(row=>row.event_id===eventId && row.room_id===room && row.sequence===seq &&
        (action==="remove" || row.payload_json===payload)));
    if (action==="remove") await client.query("DELETE FROM eposync_events WHERE event_id=$1",[eventId]);
    else if (!rows.some(row=>row.action==="remove") && !existing.length) {
        // A cursor already advanced past this position cannot observe a new append.
        const newer=await client.query(`SELECT FROM eposync_operations WHERE room_id=$1 AND action='append' AND room_sequence>$2
            UNION ALL SELECT FROM eposync_events WHERE room_id=$1 AND sequence>$2
            UNION ALL SELECT FROM eposync_cursor_issuances WHERE room_id=$1 AND sequence>=$2 LIMIT 1`,[room,seq]);
        consistent(!newer.rowCount);
        await client.query("INSERT INTO eposync_events(event_id,room_id,sequence,payload_json) VALUES ($1,$2,$3,$4)",[eventId,room,seq,payload]);
    }
    await client.query(`INSERT INTO eposync_operations(event_id,action,room_id,room_sequence,content_sha256)
        VALUES ($1,$2,$3,$4,$5)`,[eventId,action,room,seq,hash]);
}

export async function receiveEposync(pool, peerKey, privateKey, {message}) {
    const claims=verified(peerKey,"eposync-operation",message);
    check(exact(claims,["operation","auth"]));
    const event=decode(claims.operation);
    const client=await pool.connect();
    let discard=false;
    try {
        await client.query("BEGIN");
        const sealed=process.env.EPOCANVAS_SEALED_RUN==="required" || claims.auth.generation!==undefined;
        sameIncarnation(sealed?await sealedIncarnation(client):await incarnation(client),claims.auth);
        await apply(client,event);
        await client.query("COMMIT");
        return signed(privateKey,"eposync-confirmed",{request_digest:digest(claims)});
    } catch(error) {
        await client.query("ROLLBACK").catch(()=>{discard=true;});
        throw error;
    } finally {client.release(discard);}
}
