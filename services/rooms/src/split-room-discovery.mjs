import { digest } from "../../../shared/internal/authority-coordination.mjs";
import { BusinessRefusal } from "./authority-coordination.mjs";
import { accessHandshakeOnClient, listHandshakeTasksOnClient } from "./handshake-escrow.mjs";

// Discovery can include initializing rooms. It uses the same business queries as the
// public handlers and binds the returned view before a Grant can materialize its bytes.
export function discoveryReads({pool,identityClient,homeServerDomain},listRooms,encodeReference) {
    const roomReferenceOf = raw => encodeReference(raw,homeServerDomain);
    async function prepare(operation,authentication,request) {
        if (operation !== "room.handshake.read") return [];
        const {rows:[peer]} = await pool.query(`SELECT counterpart_account_id FROM sovereign_rooms r
            WHERE opaque_room_ref=$1 AND creator_account_id=$2 AND state='initializing'
            AND EXISTS (SELECT FROM sovereign_device_routes WHERE opaque_room_ref=r.opaque_room_ref
                AND account_id=$2 AND device_id=$3 AND route_state='active')
            AND NOT EXISTS (SELECT FROM sovereign_handshake_escrows WHERE opaque_room_ref=r.opaque_room_ref)`,
            [Buffer.from(request.room,"base64url"),authentication.accountId,authentication.deviceId]);
        return peer ? identityClient.devices([peer.counterpart_account_id],"pins") : [];
    }
    async function view(client,operation,authentication,request,devices) {
        const args = {authentication,roomReferenceOf,homeServerDomain,nowMs:Date.now()};
        let result;
        const deps = new Map();
        const add = (account,device) => {
            if (account) deps.set(JSON.stringify([account,device]),[account,device,device ? "passive" : "account"]);
        };
        if (operation === "room.list") {
            result = await listRooms(client,args);
            for (const row of result.responseBody.rooms) add(row.counterpart_account_id,row.counterpart_device_id);
        } else if (operation === "room.handshake.list") {
            result = await listHandshakeTasksOnClient(client,args);
        } else {
            const roomRaw = Buffer.from(request.room,"base64url");
            result = await accessHandshakeOnClient(client,{...args,roomRaw,roomReference:roomReferenceOf(roomRaw),
                candidateDevices:account => devices.filter(d=>d.account_id===account).map(d=>d.device_id)});
            if (result.accepted && result.responseBody.state === "missing") {
                const {rows:[room]} = await client.query("SELECT creator_account_id,counterpart_account_id,membership_epoch FROM sovereign_rooms WHERE opaque_room_ref=$1",[roomRaw]);
                add(room.creator_account_id,null);
                add(room.counterpart_account_id,null);
                for (const id of result.responseBody.counterpart_device_ids) add(room.counterpart_account_id,id);
            }
        }
        if (!result.accepted) throw new BusinessRefusal(result.httpStatus,result.errcode);
        const body = result.responseBody;
        const handshakes = body.pending ?? (body.creator_account_id ? [body] : []);
        for (const item of handshakes) {
            add(item.creator_account_id,item.creator_device_id);
            add(item.counterpart_account_id,item.counterpart_device_id);
        }
        const roomIds = request.room ? [Buffer.from(request.room,"base64url")] :
            handshakes.map(item=>Buffer.from(item.opaque_room_ref.slice(4),"base64url"));
        const epochs = roomIds.length ? (await client.query(`SELECT membership_epoch::text AS epoch
            FROM sovereign_rooms WHERE opaque_room_ref=ANY($1::bytea[]) ORDER BY opaque_room_ref`,[roomIds])).rows : [];
        return {body,deps:[...deps.values()],hash:digest([body,epochs])};
    }
    return ["room.list","room.handshake.list","room.handshake.read"].map(operation=>[operation,{
        security:{operation_id:operation,kind:"read",dependencies:"transactional",request_binding:"canonical-digest",
            idempotency:"logical-request",response:"short-lived",activity:"delivery",replay_status:200},
        async candidates(caller,request) {
            const devices = await prepare(operation,caller,request);
            const current = await view(pool,operation,caller,request,devices);
            request.viewDigest ??= current.hash;
            return current.deps;
        },
        async prepare(claims,request) {
            const caller = {accountId:claims.account_id,deviceId:claims.device_id};
            return {caller,devices:await prepare(operation,caller,request)};
        },
        async authorize(client,claims,request,material) {
            const current = await view(client,operation,material.caller,request,material.devices);
            if (current.hash !== request.viewDigest) throw new BusinessRefusal(409,"EC_IDEMPOTENCY_CONFLICT");
            material.body = current.body;
            return current.deps;
        },
        async execute(client,claims,request,material) {
            return Buffer.from(JSON.stringify(material.body));
        },
    }]);
}
