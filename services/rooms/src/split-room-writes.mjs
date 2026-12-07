import { BusinessRefusal, DependencyMismatch } from "./authority-coordination.mjs";
import { digest } from "../../../shared/internal/authority-coordination.mjs";
import { scopeHash } from "../../../shared/postgres/coordination-transaction.mjs";
import { applyRoomDevicePins, pinRefusal } from "./room-device-pins.mjs";
import { receiptPage } from "./x3dh-acceptance.mjs";
import { sendSovereignFanout, validateFanoutBody } from "./sovereign-fanout.mjs";
import { isMessageId, parseUuidV7 } from "./eccp-identifiers.mjs";
import { accessHandshakeOnClient } from "./handshake-escrow.mjs";
import { findRoomInvite, issueInviteOnClient, redeemInviteOnClient } from "./sovereign-invite.mjs";

const deposit = "room.handshake.deposit";
const issue = "room.invite.issue";
const redeem = "room.invite.redeem";

async function requireLiveDps(client,caller,initials) {
    if (!initials.length) return;
    const {rowCount}=await client.query(`SELECT FROM room_dps_endpoint_revocations r
        JOIN unnest($1::bytea[],$2::text[],$3::text[]) AS e(dps,account,device) ON r.dps_id=e.dps
        WHERE (r.account_id,r.device_id) IN ((e.account,e.device),($4,$5)) LIMIT 1`,
        [initials.map(e=>e.dpsId),initials.map(e=>e.target_account_id),initials.map(e=>e.target_device_id),
            caller.accountId,caller.deviceId]);
    if (rowCount) throw new BusinessRefusal(403,"EC_DEVICE_BINDING_INVALID");
}

async function joinedPair(db, caller, request, operation) {
    const {rows:[room]} = await db.query(`SELECT r.state,r.membership_epoch::text AS epoch,
        r.creator_account_id,r.creator_device_id,r.counterpart_device_id,r.counterpart_account_id, a.membership_state AS creator_state,
        b.membership_state AS counterpart_state FROM sovereign_rooms r
        JOIN sovereign_room_members a ON a.opaque_room_ref=r.opaque_room_ref AND a.account_id=r.creator_account_id AND a.membership_epoch=r.membership_epoch
        JOIN sovereign_room_members b ON b.opaque_room_ref=r.opaque_room_ref AND b.account_id=r.counterpart_account_id AND b.membership_epoch=r.membership_epoch
        WHERE r.opaque_room_ref=$1`, [Buffer.from(request.room,"base64url")]);
    if (!room || ![room.creator_account_id,room.counterpart_account_id].includes(caller.accountId)) {
        throw new BusinessRefusal(403,operation?.startsWith("room.x3dh_receipt.") ? "EC_SOVEREIGN_MEMBER_FORBIDDEN" : "EC_ROSTER_ACCESS_DENIED");
    }
    const ownState = room.creator_account_id === caller.accountId ? room.creator_state : room.counterpart_state;
    const suspendedAccess = room.state==="suspended" && ((operation==="room.depart" && ownState==="departed")
        || (["room.x3dh_receipt.read","room.x3dh_receipt.stream"].includes(operation) && ownState==="joined"));
    const creatorRecovery = operation === "room.route.recover" && room.state === "initializing"
        && room.creator_account_id === caller.accountId && (!room.creator_device_id || room.creator_device_id === caller.deviceId)
        && room.creator_state === "joined" && room.counterpart_state === "pending";
    if (operation === "room.route.recover" && room.state === "initializing" && !creatorRecovery)
        throw new BusinessRefusal(403,"EC_SOVEREIGN_MEMBER_FORBIDDEN");
    if ((!creatorRecovery && !suspendedAccess && (room.state!=="active" || room.creator_state!=="joined" || room.counterpart_state!=="joined"))
        || (request.epoch!==undefined && request.epoch!==room.epoch)) throw new BusinessRefusal(409,"EC_SOVEREIGN_ROOM_NOT_ACTIVE");
    if (operation === "room.route.recover") {
        const route = await db.query(`SELECT FROM sovereign_device_routes WHERE opaque_room_ref=$1
            AND account_id=$2 AND device_id=$3 AND route_state='active'`,
            [Buffer.from(request.room,"base64url"),caller.accountId,caller.deviceId]);
        if (!route.rowCount) throw new BusinessRefusal(403,"EC_SOVEREIGN_MEMBER_FORBIDDEN");
    }
    return room;
}

export function splitFanoutAdapter({pool,identityClient}, operation) {
    async function snapshot(caller, request) {
        const room = await joinedPair(pool,caller,request);
        const accounts = [room.creator_account_id,room.counterpart_account_id].sort();
        const active = await identityClient.devices(accounts,"active");
        const roster = await identityClient.devices(accounts,"roster",request.cap);
        const deps = accounts.map(account=>[account,null,"account"]);
        for (const d of roster) {
            if (d.account_id!==caller.accountId || d.device_id!==caller.deviceId) deps.push([d.account_id,d.device_id,"passive"]);
        }
        return {active,roster,deps,room};
    }
    return {
        security:{operation_id:operation,kind:"write",dependencies:"transactional",request_binding:"canonical-digest",
            idempotency:"logical-request",response:"short-lived",activity:"commit",replay_status:200},
        async candidates(caller,request) {
            const material = await snapshot(caller,request);
            request.epoch ??= material.room.epoch;
            return material.deps;
        },
        prepare(claims,request) {
            return snapshot({accountId:claims.account_id,deviceId:claims.device_id},request);
        },
        async authorize(client,claims,request,material) {
            const caller = {accountId:claims.account_id,deviceId:claims.device_id};
            const room = await joinedPair(client,caller,request);
            if (room.creator_account_id!==material.room.creator_account_id || room.counterpart_account_id!==material.room.counterpart_account_id) {
                throw new DependencyMismatch(material.deps);
            }
            const signed = claims.device_snapshot;
            if (!signed || signed.active_digest!==digest(material.active)) throw new DependencyMismatch(material.deps);
            for (const account of [room.creator_account_id,room.counterpart_account_id]) {
                const selected = material.roster.filter(d=>d.account_id===account);
                const ranked = signed.ranked.filter(d=>d.account_id===account);
                if (digest(selected)!==digest(ranked.slice(0,request.cap))) throw new DependencyMismatch(material.deps);
            }
            const shape = validateFanoutBody(request.body,caller,Infinity,request.body.created_at_ms);
            if (!shape.accepted) throw new BusinessRefusal(shape.httpStatus,shape.errcode,shape.errorFields);
            await requireLiveDps(client,caller,shape.envelopes.filter(e=>e.dpsId));
            return material.deps;
        },
        async execute(client,claims,request,material) {
            const result = await sendSovereignFanout({authentication:{accountId:claims.account_id,deviceId:claims.device_id},
                roomRaw:Buffer.from(request.room,"base64url"), idempotencyKey:request.id,body:request.body,
                maxFanoutDevicesPerAccount:request.cap,maxPayloadBytes:request.maxBytes,blindTrafficCapBytes:request.dailyBytes,
                runSerializable:work=>work(client),splitRoster:material});
            if (!result.accepted) throw new BusinessRefusal(result.httpStatus,result.errcode,result.errorFields);
            return Buffer.from(JSON.stringify(result.responseBody));
        },
    };
}

// Room membership and its epoch belong to the room transaction. Key material
// comes from the authority before that transaction, and is bound by Grant/status.
export function memberOperation({pool,identityClient},operation,run,kind="write",resolveRoom) {
    const pins = operation.startsWith("room.device_pins.");
    const receipt = operation === "room.x3dh_receipt.post";
    const keys = pins || receipt || operation === "envelope.ack";
    async function membership(db,caller,request) {
        let routeTarget=null;
        if (resolveRoom) {
            const resolved = await resolveRoom(db,caller,request);
            const room = resolved.room ?? resolved;
            routeTarget = resolved.target ?? null;
            if (request.room && request.room !== room) throw new BusinessRefusal(403,"EC_SOVEREIGN_MEMBER_FORBIDDEN");
            request.room ??= room;
        }
        const room = await joinedPair(db,caller,request,operation);
        const signers = new Map();
        if (operation==="room.x3dh_receipt.read" || operation==="room.x3dh_receipt.stream") {
            const page=await receiptPage(db,{raw:Buffer.from(request.room,"base64url"),authentication:caller,params:new URLSearchParams(request.params),split:true});
            if (!page.accepted) throw new BusinessRefusal(page.httpStatus,page.errcode);
            for (const row of page.rows) {
                const signer=[row.responder_account_id,row.responder_device_id,"signer"];
                signers.set(JSON.stringify(signer),signer);
            }
        }
        if (routeTarget && ![room.creator_account_id,room.counterpart_account_id].includes(routeTarget[0])) throw new BusinessRefusal(404,"EC_ROUTE_TOKEN_INVALID");
        return {epoch:room.epoch,room,routeTarget,accounts:[room.creator_account_id,room.counterpart_account_id].sort(),signers:[...signers.values()]};
    }
    async function snapshot(caller,request) {
        const context = await membership(pool,caller,request);
        const devices = keys ? await identityClient.devices(context.accounts,"pins") : [];
        // Old publications bound every device that existed at commit. Retain those
        // original subjects on replay. A later pairing is independent of this statement.
        const publish = operation === "room.device_pins.publish";
        const previous = publish ? (await pool.query(`SELECT p.scopes FROM authority_consumptions c
            JOIN authority_response_payloads p ON p.success_grant_id=c.grant_id
            WHERE c.logical_key=$1 AND c.grant_id=c.success_grant_id`,
            [digest([caller.accountId,caller.deviceId,operation,request.id])])).rows[0] : null;
        const deps = context.accounts.flatMap(account=>{
            const targets = devices.filter(d=>d.account_id===account && ((pins && !publish)
                || (account===caller.accountId && d.device_id===caller.deviceId)
                || (publish && ((account===request.body.subject_account_id && d.device_id===request.body.subject_device_id)
                    || previous?.scopes.includes(scopeHash([account,d.device_id]))))
                || (receipt && d.device_id===request.body.initiator_device_id)));
            return targets.length ? targets.map(d=>[account,d.device_id,"signer"]) : [[account,null,"account"]];
        });
        if (context.routeTarget) deps.push(context.routeTarget);
        return {...context,devices,deps:[...deps,...context.signers]};
    }
    return {
        security:{operation_id:operation,kind,dependencies:"transactional",request_binding:"canonical-digest",
            idempotency:"logical-request",response:"short-lived",activity:kind==="read"?"delivery":"commit",replay_status:200},
        async candidates(caller,request) {
            const material=await snapshot(caller,request);
            request.epoch ??= material.epoch;
            return material.deps;
        },
        async prepare(claims,request) {
            const caller={accountId:claims.account_id,deviceId:claims.device_id};
            const material=await snapshot(caller,request);
            if (receipt) {
                material.roster = await identityClient.devices(material.accounts,"roster",request.cap);
                const original = material.room.counterpart_account_id===caller.accountId && material.room.counterpart_device_id===caller.deviceId
                    && material.room.creator_device_id===request.body.initiator_device_id;
                const {rows} = await pool.query(original ? `SELECT prekey_bundle_id AS id FROM sovereign_handshake_escrows
                    WHERE opaque_room_ref=$1 AND counterpart_account_id=$2 AND counterpart_device_id=$3
                    AND creator_device_id=$4 AND sha256(initial_message)=$5 ORDER BY handshake_generation DESC LIMIT 1`
                    : `SELECT encode(substring(ciphertext_bytes FROM 2 FOR 16),'hex')::uuid AS id FROM sovereign_fanout_envelopes
                    WHERE opaque_room_ref=$1 AND target_account_id=$2 AND target_device_id=$3 AND sender_device_id=$4
                    AND handshake_id IS NOT NULL AND octet_length(ciphertext_bytes)>=186 AND sha256(ciphertext_bytes)=$5 LIMIT 2`,
                    [Buffer.from(request.room,"base64url"),caller.accountId,caller.deviceId,request.body.initiator_device_id,
                        request.body.initial_message_hash && Buffer.from(request.body.initial_message_hash,"base64url")]);
                if (rows.length===1) {
                    material.bundleId=rows[0].id;
                    if (parseUuidV7(material.bundleId)) {
                        try { material.bundle=await issuedBundle(identityClient,material.bundleId); }
                        catch(error) { if (error.status!==404) throw error; }
                    }
                }
            }
            return material;
        },
        async authorize(client,claims,request,material) {
            const context=await membership(client,{accountId:claims.account_id,deviceId:claims.device_id},request);
            if (digest(context.routeTarget)!==digest(material.routeTarget) || digest(context.signers)!==digest(material.signers) || digest(context.accounts)!==digest(material.accounts)
                || (keys && claims.device_snapshot?.pins_digest!==digest(material.devices))) throw new DependencyMismatch(material.deps);
            if (operation === "room.device_pins.publish") {
                const refused=pinRefusal({raw:Buffer.from(request.room,"base64url"),body:request.body,devices:material.devices,
                    authentication:{accountId:claims.account_id,deviceId:claims.device_id}});
                if (refused) throw new BusinessRefusal(refused.httpStatus,refused.errcode);
            }
            if (receipt) {
                const ranked=material.accounts.flatMap(a=>claims.device_snapshot.ranked.filter(d=>d.account_id===a).slice(0,request.cap));
                if (digest(material.roster)!==digest(ranked)) throw new DependencyMismatch(material.deps);
            }
            return material.deps;
        },
        async execute(client,claims,request,material) {
            const args={raw:Buffer.from(request.room,"base64url"),authentication:{accountId:claims.account_id,deviceId:claims.device_id},
                body:request.body,key:request.id,devices:material.devices,readOnly:kind==="read",request,material};
            const result=await (pins ? applyRoomDevicePins : run)(client,args);
            if (!result.accepted) throw new BusinessRefusal(result.httpStatus,result.errcode,result.errorFields);
            return Buffer.isBuffer(result.responseBody)?result.responseBody:Buffer.from(JSON.stringify(result.responseBody));
        },
    };
}

async function readRoom(db, operation, caller, request) {
    const {body} = request;
    const invite = operation === redeem ? await findRoomInvite(db, body?.invite_token) : null;
    if (operation === redeem && !invite) throw new BusinessRefusal(400, "EC_INVITE_SIGNATURE_INVALID");
    const raw = invite?.opaque_room_ref ?? Buffer.from(request.room, "base64url");
    const {rows:[room]} = await db.query(`SELECT r.creator_account_id, r.counterpart_account_id, r.state,
        r.membership_epoch::text AS epoch, r.counterpart_prekey_bundle_id, r.selected_counterpart_device_id,
        creator.membership_state AS creator_state, peer.membership_state AS peer_state,
        EXISTS (SELECT FROM sovereign_device_routes WHERE opaque_room_ref=r.opaque_room_ref
          AND account_id=creator.account_id AND device_id=$2 AND route_state='active') AS creator_route
        FROM sovereign_rooms r JOIN sovereign_room_members creator ON creator.opaque_room_ref=r.opaque_room_ref
          AND creator.account_id=r.creator_account_id AND creator.membership_epoch=r.membership_epoch
        JOIN sovereign_room_members peer ON peer.opaque_room_ref=r.opaque_room_ref
          AND peer.account_id=r.counterpart_account_id AND peer.membership_epoch=r.membership_epoch
        WHERE r.opaque_room_ref=$1`, [raw, invite?.issuer_device_id ?? caller.deviceId]);
    if (!room || !["initializing", "active"].includes(room.state) || room.creator_state !== "joined"
        || room.peer_state !== (room.state === "initializing" ? "pending" : "joined")
        || (request.epoch !== undefined && request.epoch !== room.epoch)) {
        throw new BusinessRefusal(409, "EC_SOVEREIGN_ROOM_NOT_ACTIVE");
    }
    if (!room.creator_route) throw new BusinessRefusal(403, "EC_ROSTER_ACCESS_DENIED");
    const deps = [[room.creator_account_id, null, "account"], [room.counterpart_account_id, null, "account"]];
    if (operation === redeem) {
        if (caller.accountId !== room.counterpart_account_id || invite.invitee_account_id !== caller.accountId
            || invite.issuer_account_id !== room.creator_account_id) throw new BusinessRefusal(403, "EC_INVITEE_ACCOUNT_MISMATCH");
        if (room.state !== "initializing") throw new BusinessRefusal(409, "EC_SOVEREIGN_MEMBER_SLOT_FILLED");
        if (invite.status === "revoked" || BigInt(invite.expires_at_ms) <= BigInt(Date.now())) throw new BusinessRefusal(410, "EC_INVITE_EXPIRED");
        deps.push([invite.issuer_account_id, invite.issuer_device_id, "passive"]);
    } else {
        if (caller.accountId !== room.creator_account_id) throw new BusinessRefusal(403, "EC_ROSTER_ACCESS_DENIED");
        if (operation === issue) {
            if (body.invitee_account_id !== room.counterpart_account_id) throw new BusinessRefusal(403, "EC_INVITEE_ACCOUNT_MISMATCH");
            if (room.state !== "initializing") throw new BusinessRefusal(409, "EC_SOVEREIGN_MEMBER_SLOT_FILLED");
        } else {
            if (!parseUuidV7(body.prekey_bundle_id) || !isMessageId(body.message_id)
                || typeof body.counterpart_device_id !== "string" || !body.counterpart_device_id.length) {
                throw new BusinessRefusal(400, "EC_INVALID_REQUEST");
            }
            if (room.selected_counterpart_device_id && room.selected_counterpart_device_id !== body.counterpart_device_id) {
                throw new BusinessRefusal(403, "EC_DEVICE_BINDING_INVALID");
            }
            deps.push([room.counterpart_account_id, body.counterpart_device_id, "passive"]);
        }
    }
    return {raw, room, deps};
}

export async function issuedBundle(identity, id) {
    const r = await identity.issuedBundle(id);
    return { resultHttpStatus:r.result_http_status, initiatorAccountId:r.initiator_account_id, initiatorDeviceId:r.initiator_device_id,
        responderAccountId:r.responder_account_id, responderDeviceId:r.responder_device_id, handshakeGeneration:r.handshake_generation,
        dpsId:Buffer.from(r.dps_id,"base64url"), identityKeyPublic:Buffer.from(r.identity_key_public,"base64url"),
        spkId:r.spk_id, opkId:r.opk_id };
}

export function createSplitRoomWrites({pool, identityClient, homeServerDomain, issueDailyCap, maxPayloadBytes}) {
    const roomReferenceOf = raw => `osr_${raw.toString("base64url")}@${homeServerDomain}`;
    return new Map([deposit, issue, redeem].map(operation => [operation, {
        security: {operation_id:operation, kind:"write", dependencies:"transactional", request_binding:"canonical-digest",
            idempotency:"logical-request", response:"short-lived", activity:"commit"},
        async candidates(caller, request) {
            const {room,deps} = await readRoom(pool, operation, caller, request);
            request.epoch ??= room.epoch;
            return deps;
        },
        async prepare(claims, request) {
            if (operation !== deposit) return;
            const {room} = await readRoom(pool, operation, {accountId:claims.account_id,deviceId:claims.device_id}, request);
            const b = request.body;
            const denied = () => new BusinessRefusal(403,"EC_SOVEREIGN_ACCEPTANCE_INVALID");
            try {
                const bundle = await issuedBundle(identityClient, b.prekey_bundle_id);
                const device = await identityClient.device(room.counterpart_account_id, b.counterpart_device_id);
                if (device.revoked || bundle.resultHttpStatus !== 200 || bundle.initiatorAccountId !== claims.account_id
                    || bundle.initiatorDeviceId !== claims.device_id || bundle.responderDeviceId !== b.counterpart_device_id
                    || bundle.responderAccountId !== room.counterpart_account_id || bundle.handshakeGeneration !== b.handshake_generation
                    || bundle.dpsId.toString("base64url") !== b.dps_id_32 || bundle.identityKeyPublic.toString("base64url") !== device.device_identity_key_public) throw denied();
                const issues = new Map([[b.prekey_bundle_id,bundle]]);
                const original = room.counterpart_prekey_bundle_id;
                if (original && !issues.has(original)) issues.set(original, await issuedBundle(identityClient, original));
                return {device, issues};
            } catch (error) {
                if (error.status === 404) throw denied();
                throw error;
            }
        },
        async authorize(client, claims, request, material) {
            const caller = {accountId:claims.account_id, deviceId:claims.device_id};
            const {deps,room,raw} = await readRoom(client, operation, caller, request);
            if (operation === deposit) {
                const d = material.device;
                await requireLiveDps(client,caller,[{dpsId:material.issues.get(request.body.prekey_bundle_id).dpsId,
                    target_account_id:d.account_id,target_device_id:d.device_id}]);
                const binding = claims.bindings.find(b => b.subject[0] === d.account_id && b.subject[1] === d.device_id);
                if (d.account_id !== room.counterpart_account_id || String(d.key_version) !== binding?.key_version) {
                    throw new BusinessRefusal(403,"EC_DEVICE_BINDING_INVALID");
                }
                const {rows:[current]} = await client.query(`SELECT handshake_generation::text AS generation, creator_device_id,
                    counterpart_device_id, prekey_bundle_id, expires_at_ms, enqueued_at_ms FROM sovereign_handshake_escrows
                    WHERE opaque_room_ref=$1 ORDER BY handshake_generation DESC LIMIT 1`, [raw]);
                if (current && (current.creator_device_id !== caller.deviceId || current.counterpart_device_id !== d.device_id
                    || BigInt(current.generation) > BigInt(material.issues.get(request.body.prekey_bundle_id).handshakeGeneration)
                    || (current.generation === request.body.handshake_generation && current.prekey_bundle_id !== request.body.prekey_bundle_id))) {
                    throw new BusinessRefusal(403,"EC_SOVEREIGN_ACCEPTANCE_INVALID");
                }
                if (current && current.enqueued_at_ms === null && Number(current.expires_at_ms) <= Date.now()) throw new BusinessRefusal(410,"EC_INVITE_EXPIRED");
            }
            return deps;
        },
        async execute(client, claims, request, material) {
            const authentication = {accountId:claims.account_id, deviceId:claims.device_id};
            const options = {authentication, body:request.body, idempotencyKey:request.id, nowMs:Date.now(), roomReferenceOf};
            let result;
            if (operation === redeem) result = await redeemInviteOnClient(client, options);
            else {
                const roomRaw = Buffer.from(request.room,"base64url");
                if (operation === issue) result = await issueInviteOnClient(client,{...options,roomRaw,issueDailyCap});
                else result = await accessHandshakeOnClient(client,{...options,roomRaw,roomReference:roomReferenceOf(roomRaw),maxPayloadBytes,
                    readIssue:(_,id)=>material.issues.get(id),
                    readDevice:(_,account,device)=>account === material.device.account_id && device === material.device.device_id
                        ? {state:material.device.state,notRevoked:!material.device.revoked,identityKeyPublic:Buffer.from(material.device.device_identity_key_public,"base64url")} : null});
            }
            if (!result.accepted) throw new BusinessRefusal(result.httpStatus,result.errcode,result.errorFields);
            return Buffer.from(JSON.stringify(result.responseBody));
        },
    }]));
}
