import { randomBytes } from "node:crypto";
import { exact, internalTransport, roomRead } from "../../../shared/internal/service-http.mjs";

const MAX_INT64 = 9223372036854775807n;

function validEpoch(value) {
    return typeof value === "string"
        && /^[1-9][0-9]{0,18}$/u.test(value)
        && BigInt(value) <= MAX_INT64;
}

function validOpaqueRoomRef(value) {
    if (typeof value !== "string" || !/^osr_[A-Za-z0-9_-]{43}$/u.test(value)) return false;
    return "osr_" + Buffer.from(value.slice(4), "base64url").toString("base64url") === value;
}

function unavailable() {
    return Object.assign(new Error("room context unavailable"), { status: 503, code: "EC_IDENTITY_UNAVAILABLE" });
}

export function createRoomContextClient({ origin, privateKey, timeoutMs = 2000 }) {
    const send = internalTransport({
        origin,
        privateKey,
        issuer: "authentication",
        audience: "linear-silo",
        serviceHost: "mvp4-sovereign-room",
    });

    async function rosterContext(requester, target) {
        const req = {
            request_id: randomBytes(16).toString("hex"),
            requester_account_id: requester,
            target_account_id: target,
        };
        try {
            const { status, body } = await send("/_internal/v1/rooms/roster-context", roomRead, req, timeoutMs);
            if (status === 200
                && exact(body, ["request_id", "permitted", "rooms"])
                && body.request_id === req.request_id
                && typeof body.permitted === "boolean"
                && Array.isArray(body.rooms)
                && body.permitted === (body.rooms.length > 0)
                && body.rooms.every((entry) => exact(entry, ["opaque_room_ref", "membership_epoch"])
                    && validOpaqueRoomRef(entry.opaque_room_ref)
                    && validEpoch(entry.membership_epoch))) {
                return { permitted: body.permitted, rooms: body.rooms };
            }
        } catch {
            // All uncertain results fail closed.
        }
        throw unavailable();
    }

    async function endorsementContext(requester, target, room) {
        const req = {
            request_id: randomBytes(16).toString("hex"),
            requester_account_id: requester,
            target_account_id: target,
            opaque_room_ref: room,
        };
        try {
            const { status, body } = await send("/_internal/v1/rooms/endorsement-context", roomRead, req, timeoutMs);
            if (status === 200
                && exact(body, ["request_id", "permitted", "membership_epoch"])
                && body.request_id === req.request_id
                && typeof body.permitted === "boolean"
                && (body.permitted ? validEpoch(body.membership_epoch) : body.membership_epoch === null)) {
                return { permitted: body.permitted, membershipEpoch: body.membership_epoch };
            }
        } catch {
            // All uncertain results fail closed.
        }
        throw unavailable();
    }

    return {
        async eposyncContext(account,device,room) {
            const req={request_id:randomBytes(16).toString("hex"),account_id:account,device_id:device,opaque_room_ref:room};
            const {status,body}=await send("/_internal/v1/rooms/eposync-context",roomRead,req,timeoutMs);
            if (status!==200 || !exact(body,["request_id","membership_epoch","generation"]) ||
                body.request_id!==req.request_id || typeof body.generation!=="string" ||
                (body.membership_epoch!==null && !validEpoch(body.membership_epoch))) throw unavailable();
            return {roomId:room,epoch:body.membership_epoch,generation:body.generation};
        },
        rosterContext,
        endorsementContext,
        roster: async (requester, target) => (await rosterContext(requester, target)).permitted,
        endorsement: async (requester, target, room) => (await endorsementContext(requester, target, room)).permitted,
    };
}
