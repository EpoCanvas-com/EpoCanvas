import { exact, internalServer, roomRead, validAccount, validDevice } from "../../../shared/internal/service-http.mjs";
import { sealedIncarnation } from "../../../shared/postgres/coordination-checkpoint.mjs";
import { admitBusiness } from "../../../shared/postgres/coordination-transaction.mjs";

const validQueryAccount = (value) => typeof value === "string"
    && value.length > 0
    && Buffer.byteLength(value, "utf8") <= 512
    && !/[\u0000-\u001f\u007f]/u.test(value);

export function createRoomContextServer({ pool, publicKey, coordination }) {
    return internalServer({
        publicKey,
        issuer: "authentication",
        audience: "linear-silo",
        localHealth: () => pool.query("SELECT 1"),
        route(method, path) {
            const control = coordination?.route(method, path);
            if (control) return control;
            if (method==="POST" && path==="/_internal/v1/rooms/eposync-context") return {
                scope:roomRead,
                run:async body=>{
                    if (!exact(body,["request_id","account_id","device_id","opaque_room_ref"]) ||
                        !/^[a-f0-9]{32}$/u.test(body.request_id) || !validAccount(body.account_id) || !validDevice(body.device_id) ||
                        !/^osr_[A-Za-z0-9_-]{43}$/u.test(body.opaque_room_ref)) return {status:400,body:{errcode:"EC_INVALID_REQUEST"}};
                    const room=Buffer.from(body.opaque_room_ref.slice(4),"base64url");
                    if ("osr_"+room.toString("base64url")!==body.opaque_room_ref) return {status:400,body:{errcode:"EC_INVALID_REQUEST"}};
                    return admitBusiness(pool,async()=>{
                        const {generation}=await sealedIncarnation(pool);
                        const {rows:[row]}=await pool.query(`SELECT r.membership_epoch::text AS epoch FROM sovereign_rooms r
                            JOIN sovereign_room_members m USING(opaque_room_ref,membership_epoch)
                            JOIN sovereign_device_routes d ON d.opaque_room_ref=r.opaque_room_ref AND d.account_id=m.account_id
                            WHERE r.opaque_room_ref=$1 AND r.state='active' AND m.account_id=$2 AND m.membership_state='joined'
                            AND d.device_id=$3 AND d.route_state='active'`,[room,body.account_id,body.device_id]);
                        return {status:200,body:{request_id:body.request_id,membership_epoch:row?.epoch??null,generation}};
                    });
                }
            };
            const roster = path === "/_internal/v1/rooms/roster-context";
            if (method !== "POST" || (!roster && path !== "/_internal/v1/rooms/endorsement-context")) return null;
            return {
                scope: roomRead,
                run: async (body) => {
                    const fields = ["request_id", "requester_account_id", "target_account_id"];
                    if (!roster) fields.push("opaque_room_ref");
                    if (!exact(body, fields)
                        || typeof body.request_id !== "string"
                        || !/^[a-f0-9]{32}$/u.test(body.request_id)
                        || !validQueryAccount(body.requester_account_id)
                        || !validQueryAccount(body.target_account_id)
                        || body.requester_account_id === body.target_account_id) {
                        return { status: 400, body: { errcode: "EC_INVALID_REQUEST" } };
                    }
                    if (!roster) {
                        if (typeof body.opaque_room_ref !== "string" || !/^osr_[A-Za-z0-9_-]{43}$/u.test(body.opaque_room_ref)) {
                            return { status: 400, body: { errcode: "EC_INVALID_REQUEST" } };
                        }
                        const raw = Buffer.from(body.opaque_room_ref.slice(4), "base64url");
                        if ("osr_" + raw.toString("base64url") !== body.opaque_room_ref) {
                            return { status: 400, body: { errcode: "EC_INVALID_REQUEST" } };
                        }
                        const { rows: [row] } = await admitBusiness(pool, () => pool.query(`
                            SELECT r.membership_epoch::text AS membership_epoch
                            FROM sovereign_rooms r
                            JOIN sovereign_room_members creator
                              ON creator.opaque_room_ref = r.opaque_room_ref
                             AND creator.role = 'creator'
                             AND creator.account_id = r.creator_account_id
                             AND creator.membership_state = 'joined'
                             AND creator.membership_epoch = r.membership_epoch
                            JOIN sovereign_room_members peer
                              ON peer.opaque_room_ref = r.opaque_room_ref
                             AND peer.role = 'counterpart'
                             AND peer.account_id = r.counterpart_account_id
                             AND peer.membership_state = 'joined'
                             AND peer.membership_epoch = r.membership_epoch
                            WHERE r.state = 'active'
                              AND r.opaque_room_ref = $3
                              AND ((creator.account_id = $1 AND peer.account_id = $2)
                                OR (creator.account_id = $2 AND peer.account_id = $1))
                        `, [body.requester_account_id, body.target_account_id, raw]));
                        return {
                            status: 200,
                            body: {
                                request_id: body.request_id,
                                permitted: Boolean(row),
                                membership_epoch: row ? row.membership_epoch : null,
                            },
                        };
                    }
                    const { rows } = await admitBusiness(pool, () => pool.query(`
                        SELECT r.opaque_room_ref, r.membership_epoch::text AS membership_epoch
                        FROM sovereign_rooms r
                        JOIN sovereign_room_members creator
                          ON creator.opaque_room_ref = r.opaque_room_ref
                         AND creator.role = 'creator'
                         AND creator.account_id = r.creator_account_id
                         AND creator.membership_state = 'joined'
                         AND creator.membership_epoch = r.membership_epoch
                        JOIN sovereign_room_members peer
                          ON peer.opaque_room_ref = r.opaque_room_ref
                         AND peer.role = 'counterpart'
                         AND peer.account_id = r.counterpart_account_id
                         AND peer.membership_state = 'joined'
                         AND peer.membership_epoch = r.membership_epoch
                        WHERE r.state = 'active'
                          AND ((creator.account_id = $1 AND peer.account_id = $2)
                            OR (creator.account_id = $2 AND peer.account_id = $1))
                        ORDER BY r.opaque_room_ref
                        LIMIT 64
                    `, [body.requester_account_id, body.target_account_id]));
                    return {
                        status: 200,
                        body: {
                            request_id: body.request_id,
                            permitted: rows.length > 0,
                            rooms: rows.map((row) => ({
                                opaque_room_ref: "osr_" + row.opaque_room_ref.toString("base64url"),
                                membership_epoch: row.membership_epoch,
                            })),
                        },
                    };
                },
            };
        },
    });
}
