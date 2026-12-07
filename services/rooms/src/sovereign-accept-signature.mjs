// PREVIEW B-04c：§23.4.4 `ECCP-74-R11-SOVEREIGN-ACCEPT-SIGNATURE-001`（V7.4:17526-17552）。
// device_signature = Ed25519( UTF8("ECCP-SOVEREIGN-ACCEPT-v1") || RFC8785({八欄}) )；
// 排除 device_signature、Idempotency-Key、授權標頭、route token、伺服器回應欄位與未列擴充欄位。
import { createPublicKey, verify } from "node:crypto";

import { canonicalizeJcsBytes } from "./rfc8785-jcs.mjs";

export const SOVEREIGN_ACCEPT_DOMAIN = "ECCP-SOVEREIGN-ACCEPT-v1";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/**
 * opaqueRoomRef：伺服器實際收到並放入白名單的正規路徑值（本實作為 `osr_<43>@<home_domain>`）。
 * invite_redemption_jti 缺省時以明確 JSON null 表示。domain 參數僅供負例測試覆寫。
 */
export function buildSovereignAcceptPreimage({ opaqueRoomRef, body, domain = SOVEREIGN_ACCEPT_DOMAIN }) {
    const fields = {
        opaque_room_ref: opaqueRoomRef,
        counterpart_account_id: body.counterpart_account_id,
        counterpart_device_id: body.counterpart_device_id,
        prekey_bundle_id: body.prekey_bundle_id,
        x3dh_initial_message_hash: body.x3dh_initial_message_hash,
        accepted_at_ms: body.accepted_at_ms,
        jti: body.jti,
        invite_redemption_jti: body.invite_redemption_jti ?? null,
    };
    return Buffer.concat([Buffer.from(domain, "utf8"), canonicalizeJcsBytes(fields)]);
}

/** 以指定設備登記的 32 位元組 Ed25519 Device Identity 公鑰驗證；任何解析錯誤一律回 false。 */
export function verifySovereignAcceptSignature({ preimage, signature, identityKeyPublic }) {
    try {
        const key = Buffer.from(identityKeyPublic);
        if (key.length !== 32 || signature.length !== 64) {
            return false;
        }
        const publicKey = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, key]), format: "der", type: "spki" });
        return verify(null, preimage, publicKey, signature);
    } catch {
        return false;
    }
}
