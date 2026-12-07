// PREVIEW 2-A：只接受帶外指定的首台設備與完整 Ed25519 公鑰。
export function validateRoomCreateIntent(body) {
  const text = (value) => typeof value === "string" && value.length > 0 && value === value.trim()
    && Buffer.byteLength(value, "utf8") <= 1024 && !/[\u0000-\u001f\u007f]/u.test(value);
  if (!body || typeof body !== "object" || Array.isArray(body)
    || !text(body.account_id) || !text(body.device_id) || !text(body.counterpart_account_id)
    || body.account_id === body.counterpart_account_id) return { accepted: false, errcode: "EC_INVALID_REQUEST" };
  const ik = body.counterpart_identity_key;
  if (!text(body.counterpart_device_id) || typeof ik !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(ik)
    || Buffer.from(ik, "base64url").toString("base64url") !== ik
    || ["counterpart_prekey_bundle_id", "prekey_bundle_id", "trusted_identity", "prekey_binding"].some((field) => Object.hasOwn(body, field))) {
    return { accepted: false, errcode: "EC_DEVICE_BINDING_INVALID" };
  }
  return { accepted: true, prekeyBinding: "unbound_preview" };
}
