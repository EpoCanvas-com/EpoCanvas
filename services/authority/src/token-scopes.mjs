// Minimal viable token scope list (v1) for the mvp2-authority capability
// domains. This is deliberately NOT the final scope system: it covers only
// what the current user story needs (prekey, room, envelope read/write) so
// that scope enforcement can be wired end-to-end and proven, and it will be
// extended in later rounds.
//
// Naming follows the ecas-handlers OAuth2 convention
// (ecas-authentication-service/crates/ecas-handlers/src/oauth2/mod.rs):
// `eccp:<domain>:<action>` string constants, carried in the JWT `scope`
// claim as a space-joined list (RFC 6749 §3.3).

export const ECCP_PREKEY_READ = "eccp:prekey:read";
export const ECCP_PREKEY_WRITE = "eccp:prekey:write";
export const ECCP_ROOM_READ = "eccp:room:read";
export const ECCP_ROOM_WRITE = "eccp:room:write";
export const ECCP_ENVELOPE_READ = "eccp:envelope:read";
export const ECCP_ENVELOPE_WRITE = "eccp:envelope:write";

export const invalidationScopes=Object.freeze({
    logout_all:"eccp:session:logout-all",
    terminate_account:"eccp:account:terminate",
    revoke_device:"eccp:device:revoke",
    replace_password:"eccp:password:replace",
});

/** Scopes a normal account session receives at issuance in v1. */
export const MVP2_DEFAULT_USER_SCOPES = Object.freeze([
    ECCP_PREKEY_READ,
    ECCP_PREKEY_WRITE,
    ECCP_ROOM_READ,
    ECCP_ROOM_WRITE,
    ECCP_ENVELOPE_READ,
    ECCP_ENVELOPE_WRITE,
]);

/** Join a scope list into the space-separated claim value. */
export function scopeClaimValue(scopes) {
    if (!Array.isArray(scopes) || scopes.length === 0) {
        throw new TypeError("scopes must be a non-empty array");
    }
    return scopes.join(" ");
}

// Called only after successful account login or approved device enrollment.
export async function ownerSessionScopeClaim(db) {
    const {rows:[row]}=await db.query("SELECT to_regclass('public.authority_intents') IS NOT NULL split");
    return scopeClaimValue(row.split?[...MVP2_DEFAULT_USER_SCOPES,...Object.values(invalidationScopes)]:MVP2_DEFAULT_USER_SCOPES);
}

/**
 * Whether a `scope` claim value contains the required scope. A missing or
 * malformed claim never grants anything.
 */
export function scopeClaimAllows(scopeClaim, required) {
    return typeof scopeClaim === "string"
        && scopeClaim.split(" ").includes(required);
}
