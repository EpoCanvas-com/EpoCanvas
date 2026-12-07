// Explicit deployment profile enumeration for FP-3a split M2/M4 authority runtime.
// Default is fail-closed ("community_release"): legacy unsigned Bearer revoke_device is forbidden.
// PREVIEW SPEC DEVIATION: "split_preview_closed" permits legacy Bearer POST /ecas/v1/revoke_device
// strictly inside a loopback/closed PREVIEW acceptance stack without public ingress. It does NOT
// satisfy ECCP v7.4 §9.1 device-signed revocation; FP-4 must complete client+server §9.1 signatures.

export const SPLIT_DEPLOYMENT_PROFILES = Object.freeze({
    COMMUNITY_RELEASE: "community_release",
    SPLIT_PREVIEW_CLOSED: "split_preview_closed",
});

const LOOPBACK_BINDS = new Set(["127.0.0.1", "::1", "localhost"]);

function profileError(code, message) {
    return Object.assign(new Error(`${code}: ${message}`), { code });
}

export function isLoopbackBindAddress(bindAddress) {
    return typeof bindAddress === "string" && LOOPBACK_BINDS.has(bindAddress);
}

export function validateSplitDeploymentProfile({
    profile = process.env.EPOCANVAS_SPLIT_PROFILE,
    bindAddress,
    publicIngress = false,
    allowLegacyBearerRevoke,
} = {}) {
    const effectiveProfile = profile === undefined ? SPLIT_DEPLOYMENT_PROFILES.COMMUNITY_RELEASE : profile;
    if (typeof effectiveProfile !== "string"
        || (effectiveProfile !== SPLIT_DEPLOYMENT_PROFILES.COMMUNITY_RELEASE
            && effectiveProfile !== SPLIT_DEPLOYMENT_PROFILES.SPLIT_PREVIEW_CLOSED)) {
        throw profileError("EC_DEPLOYMENT_PROFILE_INVALID", "unsupported split deployment profile");
    }
    if (typeof publicIngress !== "boolean") {
        throw profileError("EC_DEPLOYMENT_PROFILE_INVALID", "publicIngress must be boolean");
    }

    if (effectiveProfile === SPLIT_DEPLOYMENT_PROFILES.COMMUNITY_RELEASE) {
        if (allowLegacyBearerRevoke === true) {
            throw profileError(
                "EC_LEGACY_REVOKE_FORBIDDEN_IN_RELEASE",
                "community_release forbids legacy unsigned Bearer revoke_device",
            );
        }
        return Object.freeze({
            profile: SPLIT_DEPLOYMENT_PROFILES.COMMUNITY_RELEASE,
            legacyBearerRevokeAllowed: false,
            publicIngressAllowed: true,
            specDeviation: null,
        });
    }

    if (allowLegacyBearerRevoke === false) {
        throw profileError(
            "EC_DEPLOYMENT_PROFILE_INVALID",
            "split_preview_closed conflicts with allowLegacyBearerRevoke=false",
        );
    }
    if (publicIngress === true) {
        throw profileError(
            "EC_PREVIEW_PUBLIC_INGRESS_FORBIDDEN",
            "split_preview_closed must not enable public ingress",
        );
    }
    if (bindAddress !== undefined && !isLoopbackBindAddress(bindAddress)) {
        throw profileError(
            "EC_PREVIEW_PUBLIC_INGRESS_FORBIDDEN",
            "split_preview_closed requires loopback bind address",
        );
    }

    return Object.freeze({
        profile: SPLIT_DEPLOYMENT_PROFILES.SPLIT_PREVIEW_CLOSED,
        legacyBearerRevokeAllowed: true,
        publicIngressAllowed: false,
        specDeviation: "PREVIEW_SPEC_DEVIATION_LEGACY_BEARER_REVOKE",
    });
}
