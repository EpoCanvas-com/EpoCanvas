export const specificationRevision = "ECCP-v7.4-round90-p1-fixes-r25-20260810";

export const runtimeModuleUrl = new URL("../runtime/epocrypto-machine.mjs", import.meta.url);

export const activeHkdfDomains = Object.freeze([
    "epo:local-kek:v1",
    "epo:backup-key:v1",
    "epo:recovery-master:v1",
    "epo:totp-recovery-credential:v2",
    "epo:implicit-chat:v1",
    "epo:escrow:v1",
    "epo:device-seal:v1",
    "epo:keystore-transfer:v1",
    "epo:linear-silo-route-token:v1",
    "epo:keystore-transfer:v1|s2s-prk-relay",
    "epo:x3dh-root:v2",
    "epo:dr-root:v1",
    "epo:dr-message-aead:v1",
    "epo:dskr-message-aead:v1",
    "epo:escrow-archive:v1",
]);

export const workerTaskTypes = Object.freeze([
    "encrypt",
    "decrypt",
    "sign",
    "verify",
    "derive_implicit_key",
    "wrap_keystore",
    "unwrap_keystore",
    "ratchet_encrypt",
    "ratchet_decrypt",
    "integrity_check",
    "generate_recovery_key",
    "derive_backup_key",
    "sign_migration_tombstone",
    "verify_trust_cert",
    "generate_totp",
    "encrypt_backup",
    "decrypt_backup",
    "wrap_prk",
    "unwrap_prk",
    "wrap_epork_v1",
    "unwrap_epork_v1",
    "ecdh_derive_transfer_key",
    "encrypt_keystore_bundle",
    "decrypt_keystore_bundle",
    "generate_device_keys",
    "generate_prekey_bundle",
    "x3dh_initiate",
    "x3dh_respond",
]);

export const workerResultFields = Object.freeze([
    "id",
    "success",
    "output",
    "keyRefs",
    "error",
    "latencyMs",
]);

export const opaqueKeyMaterialFieldNames = Object.freeze([
    "rawKey",
    "rawKeyMaterial",
    "privateKey",
    "seed",
    "secret",
]);

export const eporkV1Layout = Object.freeze({
    magicLength: 5,
    versionOffset: 5,
    saltOffset: 6,
    saltLength: 16,
    nonceOffset: 22,
    nonceLength: 12,
    reservedOffset: 34,
    reservedLength: 4,
    ciphertextOffset: 38,
    ciphertextLength: 32,
    tagOffset: 70,
    tagLength: 16,
    fileLength: 86,
    aadLength: 38,
});

export const x3dhInitialMessageV2 = Object.freeze({
    protocolVersion: 2,
    fixedPrefixLength: 170,
    minimumContainerLength: 186,
    drHeaderLength: 41,
    tagLength: 16,
});

export const ratchetV1 = Object.freeze({
    headerLength: 41,
    headerVersion: 1,
    allWorkerRestartLimit: 2,
});
