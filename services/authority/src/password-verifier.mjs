import argon2 from "argon2";

const ARGON2_OPTIONS = Object.freeze({
    type: argon2.argon2id,
    memoryCost: 65_536,
    timeCost: 3,
    parallelism: 4,
    hashLength: 32,
});

function hasRequiredArgon2Profile(passwordHash) {
    const parts = passwordHash.split("$");
    if (parts.length !== 6
        || parts[0] !== ""
        || parts[1] !== "argon2id"
        || !/^v=\d+$/.test(parts[2])
        || parts[3] !== "m=65536,t=3,p=4"
        || !/^[A-Za-z0-9+/]+$/.test(parts[5])) {
        return false;
    }
    const digest = Buffer.from(parts[5], "base64");
    return digest.length === ARGON2_OPTIONS.hashLength
        && digest.toString("base64").replace(/=+$/u, "") === parts[5];
}

export async function hashAccountPassword(password, salt) {
    if (typeof password !== "string" || password.length === 0) {
        throw new TypeError("password must be a non-empty string");
    }
    if (!Buffer.isBuffer(salt) || salt.length !== 16) {
        throw new TypeError("password salt must be 16 bytes");
    }
    return argon2.hash(password, { ...ARGON2_OPTIONS, salt });
}

export async function verifyAccountPassword(passwordHash, password) {
    if (typeof passwordHash !== "string"
        || typeof password !== "string"
        || password.length === 0
        || !hasRequiredArgon2Profile(passwordHash)) {
        return false;
    }
    try {
        return await argon2.verify(passwordHash, password, { type: argon2.argon2id });
    } catch {
        return false;
    }
}

// Serialize all split password steps on the same account, independently of the global allocator.
// A failed proof commits its counter before the caller receives refusal.
export async function verifyPasswordStep(pool,account,expected,password,{admitted=false,authorize}={}) {
    const {rows:[layout]}=await pool.query("SELECT to_regclass('public.split_database_identity') IS NOT NULL AS split");
    if (!layout.split) return verifyAccountPassword(expected,password);
    const {coordinated}=await import("../../../shared/postgres/coordination-transaction.mjs");
    return coordinated(pool,[[account,null]],true,async db=>{
        if (authorize) await authorize(db);
        const row=(await db.query(`SELECT p.password_hash,a.account_state,
            coalesce(a.totp_locked_until_ms>floor(extract(epoch FROM clock_timestamp())*1000),false) AS totp_locked,
            coalesce(f.locked_until>clock_timestamp(),false) AS locked, f.failed_attempts
            FROM ecas_account_passwords p JOIN ecas_accounts a USING(account_id)
            LEFT JOIN authority_password_attempts f USING(account_id)
            WHERE p.account_id=$1 FOR UPDATE OF p,a`,[account])).rows[0];
        if (row?.account_state!=="active" || row.totp_locked || row.locked || row.password_hash!==expected) return false;
        const ok=await verifyAccountPassword(expected,password);
        const failures=ok?0:(row.failed_attempts??0)+1;
        await db.query(`INSERT INTO authority_password_attempts VALUES ($1,$2,CASE WHEN $3::boolean THEN clock_timestamp()+interval '15 minutes' END)
            ON CONFLICT (account_id) DO UPDATE SET failed_attempts=excluded.failed_attempts,locked_until=excluded.locked_until`,
            [account,failures%5,failures===5]);
        return ok;
    },{business:!admitted});
}
