import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const migrationNames = ["012-sovereign-room.sql", "013-encrypted-envelopes.sql", "014-sovereign-fanout.sql", "016-fanout-x3dh-initial.sql", "017-sovereign-invites.sql", "018-sovereign-accept-authz.sql", "019-fanout-envelope-acks.sql", "020-handshake-escrow.sql", "021-route-token-wraps.sql", "023-envelope-lifecycle.sql", "024-room-prekey-bindings.sql", "025-room-accept-prekey-binding.sql", "026-x3dh-acceptance-receipts.sql", "027-x3dh-account-retention.sql", "028-handshake-generation-retries.sql"];

migrationNames.push("032-room-device-pins.sql");

// Offline initialization for the legacy shared database, before either service listens.
if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const { createDatabasePool, runMigrations } = await import("../../../services/authority/src/database.mjs");
    const pool = createDatabasePool({
        databaseUrl: process.env.M2_AAA_DATABASE_URL,
        instanceId: process.env.M2_AAA_POSTGRES_INSTANCE_ID,
    });
    try {
        await runMigrations(pool);
        await runSovereignRoomMigrations(pool);
    } finally {
        await pool.end();
    }
}

export async function runSovereignRoomMigrations(pool) {
    const client = await pool.connect();
    let lockHeld = false;
    try {
        await client.query("SELECT pg_advisory_lock(hashtext(current_database() || ':' || current_schema()))");
        lockHeld = true;
        await client.query(`
            CREATE TABLE IF NOT EXISTS ecas_schema_migrations (
                migration_name TEXT PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
            )
        `);
        for (const migrationName of migrationNames) {
            const applied = await client.query(
                "SELECT 1 FROM ecas_schema_migrations WHERE migration_name = $1",
                [migrationName],
            );
            if (applied.rowCount !== 0) {
                continue;
            }
            const migrationUrl = new URL(`../migrations/${migrationName}`, import.meta.url);
            const sql = await readFile(fileURLToPath(migrationUrl), "utf8");
            await client.query("BEGIN");
            try {
                await client.query(sql);
                await client.query(
                    "INSERT INTO ecas_schema_migrations(migration_name) VALUES ($1)",
                    [migrationName],
                );
                await client.query("COMMIT");
            } catch (error) {
                await client.query("ROLLBACK").catch(() => {});
                throw error;
            }
        }
        return { migrationNames };
    } finally {
        if (lockHeld) {
            await client.query("SELECT pg_advisory_unlock(hashtext(current_database() || ':' || current_schema()))")
                .catch(() => {});
        }
        client.release();
    }
}
