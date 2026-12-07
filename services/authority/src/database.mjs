import { readdir, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import pg from "pg";
import * as singleNodeIdentity from "./single-node-identity.mjs";
import * as singleNodeEposync from "./single-node-eposync.mjs";

const { Pool, types } = pg;

types.setTypeParser(1003, (value) => types.arrayParser.create(value, (entry) => entry).parse());

const DATABASE_PROFILES = Object.freeze({
    "p1-5": Object.freeze({
        applicationName: "ecas-aaa-p1-5-adapter",
        database: "ecas_aaa_p1_5",
        hosts: new Set(["127.0.0.1", "localhost"]),
        instanceId: "ecas-aaa-p1-5-postgres",
        port: "55435",
    }),
    "p1-1-compose": Object.freeze({
        applicationName: "mvp2-authority-p1-1",
        database: "mvp2_authority_p1_1",
        hosts: new Set(["postgres"]),
        instanceId: "mvp2-authority-p1-1-postgres",
        port: "5432",
    }),
    "community-single-node": Object.freeze({
        applicationName: "epocanvas-community-single-node",
        database: "epocanvas_community",
        hosts: new Set(["postgres"]),
        instanceId: "epocanvas-community-single-node-postgres",
        port: "5432",
    }),
    // PREVIEW REPRO-1（ALPHA-1-REPRO-TESTS-20261102）：全新空庫重跑證明用。只允許同一個本機專用實例
    // （127.0.0.1:55435、同一 instance ID）上、由重跑流程自行建立且以 repro1_tmp_ 為前綴的臨時庫；
    // 不放寬主機、埠或實例。預設 profile 仍是 p1-5（固定庫名 ecas_aaa_p1_5）。
    "p1-5-fresh-tmp": Object.freeze({
        applicationName: "ecas-aaa-p1-5-adapter",
        databasePattern: /^repro1_tmp_[a-z0-9]{8,32}$/u,
        hosts: new Set(["127.0.0.1", "localhost"]),
        instanceId: "ecas-aaa-p1-5-postgres",
        port: "55435",
    }),
    // PREVIEW HARDEN-1（ALPHA-1-HARDEN-1-20261103）：同上，只換臨時庫前綴為 harden1_tmp_（所有者僅就本任務放寬）；
    // 主機、埠、實例與 applicationName 皆不放寬。
    "p1-5-harden1-tmp": Object.freeze({
        applicationName: "ecas-aaa-p1-5-adapter",
        databasePattern: /^harden1_tmp_[a-z0-9]{8,32}$/u,
        hosts: new Set(["127.0.0.1", "localhost"]),
        instanceId: "ecas-aaa-p1-5-postgres",
        port: "55435",
    }),
    // PREVIEW FP3A-M6b-2A：專屬任務測試資料庫前綴 fp3a_m6b2a_*（固定 127.0.0.1:55435，不放寬主機或埠）。
    "fp3a-m6b2a-tmp": Object.freeze({
        applicationName: "ecas-aaa-p1-5-adapter",
        databasePattern: /^fp3a_m6b2a_[a-z0-9_]{1,40}$/u,
        hosts: new Set(["127.0.0.1", "localhost"]),
        instanceId: "ecas-aaa-p1-5-postgres",
        port: "55435",
    }),
});
const REQUIRED_SCHEMA = "public";
const migrationsDirectory = fileURLToPath(new URL("../migrations/", import.meta.url));
const poolMigrationTargets = new WeakMap();

function selectedDatabaseProfile(profileName = process.env.M2_AAA_DATABASE_PROFILE ?? "p1-5") {
    const profile = DATABASE_PROFILES[profileName];
    if (profile === undefined) {
        throw new Error("M2_AAA_DATABASE_PROFILE is invalid");
    }
    return profile;
}

export function assertDedicatedPostgresConfiguration({ databaseUrl, instanceId, profile: profileName }) {
    const profile = selectedDatabaseProfile(profileName);
    if (typeof databaseUrl !== "string" || databaseUrl.length === 0) {
        throw new Error("M2_AAA_DATABASE_URL is required");
    }
    if (instanceId !== profile.instanceId) {
        throw new Error(`M2_AAA_POSTGRES_INSTANCE_ID must be ${profile.instanceId}`);
    }

    let parsed;
    try {
        parsed = new URL(databaseUrl);
    } catch {
        throw new Error("M2_AAA_DATABASE_URL must be a valid PostgreSQL URL");
    }
    if (parsed.protocol !== "postgresql:" && parsed.protocol !== "postgres:") {
        throw new Error("M2_AAA_DATABASE_URL must use PostgreSQL");
    }
    for (const queryOverride of ["host", "port"]) {
        if (parsed.searchParams.has(queryOverride)) {
            throw new Error(`M2_AAA_DATABASE_URL must not include query ${queryOverride} override`);
        }
    }
    const databaseMatches = profile.databasePattern === undefined
        ? parsed.pathname === `/${profile.database}`
        : profile.databasePattern.test(parsed.pathname.slice(1));
    if (!profile.hosts.has(parsed.hostname)
        || parsed.port !== profile.port
        || !databaseMatches) {
        throw new Error(
            `M2_AAA_DATABASE_URL must target the dedicated ${profile.hosts.values().next().value}:${profile.port}/${profile.database ?? "repro1_tmp_*"} instance`,
        );
    }
    return parsed;
}

export function createDatabasePool({ databaseUrl, instanceId }) {
    const profile = selectedDatabaseProfile();
    const parsedDatabaseUrl = assertDedicatedPostgresConfiguration({
        databaseUrl,
        instanceId,
        profile: process.env.M2_AAA_DATABASE_PROFILE,
    });
    const pool = new Pool({
        application_name: profile.applicationName,
        connectionString: databaseUrl,
        max: 12,
    });
    // 防止 PostgreSQL 重啟或管理員停庫（57P01）中斷閒置連線時觸發未捕獲 EventEmitter error 導致進程崩潰。
    pool.on("error", () => {});
    pool.singleNodeIdentity = singleNodeIdentity;
    pool.on("connect", client => {
        client.singleNodeIdentity = singleNodeIdentity;
        client.singleNodeEposync = singleNodeEposync;
    });
    poolMigrationTargets.set(pool, {
        hasQueryOptions: parsedDatabaseUrl.searchParams.has("options"),
    });
    return pool;
}

export async function runMigrations(pool) {
    const migrationTarget = poolMigrationTargets.get(pool);
    if (migrationTarget === undefined) {
        throw new Error("runMigrations requires a pool created by createDatabasePool");
    }
    if (migrationTarget.hasQueryOptions) {
        throw new Error("migration target must not use URL query options");
    }
    const migrationNames = (await readdir(migrationsDirectory))
        .filter((name) => /^\d{3}-[a-z0-9-]+\.sql$/.test(name))
        .sort();
    if (migrationNames.length === 0) {
        throw new Error("no PostgreSQL migrations found");
    }
    const client = await pool.connect();
    let migrationLockAcquired = false;
    try {
        const target = await client.query(
            "SELECT current_database() AS database_name, current_schema() AS schema_name",
        );
        const actualDatabase = target.rows[0]?.database_name;
        const actualSchema = target.rows[0]?.schema_name;
        const profile = selectedDatabaseProfile();
        const databaseMatches = profile.databasePattern === undefined
            ? actualDatabase === profile.database
            : typeof actualDatabase === "string" && profile.databasePattern.test(actualDatabase);
        if (!databaseMatches) {
            throw new Error(
                `migration target database mismatch: expected ${profile.database ?? "repro1_tmp_*"}, connected ${actualDatabase ?? "none"}`,
            );
        }
        if (actualSchema !== REQUIRED_SCHEMA) {
            throw new Error(
                `migration target schema mismatch: expected ${REQUIRED_SCHEMA}, connected ${actualSchema ?? "none"}`,
            );
        }
        if (typeof process.env.PGOPTIONS === "string" && process.env.PGOPTIONS.length > 0) {
            throw new Error("PGOPTIONS must be unset before running migrations");
        }
        await client.query("SELECT pg_advisory_lock(hashtext(current_database() || ':' || current_schema()))");
        migrationLockAcquired = true;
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
            if (applied.rowCount === 1) {
                continue;
            }
            const sql = await readFile(new URL(`../migrations/${migrationName}`, import.meta.url), "utf8");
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
        return { schemaName: actualSchema };
    } finally {
        if (migrationLockAcquired) {
            await client.query("SELECT pg_advisory_unlock(hashtext(current_database() || ':' || current_schema()))")
                .catch(() => {});
        }
        client.release();
    }
}

export async function probeDatabaseReadiness(pool, { timeoutMs = 2000 } = {}) {
    if (!pool || typeof pool.connect !== "function") {
        return false;
    }
    const budgetMs = Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.floor(timeoutMs) : 2000;
    const startedAt = Date.now();
    let timedOut = false;
    let timer = null;
    const timeoutPromise = new Promise((resolve) => {
        timer = setTimeout(() => {
            timedOut = true;
            resolve({ timedOut: true });
        }, budgetMs);
        timer.unref?.();
    });

    let client = null;
    const connectPromise = pool.connect().then(
        (acquired) => {
            if (timedOut) {
                acquired.release();
                return null;
            }
            return acquired;
        },
        () => null,
    );

    try {
        const connectResult = await Promise.race([
            connectPromise.then((acquired) => ({ timedOut: false, client: acquired })),
            timeoutPromise,
        ]);
        if (connectResult.timedOut || !connectResult.client) {
            return false;
        }
        client = connectResult.client;
        const remainingMs = Math.max(50, budgetMs - (Date.now() - startedAt));
        let querySettled = false;
        const queryPromise = client
            .query({
                text: "SELECT 1 AS ok",
                query_timeout: remainingMs,
            })
            .then(
                (result) => {
                    querySettled = true;
                    return result?.rows?.[0]?.ok === 1;
                },
                () => {
                    querySettled = true;
                    return false;
                },
            );

        const queryResult = await Promise.race([
            queryPromise.then((ok) => ({ timedOut: false, ok })),
            timeoutPromise,
        ]);
        if (queryResult.timedOut) {
            const staleClient = client;
            client = null;
            if (!querySettled) {
                staleClient.release(new Error("health_probe_timeout"));
            } else {
                staleClient.release();
            }
            return false;
        }
        return Boolean(queryResult.ok);
    } finally {
        if (timer !== null) {
            clearTimeout(timer);
        }
        if (client !== null) {
            client.release();
        }
    }
}
