import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { readdir, readFile } from "node:fs/promises";
import { sealedIncarnation } from "./coordination-checkpoint.mjs";

// Use the repository's locked pg dependency. This module never retains a pool.
const { Pool } = createRequire(new URL("../../services/authority/package.json", import.meta.url))("pg");
const authSql = new URL("../../services/authority/migrations/", import.meta.url);
const roomSql = new URL("../../services/rooms/migrations/linear-silo/", import.meta.url);
const lockedStateMigration = "033-account-locked-state.sql";
const coordinationMigration = "034-authority-coordination.sql";
const admissionMigration="035-authority-admission.sql";
const admissionCatalog="95930a17918fb8b775b60d24eaca8e85bcb59a523c2257ee0fb219683af12bb2";
const eposyncMigration="036-eposync-operations.sql";
const eposyncCatalog="bb9d1cd470445472bd709e2623e119ff734e5dac2f46e21ea8cd3175736fc9d1";
const streamMigration="037-eposync-stream-handoffs.sql";
const streamCatalog="0782aef6b5990a7ce0d1f6cc92d587e6a68def39cd90ef41eeb3583fdb7e9ec4";
const splitAuthMigrations=[lockedStateMigration,coordinationMigration,admissionMigration,eposyncMigration,streamMigration];
const payloadMigration="003-response-payloads.sql";
const payloadCatalog="60ee0232f275fad79ca3f8a2806a7c3c6f8e2bfba6b24cf314b6d2711d9c9f11";
const prekeyOutboxMigration="004-room-prekey-and-eposync-outbox.sql";
const prekeyOutboxCatalog="117df31f46c6d58e6a57c2b6111758418ba0f2b950693e0ec741f6c5917ef95f";
const deliveryMigration="005-eposync-delivery.sql";
const deliveryCatalog="907b8ead7341e4f657f78626d89332e28522410196d6b8c01d3b6dd91c0b4703";
const dpsRevocationMigration="006-dps-endpoint-revocations.sql";
const dpsRevocationCatalog="45bf843b4bca307c288d9e54f258efbb55f6389420cc4a74dc8277b8d51bb7ed";
const partOneCatalog = {
    auth: "8fb868ca1138e0c78d6106ceab46c652087e1e1664a1462300876075a567e8d2",
    room: "cf192d14219844afae89f89e692992f8fd024a221f04f661fcb95fed09139e08",
};
const coordinationCatalog = {
    auth: "e0ad8194b13a3c90d30a26322ec52f22215742647cc9a6c6142a0a5fa8599de3",
    room: "ffa673fba44a3cf222a1f32c64244240e4bb544954274864962358277ed26268",
};
const initialAuthCatalog = "1dd0e642e04a8eeadf90232b6a8906fa7e5da9dafa6cbf052a4aece1d8c78d5e";

export function splitTarget(domain, instanceId, fixture) {
    if (!/^[a-z0-9][a-z0-9_-]{2,62}$/u.test(instanceId ?? "") ||
        (fixture !== undefined && !/^fp3a_(?:[a-z0-9]{6,20}|m6b2[ab]_[a-z0-9_]{1,32})$/u.test(fixture))) throw new Error("invalid split database identity");
    if (!["auth", "room"].includes(domain)) throw new Error("unknown database domain");
    const auth = domain === "auth";
    const database = fixture ? fixture + "_" + domain : auth ? "epocanvas_auth" : "linear_silo";
    return Object.freeze({ domain, instanceId, database, owner: database + "_owner", runtime: database + "_app",
        ledger: auth ? "ecas_schema_migrations" : "linear_silo_schema_migrations" });
}

export function splitPool(target, databaseUrl, purpose = "runtime") {
    if (!["owner","runtime"].includes(purpose)) throw new Error("invalid connection purpose");
    let url;
    try { url = new URL(databaseUrl); } catch { throw new Error("missing or invalid domain database URL"); }
    if (!["postgres:","postgresql:"].includes(url.protocol) || url.pathname !== "/" + target.database ||
        url.username !== target[purpose] || url.search || url.hash || !url.hostname || process.env.PGOPTIONS) {
        throw new Error("unexpected domain database connection configuration");
    }
    const pool = new Pool({ connectionString: databaseUrl, application_name: target.database + "-" + purpose,
        max: 12, connectionTimeoutMillis: 2000, options: purpose==="runtime" ?
            "-c search_path=public -c statement_timeout=2000 -c idle_in_transaction_session_timeout=5000" : "-c search_path=public" });
    pool.on("error", () => {});
    if (purpose==="runtime" && process.env.EPOCANVAS_SEALED_RUN==="required") {
        const checkout=pool.connect.bind(pool);
        const guarded=async()=>{
            const client=await checkout();
            try {
                await sealedIncarnation(client);
                return client;
            } catch(error) {client.release(true);throw error;}
        };
        pool.connect=callback=>callback?void guarded().then(c=>callback(null,c,c.release),callback):guarded();
    }
    return pool;
}

async function verifyConnection(client, target, purpose) {
    const result = await client.query(`SELECT current_database()=$1 AND current_user=$2 AND session_user=current_user
        AND current_schema()='public' AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolbypassrls OR r.rolreplication)
        AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid)
        AND pg_get_userbyid(d.datdba)=$3 AND EXISTS (
            SELECT FROM pg_db_role_setting s WHERE s.setdatabase=d.oid AND s.setrole=0
            AND ('epocanvas.instance_id=' || $4)=ANY(s.setconfig))
        AND ($2=$3 OR (NOT has_database_privilege(current_user,d.oid,'CREATE,TEMP')
            AND NOT has_schema_privilege(current_user,'public','CREATE'))) AS valid
        FROM pg_database d, pg_roles r WHERE d.datname=current_database() AND r.rolname=current_user`,
        [target.database, target[purpose], target.owner, target.instanceId]);
    if (result.rows[0]?.valid !== true) throw new Error("unexpected live database, instance or role privileges");
}

async function migrations(target) {
    const directory = target.domain === "auth" ? authSql : roomSql;
    const files = (await readdir(directory)).filter(name => /^\d{3}-[a-z0-9-]+\.sql$/u.test(name)).sort();
    if (!files.length) throw new Error("missing domain migrations");
    if (target.domain==="auth") files.push(...splitAuthMigrations);
    return {directory,files};
}

// Hash only stable logical definitions. OIDs, statistics and sequence high water marks change across restores.
export async function catalogHash(client) {
    const result = await client.query(`
        WITH relations AS (SELECT oid,relname,relkind FROM pg_class WHERE relnamespace='public'::regnamespace)
        SELECT definition FROM (
            SELECT jsonb_build_array('relation',relname,relkind)::text definition FROM relations
            UNION ALL SELECT jsonb_build_array('column',relname,attname,attnum,format_type(atttypid,atttypmod),
                attnotnull,attidentity,attgenerated,pg_get_expr(adbin,adrelid))::text FROM relations
                JOIN pg_attribute ON attrelid=relations.oid LEFT JOIN pg_attrdef ON adrelid=attrelid AND adnum=attnum
                WHERE attnum>0 AND NOT attisdropped AND relkind IN ('r','S')
            UNION ALL SELECT jsonb_build_array('constraint',relname,conname,pg_get_constraintdef(c.oid),convalidated)::text
                FROM relations JOIN pg_constraint c ON conrelid=relations.oid
            UNION ALL SELECT jsonb_build_array('index',pg_get_indexdef(indexrelid),indisvalid)::text FROM relations JOIN pg_index ON indrelid=relations.oid
            UNION ALL SELECT jsonb_build_array('trigger',pg_get_triggerdef(t.oid),tgenabled)::text FROM relations
                JOIN pg_trigger t ON tgrelid=relations.oid WHERE NOT tgisinternal
            UNION ALL SELECT jsonb_build_array('function',pg_get_functiondef(oid))::text FROM pg_proc
                WHERE pronamespace='public'::regnamespace AND prokind='f'
            UNION ALL SELECT jsonb_build_array('sequence',relname,seqstart,seqincrement,seqmin,seqmax,seqcache,seqcycle)::text
                FROM relations JOIN pg_sequence ON seqrelid=relations.oid
        ) objects ORDER BY definition COLLATE "C"`);
    return createHash("sha256").update(JSON.stringify(result.rows.map(r => r.definition))).digest("hex");
}

async function verifyHistory(client, target, files) {
    const rows = (await client.query(`SELECT migration_name FROM public.${target.ledger} ORDER BY migration_name`)).rows;
    const meta = (await client.query("SELECT catalog_hash FROM public.split_database_identity WHERE domain=$1 AND instance_id=$2",
        [target.domain, target.instanceId])).rows;
    const last=files.at(-1);
    const expected=last===streamMigration?streamCatalog:last===dpsRevocationMigration?dpsRevocationCatalog:last===deliveryMigration?deliveryCatalog:last===eposyncMigration?eposyncCatalog:last===prekeyOutboxMigration?prekeyOutboxCatalog:last===admissionMigration?admissionCatalog:last===payloadMigration?payloadCatalog:
        last===(target.domain==="auth"?coordinationMigration:"002-authority-coordination.sql")?coordinationCatalog[target.domain]:null;
    if (rows.length !== files.length || rows.some((r,i) => r.migration_name !== files[i]) ||
        meta.length !== 1 || (expected && meta[0].catalog_hash!==expected) ||
        meta[0].catalog_hash !== await catalogHash(client)) throw new Error("unexpected domain schema or migration history");
}

export async function verifyRuntimeConnection(client, target) {
    await verifyConnection(client, target, "runtime");
    await verifyHistory(client, target, (await migrations(target)).files);
}

export async function verifySplitDatabase(pool, target) {
    const client = await pool.connect();
    try {
        await verifyRuntimeConnection(client, target);
    } finally { client.release(); }
}

export async function migrateSplitDatabase(pool, target) {
    const client = await pool.connect();
    try {
        await client.query("BEGIN");
        await client.query("SET LOCAL lock_timeout='5s'");
        await verifyConnection(client, target, "owner");
        await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [target.ledger]);
        const {directory, files} = await migrations(target);
        const { rows: [state] } = await client.query("SELECT to_regclass($1) IS NOT NULL initialized", ["public."+target.ledger]);
        if (!state.initialized) {
            const {rows:[existing]} = await client.query(`SELECT EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
                OR EXISTS(SELECT FROM pg_proc WHERE pronamespace='public'::regnamespace)
                OR EXISTS(SELECT FROM pg_type WHERE typnamespace='public'::regnamespace) AS found`);
            if (existing.found) throw new Error("split migration requires an empty schema");
            await client.query(`CREATE TABLE public.${target.ledger}(migration_name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT clock_timestamp());
                CREATE TABLE public.split_database_identity(domain text PRIMARY KEY,instance_id text NOT NULL,catalog_hash text NOT NULL)`);
            await client.query("INSERT INTO public.split_database_identity VALUES ($1,$2,$3)", [target.domain,target.instanceId,await catalogHash(client)]);
        }
        const count = (await client.query(`SELECT count(*)::int n FROM public.${target.ledger}`)).rows[0].n;
        await verifyHistory(client,target,files.slice(0,count));
        if (state.initialized && count < files.length) {
            const hash = await catalogHash(client);
            const next=files[count];
            if (!(next==="002-authority-coordination.sql" && hash===partOneCatalog.room) &&
                !(next===payloadMigration && hash===coordinationCatalog.room) &&
                !(next===prekeyOutboxMigration && hash===payloadCatalog) &&
                !(next===deliveryMigration && hash===prekeyOutboxCatalog) &&
                !(next===dpsRevocationMigration && hash===deliveryCatalog) &&
                !(next===coordinationMigration && hash===partOneCatalog.auth) &&
                !(next===admissionMigration && hash===coordinationCatalog.auth) &&
                !(next===eposyncMigration && hash===admissionCatalog) &&
                !(next===streamMigration && hash===eposyncCatalog) &&
                !(next===lockedStateMigration && hash===initialAuthCatalog)) {
                throw new Error("unknown split migration predecessor");
            }
        }
        for (const file of files.slice(count)) {
            const path = splitAuthMigrations.includes(file) ? "split/"+file : file;
            await client.query(await readFile(new URL(path,directory),"utf8"));
            await client.query(`INSERT INTO public.${target.ledger}(migration_name) VALUES ($1)`, [file]);
        }
        if (count < files.length) {
            await client.query("UPDATE public.split_database_identity SET catalog_hash=$1 WHERE domain=$2",
                [await catalogHash(client),target.domain]);
        }
        await verifyHistory(client, target, files);
        await client.query("COMMIT");
    } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
    } finally { client.release(); }
}
