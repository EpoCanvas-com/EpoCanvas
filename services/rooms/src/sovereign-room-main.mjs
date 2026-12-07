// PREVIEW TOPOLOGY-1（ALPHA-1-TOPOLOGY-PARITY-20261102）：mvp-4 Sovereign Room 的獨立部署入口。
// 只組裝既有、已測試的 createSovereignRoomServer（房間、邀請、§23.4.4 accept、fan-out、信封），不另寫任何授權邏輯。
// 缺資料庫、簽發金鑰、路由金鑰（ROUTE-1）或房間網域即以 exit 1 終止，不降級、不產生臨時金鑰、不退回預設網域。
import { fileURLToPath } from "node:url";

import { createDatabasePool } from "../../../services/authority/src/database.mjs";
import { readIssuerKeyringFromEnvironment } from "../../../services/authority/src/issuer-keyring.mjs";
import { installTypedConfigurationReloadHandler, loadTypedConfigurationSnapshot } from "../../../services/authority/src/typed-configuration.mjs";
import { createSovereignRoomServer } from "./sovereign-room-http.mjs";
import { startEnvelopeMaintenance } from "./envelope-lifecycle.mjs";

function fail(message) {
    process.stderr.write(`${message}\n`);
    process.exit(1);
}

function decodeKey(value) {
    const key = typeof value === "string" ? Buffer.from(value, "base64") : null;
    if (!key || key.length !== 32 || key.toString("base64") !== value) {
        throw new TypeError("secret must be exactly 32 bytes (canonical base64)");
    }
    return key;
}

/** PREVIEW ROUTE-1：路由 hash 金鑰與封裝金鑰環（active＋previous）一律來自獨立環境變數；缺任一項即失敗，不退回簽發密鑰。 */
function readRouteKeysFromEnvironment(environment) {
    const required = ["M4_ROUTE_HASH_KEY_BASE64", "M4_ROUTE_WRAP_ACTIVE_KID", "M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64", "M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON"];
    const missing = required.filter((name) => !environment[name]);
    if (missing.length !== 0) {
        throw new TypeError(`missing ${missing.join(", ")}`);
    }
    let previous;
    try {
        previous = JSON.parse(environment.M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON);
    } catch {
        throw new TypeError("M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON must be a JSON array");
    }
    if (!Array.isArray(previous)) {
        throw new TypeError("M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON must be a JSON array");
    }
    return {
        routeKey: decodeKey(environment.M4_ROUTE_HASH_KEY_BASE64),
        routeWrapKeyring: {
            active: { kid: environment.M4_ROUTE_WRAP_ACTIVE_KID, secret: decodeKey(environment.M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64) },
            previous: previous.map((entry) => ({ kid: entry?.kid, secret: decodeKey(entry?.secret_base64) })),
        },
    };
}

export async function startSovereignRoomService(environment = process.env) {
    let issuerKeyring;
    try {
        issuerKeyring = readIssuerKeyringFromEnvironment(environment);
    } catch (error) {
        fail(`sovereign-room: issuer keyring invalid: ${error.message}`);
    }
    let routeKeys;
    try {
        routeKeys = readRouteKeysFromEnvironment(environment);
    } catch (error) {
        fail(`sovereign-room: route keys invalid: ${error.message}`);
    }
    const homeServerDomain = environment.M4_HOME_SERVER_DOMAIN?.trim();
    if (!homeServerDomain) {
        fail("sovereign-room: M4_HOME_SERVER_DOMAIN is required");
    }
    let configurationSnapshot;
    try {
        configurationSnapshot = loadTypedConfigurationSnapshot();
    } catch (error) {
        fail(`sovereign-room: typed configuration invalid: ${error.message}`);
    }
    let pool;
    try {
        pool = createDatabasePool({
            databaseUrl: environment.M2_AAA_DATABASE_URL,
            instanceId: environment.M2_AAA_POSTGRES_INSTANCE_ID,
        });
    } catch (error) {
        fail(`sovereign-room: database configuration invalid: ${error.message}`);
    }
    let server;
    try {
        await pool.query("SELECT 1 FROM sovereign_room_device_pins LIMIT 0");
        server = createSovereignRoomServer({
            pool,
            issuerKeyring,
            ...routeKeys,
            homeServerDomain,
            configurationSnapshot,
            maxFanoutDevicesPerAccount: configurationSnapshot.max_fanout_devices_per_account,
            // STABLE-1 T4：入口須依型別化設定的 security_posture 套用 §23.1 盲路由上限（ECCP :17012-17056）。
            blindRoutingPosture: configurationSnapshot.security_posture,
        });
    } catch (error) {
        await pool.end().catch(() => {});
        fail(`sovereign-room: server configuration invalid: ${error.message}`);
    }
    installTypedConfigurationReloadHandler(server);
    // PREVIEW：獨立服務啟動即恢復 lease 與清除；測試入口以明確開關保護共用庫既有資料。
    const maintenance = environment.NODE_ENV === "test" && environment.M4_LIFECYCLE_MAINTENANCE === "disabled"
        ? null : startEnvelopeMaintenance({ pool, routeKey: routeKeys.routeKey,
            onError: () => process.stderr.write("sovereign-room: envelope maintenance unavailable\n") });
    server.on("close", () => { void (async () => { await maintenance?.stop(); await pool.end(); })(); });
    await new Promise((resolve) => server.listen(
        Number(environment.M4_ROOM_PORT ?? 0),
        environment.M4_ROOM_BIND_ADDR ?? "127.0.0.1",
        resolve,
    ));
    process.stdout.write(`${JSON.stringify({ listening: true, port: server.address().port, service: "mvp4-sovereign-room" })}\n`);
    return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
    const server = await startSovereignRoomService();
    const shutdown = () => server.close(() => process.exit(0));
    process.once("SIGTERM", shutdown);
    process.once("SIGINT", shutdown);
}
