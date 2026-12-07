// FP-1 最小執行期秘密檔案載入入口：在服務監聽前以 O_NOFOLLOW 與 0600/0400 權限檢查讀取秘密檔，
// 驗證金鑰長度、格式與用途分離後注入記憶體環境變數，絕不輸出秘密或 DSN 明文。
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const SECRETS_FORMAT = "fp1-service-secrets/v1";
const SAFE_KID = /^[A-Za-z0-9._-]{1,128}$/u;
const SAFE_PG_USER = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/u;
const SAFE_DOMAIN = /^[A-Za-z0-9.-]{1,253}$/u;

function redactMessage(text) {
  return String(text ?? "startup_failed")
    .replace(/postgres(?:ql)?:\/\/[^\s"']+/giu, "<REDACTED_DSN>")
    .replace(/[A-Za-z0-9+/]{40,}={0,2}/gu, "<REDACTED_B64>");
}

function failClosed(code, detail) {
  process.stderr.write(`${code}: ${redactMessage(detail)}\n`);
  process.exit(1);
}

function assertCanonicalSecret32(value, fieldName) {
  if (typeof value !== "string" || value.length === 0) {
    failClosed("EC_RUNTIME_SECRETS_INVALID", `${fieldName} is required`);
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.length !== 32 || decoded.toString("base64") !== value) {
    failClosed("EC_RUNTIME_SECRETS_INVALID", `${fieldName} must be canonical 32-byte base64`);
  }
  return decoded;
}

function parseKeyList(jsonText, fieldName) {
  if (typeof jsonText !== "string") {
    failClosed("EC_RUNTIME_SECRETS_INVALID", `${fieldName} must be a JSON array string`);
  }
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    failClosed("EC_RUNTIME_SECRETS_INVALID", `${fieldName} is not valid JSON`);
  }
  if (!Array.isArray(parsed)) {
    failClosed("EC_RUNTIME_SECRETS_INVALID", `${fieldName} must be a JSON array`);
  }
  return parsed.map((entry, idx) => {
    if (!entry || typeof entry !== "object" || !SAFE_KID.test(String(entry.kid ?? ""))) {
      failClosed("EC_RUNTIME_SECRETS_INVALID", `${fieldName}[${idx}].kid is invalid`);
    }
    const secret = assertCanonicalSecret32(entry.secret_base64, `${fieldName}[${idx}].secret_base64`);
    return { kid: entry.kid, secretHex: createHash("sha256").update(secret).digest("hex") };
  });
}

function readStrictSecretJson(secretFilePath) {
  if (typeof secretFilePath !== "string" || secretFilePath.trim().length === 0) {
    failClosed("EC_RUNTIME_SECRETS_MISSING", "FP1_SECRETS_FILE is required");
  }
  let fd;
  try {
    fd = openSync(secretFilePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    failClosed("EC_RUNTIME_SECRETS_UNAVAILABLE", `cannot open secret file (${error?.code ?? "ERR"})`);
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      failClosed("EC_RUNTIME_SECRETS_INVALID", "secret path must be a regular file");
    }
    if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
      failClosed("EC_RUNTIME_SECRETS_PERMISSION", "secret file owner UID mismatch");
    }
    if ((stat.mode & 0o077) !== 0) {
      failClosed("EC_RUNTIME_SECRETS_PERMISSION", "secret file permissions must forbid group/other access");
    }
    if (stat.size <= 0 || stat.size > 65536) {
      failClosed("EC_RUNTIME_SECRETS_INVALID", "secret file size out of bounds");
    }
    const raw = readFileSync(fd, "utf8");
    try {
      return JSON.parse(raw);
    } catch {
      failClosed("EC_RUNTIME_SECRETS_INVALID", "secret file JSON is malformed");
    }
  } finally {
    if (fd !== undefined) {
      closeSync(fd);
    }
  }
}

const targetScript = process.argv[2];
if (!targetScript) {
  failClosed("EC_RUNTIME_ENTRYPOINT_INVALID", "target service script argument is required");
}

const serviceRole = process.env.FP1_SERVICE_ROLE;
if (serviceRole !== "authority" && serviceRole !== "sovereign-room") {
  failClosed("EC_RUNTIME_ENTRYPOINT_INVALID", "FP1_SERVICE_ROLE must be authority or sovereign-room");
}

const defaultSecretFile = serviceRole === "authority"
  ? "/run/secrets/authority_secrets.json"
  : "/run/secrets/sovereign_room_secrets.json";
const secretPayload = readStrictSecretJson(process.env.FP1_SECRETS_FILE ?? defaultSecretFile);

if (targetScript === "split-control" || targetScript === "split-health") {
  try {
    const { startSplitControl } = await import("./split-runtime.mjs");
    await startSplitControl(secretPayload, serviceRole, targetScript === "split-health");
  } catch {
    failClosed("EC_SERVICE_STARTUP_FAILED", "split database or private control service unavailable");
  }
} else {
if (!secretPayload || typeof secretPayload !== "object" || Array.isArray(secretPayload)
  || secretPayload.format !== SECRETS_FORMAT || secretPayload.role !== serviceRole) {
  failClosed("EC_RUNTIME_SECRETS_INVALID", "secret file format or service role mismatch");
}

const pgUser = secretPayload.postgres_user;
const pgPassword = secretPayload.postgres_password;
const pgHost = secretPayload.postgres_host;
const pgPort = String(secretPayload.postgres_port ?? "");
const pgDb = secretPayload.postgres_db;

if (!SAFE_PG_USER.test(String(pgUser ?? ""))) {
  failClosed("EC_RUNTIME_SECRETS_INVALID", "postgres_user is invalid");
}
if (typeof pgPassword !== "string" || pgPassword.length < 24 || /[\u0000-\u001f\u007f]/u.test(pgPassword)) {
  failClosed("EC_RUNTIME_SECRETS_INVALID", "postgres_password does not meet minimum policy");
}
if (pgHost !== "postgres" || pgPort !== "5432" || pgDb !== "epocanvas_community") {
  failClosed("EC_RUNTIME_SECRETS_INVALID", "database target must match community-single-node profile");
}

const signingKid = secretPayload.M2_AAA_SIGNING_ACTIVE_KID;
if (typeof signingKid !== "string" || !SAFE_KID.test(signingKid)) {
  failClosed("EC_RUNTIME_SECRETS_INVALID", "M2_AAA_SIGNING_ACTIVE_KID is invalid");
}
const signingSecret = assertCanonicalSecret32(
  secretPayload.M2_AAA_SIGNING_ACTIVE_SECRET_BASE64,
  "M2_AAA_SIGNING_ACTIVE_SECRET_BASE64",
);
const verifyOnlyEntries = parseKeyList(
  secretPayload.M2_AAA_SIGNING_VERIFY_ONLY_KEYS_JSON,
  "M2_AAA_SIGNING_VERIFY_ONLY_KEYS_JSON",
);

const purposeDigests = new Map();
purposeDigests.set(
  createHash("sha256").update(signingSecret).digest("hex"),
  "M2_AAA_SIGNING_ACTIVE_SECRET_BASE64",
);
for (const entry of verifyOnlyEntries) {
  if (purposeDigests.has(entry.secretHex)) {
    failClosed("EC_KEY_PURPOSE_REUSE_FORBIDDEN", "duplicate secret in signing keyring");
  }
  purposeDigests.set(entry.secretHex, `verify_only:${entry.kid}`);
}

if (serviceRole === "sovereign-room") {
  const routeHashSecret = assertCanonicalSecret32(
    secretPayload.M4_ROUTE_HASH_KEY_BASE64,
    "M4_ROUTE_HASH_KEY_BASE64",
  );
  const routeHashDigest = createHash("sha256").update(routeHashSecret).digest("hex");
  if (purposeDigests.has(routeHashDigest)) {
    failClosed("EC_KEY_PURPOSE_REUSE_FORBIDDEN", "M4_ROUTE_HASH_KEY_BASE64 reuses signing key material");
  }
  purposeDigests.set(routeHashDigest, "M4_ROUTE_HASH_KEY_BASE64");

  const wrapKid = secretPayload.M4_ROUTE_WRAP_ACTIVE_KID;
  if (typeof wrapKid !== "string" || !SAFE_KID.test(wrapKid)) {
    failClosed("EC_RUNTIME_SECRETS_INVALID", "M4_ROUTE_WRAP_ACTIVE_KID is invalid");
  }
  const wrapSecret = assertCanonicalSecret32(
    secretPayload.M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64,
    "M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64",
  );
  const wrapDigest = createHash("sha256").update(wrapSecret).digest("hex");
  if (purposeDigests.has(wrapDigest)) {
    failClosed("EC_KEY_PURPOSE_REUSE_FORBIDDEN", "M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64 reuses another secret");
  }
  purposeDigests.set(wrapDigest, "M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64");

  const previousWrapEntries = parseKeyList(
    secretPayload.M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON,
    "M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON",
  );
  for (const entry of previousWrapEntries) {
    if (purposeDigests.has(entry.secretHex)) {
      failClosed("EC_KEY_PURPOSE_REUSE_FORBIDDEN", "previous route wrap secret reuses key material");
    }
    purposeDigests.set(entry.secretHex, `route_wrap_previous:${entry.kid}`);
  }

  const domain = String(secretPayload.M4_HOME_SERVER_DOMAIN ?? "").trim();
  if (!SAFE_DOMAIN.test(domain) || domain.startsWith(".") || domain.endsWith(".")) {
    failClosed("EC_RUNTIME_SECRETS_INVALID", "M4_HOME_SERVER_DOMAIN is invalid");
  }

  process.env.M4_ROUTE_HASH_KEY_BASE64 = secretPayload.M4_ROUTE_HASH_KEY_BASE64;
  process.env.M4_ROUTE_WRAP_ACTIVE_KID = wrapKid;
  process.env.M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64 = secretPayload.M4_ROUTE_WRAP_ACTIVE_SECRET_BASE64;
  process.env.M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON = secretPayload.M4_ROUTE_WRAP_PREVIOUS_KEYS_JSON;
  process.env.M4_HOME_SERVER_DOMAIN = domain;
}

process.env.M2_AAA_DATABASE_URL = `postgresql://${encodeURIComponent(pgUser)}:${encodeURIComponent(pgPassword)}@${pgHost}:${pgPort}/${pgDb}`;
process.env.M2_AAA_SIGNING_ACTIVE_KID = signingKid;
process.env.M2_AAA_SIGNING_ACTIVE_SECRET_BASE64 = secretPayload.M2_AAA_SIGNING_ACTIVE_SECRET_BASE64;
process.env.M2_AAA_SIGNING_VERIFY_ONLY_KEYS_JSON = secretPayload.M2_AAA_SIGNING_VERIFY_ONLY_KEYS_JSON;

const resolvedTarget = path.resolve(targetScript);
process.argv = [process.argv[0], resolvedTarget, ...process.argv.slice(3)];

try {
  await import(pathToFileURL(resolvedTarget).href);
} catch (error) {
  failClosed("EC_SERVICE_STARTUP_FAILED", error instanceof Error ? error.message : String(error));
}
}
