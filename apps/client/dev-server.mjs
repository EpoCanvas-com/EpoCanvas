import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
// PREVIEW HARDEN-1 H4：BFF 轉送 Sovereign Room 寫入時的 Idempotency-Key 一律由共用產生器產生 UUIDv7（§23.4.2 L17157）。
import { newUuidV7 } from "../../services/rooms/src/eccp-identifiers.mjs";
import { validateRoomCreateIntent } from "./room-create-intent.mjs";

const root = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(root, "dist");
// PREVIEW OPS-1A：正式瀏覽器入口的所有回應共用嚴格同源政策，包含 Worker、PWA、JSON、錯誤與 SSE。
const SECURITY_HEADERS = Object.freeze({
  "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; worker-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self'",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-resource-policy": "same-origin",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
});
// PREVIEW TOPOLOGY-1：上游必須明確配置為受支持的 mvp-2（/ecas/*）與 mvp-4（房間／邀請／accept／fan-out）；
// 缺值或非 http(s) URL 即在 build 與監聽之前以 exit 1 終止，不再默默改連 127.0.0.1 的任意服務。
function requiredUpstream(name) {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`${name} is required (supported topology: docs/roadmap/SUPPORTED-TOPOLOGY-20261102.md)`);
  }
  let parsed;
  try { parsed = new URL(value); } catch { parsed = null; }
  if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) {
    throw new Error(`${name} must be an http(s) URL`);
  }
  return value.replace(/\/+$/u, "");
}


// PREVIEW HS-1：房間、握手與 route 均由帶 bearer 的伺服端請求取得；BFF 不保留跨請求狀態。

function writeJson(response, status, body) {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(body));
}

async function readJson(request) {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  return chunks.length === 0 ? {} : JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function authHeaders(request) {
  return request.headers.authorization ? { authorization: request.headers.authorization } : {};
}

function idempotencyKey() { return newUuidV7(); }
function randomB64Url(bytes) { return randomBytes(bytes).toString("base64url"); }
function canonicalBase64Url(value) {
  return Buffer.from(String(value).replaceAll("-", "+").replaceAll("_", "/"), "base64").toString("base64url");
}

async function jsonRequest(base, requestPath, { method = "GET", headers = {}, body } = {}) {
  const response = await fetch(`${base}${requestPath}`, {
    method,
    headers: { ...headers, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const payload = await response.json().catch(() => ({}));
  return { response, payload };
}

async function proxy(request, response, base) {
  // PREVIEW LIFECYCLE-1：下游離線必須釋放上游 SSE，避免無接收端的連線繼續取得 lease。
  const controller = new AbortController();
  const abort = () => controller.abort();
  response.once("close", abort);
  try {
    const upstream = await fetch(new URL(request.url, base), {
      method: request.method,
      headers: request.headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request,
      duplex: "half",
      signal: controller.signal,
    });
    response.writeHead(upstream.status, { ...Object.fromEntries(upstream.headers), ...SECURITY_HEADERS });
    // PREVIEW UX-1：立即送出回應標頭。SSE 續傳（since＝最新游標、無新事件）時上游只送標頭、要到下一次心跳（15 秒）才有本文，
    // 若等第一個本文片段才送標頭，客戶端在這段時間看不到連線已恢復。
    response.flushHeaders();
    if (upstream.body) for await (const chunk of upstream.body) response.write(chunk);
    response.end();
  } catch (error) {
    if (!controller.signal.aborted) throw error;
  } finally {
    response.off("close", abort);
    controller.abort();
  }
}

async function listRooms(request, roomBase) {
  return jsonRequest(roomBase, "/linear-silo/v1/rooms", { headers: authHeaders(request) });
}

async function handleApi(request, response, url, roomBase, ecasBase) {
  if (url.pathname === "/api/rooms" && request.method === "GET") {
    const listed = await listRooms(request, roomBase);
    writeJson(response, listed.response.status, listed.payload);
    return;
  }
  if (url.pathname === "/api/room" && request.method === "GET") {
    const listed = await listRooms(request, roomBase);
    const active = listed.response.ok && Array.isArray(listed.payload.rooms) && listed.payload.rooms[0];
    const tasks = await jsonRequest(roomBase, "/linear-silo/v1/rooms/handshakes", { headers: authHeaders(request) });
    if (!tasks.response.ok) { writeJson(response, tasks.response.status, tasks.payload); return; }
    const pending = tasks.payload.pending;
    const first = pending[0] ?? null;
    writeJson(response, 200, {
      created: Boolean(active || first),
      active: Boolean(active),
      roomId: active?.opaque_room_ref ?? first?.opaque_room_ref ?? null,
      room_reference: active?.room_reference ?? first?.room_reference ?? null,
      pending,
    });
    return;
  }
  if (url.pathname === "/api/room/create" && request.method === "POST") {
    const body = await readJson(request);
    const intent = validateRoomCreateIntent(body);
    if (!intent.accepted) { writeJson(response, 400, { errcode: intent.errcode }); return; }
    // PREVIEW 2-A：傳遞帶外核對條件，由建房交易在寫入前核驗。
    const created = await jsonRequest(roomBase, "/linear-silo/v1/rooms", {
      method: "POST",
      headers: { ...authHeaders(request), "idempotency-key": idempotencyKey() },
      body: {
        creator_account_id: String(body.account_id),
        creator_device_id: String(body.device_id),
        counterpart_account_id: String(body.counterpart_account_id),
        counterpart_device_id: body.counterpart_device_id,
        counterpart_identity_key: body.counterpart_identity_key,
        created_at_ms: Date.now(),
        request_nonce: randomB64Url(32),
      },
    });
    if (!created.response.ok) { writeJson(response, created.response.status, created.payload); return; }
    // PREVIEW HS-1：介面收到邀請後先寄存 initial，再顯示可轉交的字串。
    const invite = await jsonRequest(roomBase, `/linear-silo/v1/rooms/${encodeURIComponent(created.payload.room_reference)}/invites`, {
      method: "POST",
      headers: authHeaders(request),
      body: { invitee_account_id: String(body.counterpart_account_id) },
    });
    if (invite.response.status !== 201) { writeJson(response, invite.response.status, { errcode: invite.payload.errcode }); return; }
    // PREVIEW N-01b：邀請字串（不透明 si1 token）只回給建房者瀏覽器顯示，由使用者自行轉交；BFF 不保存、不寫日誌。
    writeJson(response, created.response.status, {
      created: true, active: false, roomId: created.payload.opaque_room_ref, room_reference: created.payload.room_reference,
      opaque_room_ref: created.payload.opaque_room_ref, invite_token: invite.payload.invite_token,
      prekey_binding: intent.prekeyBinding,
    });
    return;
  }
  if (url.pathname === "/api/room/accept/prepare" && request.method === "POST") {
    // PREVIEW HS-1：兌換與寄存續取都由伺服端核驗 bearer；本層不信任本文設備識別。
    const body = await readJson(request);
    let roomReference = body.room_reference;
    if (typeof body.invite_token === "string" && body.invite_token.length > 0) {
      const redeemed = await jsonRequest(roomBase, "/linear-silo/v1/invites/redeem", {
        method: "POST",
        headers: { ...authHeaders(request), "idempotency-key": idempotencyKey() },
        body: { invite_token: body.invite_token },
      });
      if (redeemed.response.status !== 200) { writeJson(response, redeemed.response.status, { errcode: redeemed.payload.errcode }); return; }
      roomReference = redeemed.payload.room_reference;
    }
    const saved = await jsonRequest(roomBase, `/linear-silo/v1/rooms/${encodeURIComponent(roomReference ?? "")}/handshake`, { headers: authHeaders(request) });
    if (!saved.response.ok) { writeJson(response, saved.response.status, saved.payload); return; }
    if (!saved.payload.invite_redemption_jti) { writeJson(response, 403, { errcode: "EC_SOVEREIGN_ACCEPTANCE_INVALID" }); return; }
    writeJson(response, 200, saved.payload);
    return;
  }
  if (url.pathname === "/api/room/handshake" && request.method === "POST") {
    const body = await readJson(request);
    const saved = await jsonRequest(roomBase, `/linear-silo/v1/rooms/${encodeURIComponent(body.room_reference ?? "")}/handshake`, { method: "POST", headers: authHeaders(request), body });
    writeJson(response, saved.response.status, saved.payload);
    return;
  }
  if (url.pathname === "/api/room/accept" && request.method === "POST") {
    const body = await readJson(request);
    const roomReference = body.room_reference;
    if (typeof roomReference !== "string") { writeJson(response, 404, { errcode: "EC_ROOM_NOT_FOUND" }); return; }
    // PREVIEW B-04c：BFF 不產生任何簽章、jti 或雜湊；只原樣轉送瀏覽器 Worker（sign-sovereign-accept）簽好的八欄＋簽章。
    // 缺件即在本地拒絕（fail closed），由伺服器以指定設備 Device Identity 公鑰驗簽（§23.4.4 :17545-17552）。
    const signed = body.signed_accept;
    const fields = ["counterpart_account_id", "counterpart_device_id", "prekey_bundle_id", "x3dh_initial_message_hash", "accepted_at_ms", "jti", "invite_redemption_jti", "device_signature"];
    if (signed === null || typeof signed !== "object" || Array.isArray(signed)
      || Object.keys(signed).length !== fields.length || !fields.every((field) => Object.hasOwn(signed, field))
      || signed.counterpart_account_id !== body.account_id || signed.counterpart_device_id !== body.device_id) {
      writeJson(response, 400, { errcode: "EC_INVALID_REQUEST" });
      return;
    }
    const accepted = await jsonRequest(roomBase, `/linear-silo/v1/rooms/${encodeURIComponent(roomReference)}/accept`, {
      method: "POST",
      headers: { ...authHeaders(request), "idempotency-key": idempotencyKey() },
      body: signed,
    });
    if (!accepted.response.ok) { writeJson(response, accepted.response.status, accepted.payload); return; }
    writeJson(response, accepted.response.status, { created: true, active: true, roomId: accepted.payload.opaque_room_ref, room_reference: accepted.payload.room_reference });
    return;
  }
  if (url.pathname === "/api/bootstrap" && request.method === "GET") {
    const user = url.searchParams.get("user") ?? "";
    const accountId = url.searchParams.get("account_id") ?? user;
    const deviceId = url.searchParams.get("device_id") ?? "";
    const requested = url.searchParams.get("room_reference");
    const listed = await listRooms(request, roomBase);
    // PREVIEW AUTHZ-1：上游拒絕（logout_all、閒置、撤銷等 401／403）原樣回傳，不吞成 200 空房間，介面才能明確回到登入。
    if (!listed.response.ok) { writeJson(response, listed.response.status, listed.payload); return; }
    const room = listed.payload.rooms.find((entry) => !requested || entry.room_reference === requested);
    const handshake = room ? await jsonRequest(roomBase, `/linear-silo/v1/rooms/${encodeURIComponent(room.room_reference)}/handshake`, { headers: authHeaders(request) }) : null;
    const counterpart = room?.counterpart_account_id;
    writeJson(response, 200, {
      roomLabel: counterpart ? `${accountId} ↔ ${counterpart}` : "Sovereign Room",
      accountId,
      deviceId,
      counterpartAccountId: counterpart ?? "",
      counterpartDeviceId: room?.counterpart_device_id ?? "",
      roomId: room?.opaque_room_ref ?? null,
      roomReference: room?.room_reference ?? null,
      initiatorAccountId: handshake?.response.ok ? handshake.payload.creator_account_id ?? null : null,
    });
    return;
  }
  if (url.pathname === "/api/worker/register" && request.method === "POST") {
    const body = await readJson(request);
    const bundle = body.bundle ?? {};
    const upload = await jsonRequest(ecasBase, "/ecas/v1/prekeys/upload", {
      method: "POST",
      headers: authHeaders(request),
      body: {
        descriptor_version: 1,
        device_id: String(bundle.deviceId ?? body.device_id),
        identity_key: canonicalBase64Url(bundle.identityPublicBase64),
        spk_public: canonicalBase64Url(bundle.spkPublicBase64),
        spk_signature: canonicalBase64Url(bundle.spkSignatureBase64),
        spk_id: bundle.spkId,
        not_before_ms: String(bundle.notBeforeMs),
        not_after_ms: String(bundle.notAfterMs),
        opk_batch: (bundle.opkBatch ?? []).map((opk) => ({ opk_id: opk.opkId, opk_public: canonicalBase64Url(opk.opkPublicBase64) })),
      },
    });
    if (!upload.response.ok) { writeJson(response, upload.response.status, upload.payload); return; }
    writeJson(response, 200, { registered: true, workerBoundary: "opaque" });
    return;
  }
  if (url.pathname === "/api/room/route" && request.method === "POST") {
    // PREVIEW HS-1：帶 bearer 恢復既有路由；尚未有路由的設備才申請新路由。
    const body = await readJson(request);
    const roomReference = String(body.room_reference ?? "");
    let issued = await jsonRequest(roomBase, `/linear-silo/v1/rooms/${encodeURIComponent(roomReference)}/route/recover`, { method: "POST", headers: authHeaders(request) });
    if (!issued.response.ok && issued.payload.errcode === "EC_SOVEREIGN_MEMBER_FORBIDDEN") {
      issued = await jsonRequest(roomBase, `/linear-silo/v1/rooms/${encodeURIComponent(roomReference)}/route`, {
        method: "POST",
        headers: { ...authHeaders(request), "idempotency-key": idempotencyKey() },
      });
    }
    writeJson(response, issued.response.status, issued.payload);
    return;
  }
  // 單設備時期的 /api/worker/claim、/api/worker/handshake、/api/send、/api/inbox、/api/stream 已移除（PREVIEW B-03b-2）：
  // 送訊與收訊只經 MultiDeviceMessenger → /api/linear-silo/*（下方原樣轉送）與 /ecas/*。
  request.url = request.url.replace(/^\/api/u, "");
  await proxy(request, response, roomBase);
}

// PREVIEW UX-1：站內頁面（history fallback）與靜態檔的內容類型（含 version.json、PWA manifest 與圖示）。
const APP_ROUTES = new Set(["/", "/chat", "/settings"]);
const CONTENT_TYPES = { ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".webmanifest": "application/manifest+json", ".png": "image/png", ".svg": "image/svg+xml", ".html": "text/html" };

function sanitizeStaticPathname(rawUrl, parsedPathname) {
  const rawPath = String(rawUrl ?? "/").split("?")[0];
  if (!rawPath.startsWith("/") || rawPath.startsWith("//")
    || /[\u0000\\]|%(?:00|2e|2f|5c)/iu.test(rawPath)) {
    return null;
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  if (decoded !== parsedPathname || /[\u0000\\]/u.test(decoded)) {
    return null;
  }
  const segments = decoded.split("/").slice(1);
  if (segments.some((segment) => segment === "." || segment === ".." || segment.startsWith("."))) {
    return null;
  }
  if (APP_ROUTES.has(decoded) || decoded.startsWith("/auth/") || decoded.startsWith("/settings/")) {
    return "/index.html";
  }
  return decoded;
}

async function checkAssetsStillPresent(assetDirectory, releaseState) {
  if (releaseState !== null) {
    if (!releaseState.verified || typeof releaseState.realRoot !== "string") return false;
    try {
      const [indexStat, versionStat] = await Promise.all([
        lstat(path.join(releaseState.realRoot, "index.html")),
        lstat(path.join(releaseState.realRoot, "version.json")),
      ]);
      return indexStat.isFile() && !indexStat.isSymbolicLink()
        && versionStat.isFile() && !versionStat.isSymbolicLink();
    } catch {
      return false;
    }
  }
  if (!assetDirectory) return true;
  try {
    const indexStat = await lstat(path.join(assetDirectory, "index.html"));
    return indexStat.isFile() && !indexStat.isSymbolicLink();
  } catch {
    return false;
  }
}

async function probeUpstreamReady(baseUrl, timeoutMs) {
  try {
    const response = await fetch(`${baseUrl}/health`, {
      method: "GET",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (response.status !== 200) return false;
    const payload = await response.json().catch(() => null);
    return payload !== null && typeof payload === "object" && payload.database_ready === true;
  } catch {
    return false;
  }
}

export function createBff({
  assetDirectory = null,
  releaseState = null,
  healthTimeoutMs = Number(process.env.EXINE_HEALTH_TIMEOUT_MS ?? 2000),
} = {}) {
  const ecasBase = requiredUpstream("EXINE_ECAS_BASE_URL");
  const roomBase = requiredUpstream("EXINE_ROOM_BASE_URL");
  const boundedTimeoutMs = Number.isFinite(healthTimeoutMs) && healthTimeoutMs > 0 ? Math.floor(healthTimeoutMs) : 2000;

  return createServer(async (request, response) => {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) response.setHeader(name, value);
    try {
      const rawUrl = request.url ?? "/";
      const url = new URL(rawUrl, "http://127.0.0.1");
      if (url.pathname === "/health" && request.method === "GET") {
        const [assetsReady, authorityReady, roomReady] = await Promise.all([
          checkAssetsStillPresent(assetDirectory, releaseState),
          probeUpstreamReady(ecasBase, boundedTimeoutMs),
          probeUpstreamReady(roomBase, boundedTimeoutMs),
        ]);
        const ready = assetsReady && authorityReady && roomReady;
        response.setHeader("cache-control", "no-store");
        writeJson(response, ready ? 200 : 503, {
          service: "exine-bff",
          ready,
          assets_ready: assetsReady,
          authority_ready: authorityReady,
          room_ready: roomReady,
          ...(releaseState ? { mode: "release", target: releaseState.target, build: releaseState.build } : { mode: "bff" }),
        });
        return;
      }
      if (url.pathname.startsWith("/ecas/")) { await proxy(request, response, ecasBase); return; }
      if (url.pathname.startsWith("/api/")) { await handleApi(request, response, url, roomBase, ecasBase); return; }
      if (!assetDirectory || (request.method !== "GET" && request.method !== "HEAD")) {
        writeJson(response, 404, { error: "not found" });
        return;
      }
      const relative = sanitizeStaticPathname(rawUrl, url.pathname);
      if (!relative) {
        writeJson(response, 400, { error: "invalid path" });
        return;
      }
      const realRoot = releaseState?.realRoot ?? await realpath(assetDirectory);
      const candidate = path.resolve(realRoot, `.${relative}`);
      const relativeFromRoot = path.relative(realRoot, candidate);
      if (relativeFromRoot === "" || relativeFromRoot.startsWith("..") || path.isAbsolute(relativeFromRoot)) {
        writeJson(response, 404, { error: "not found" });
        return;
      }
      const posixRelative = relativeFromRoot.split(path.sep).join("/");
      if (releaseState?.allowedFiles && !releaseState.allowedFiles.has(posixRelative)) {
        writeJson(response, 404, { error: "not found" });
        return;
      }
      const candidateStat = await lstat(candidate);
      if (!candidateStat.isFile() || candidateStat.isSymbolicLink()) {
        writeJson(response, 404, { error: "not found" });
        return;
      }
      const realCandidate = await realpath(candidate);
      if (path.relative(realRoot, realCandidate) !== relativeFromRoot) {
        writeJson(response, 404, { error: "not found" });
        return;
      }
      const body = request.method === "HEAD" ? null : await readFile(realCandidate);
      const type = CONTENT_TYPES[path.extname(realCandidate)] ?? "application/octet-stream";
      const textual = type.startsWith("text/") || type.endsWith("json") || type === "image/svg+xml";
      // 版本檔、頁面與 service worker 腳本每次重新驗證，避免更新偵測讀到舊值。
      const caching = relative === "/index.html" || relative === "/version.json" || relative === "/sw.js" ? { "cache-control": "no-cache" } : {};
      response.writeHead(200, { "content-type": textual ? `${type}; charset=utf-8` : type, ...caching });
      response.end(body ?? undefined);
    } catch {
      if (!response.headersSent) writeJson(response, 404, { error: "not found" });
      else response.destroy();
    }
  });
}

export function listenBff(server, { readyBanner = "EXINE_DEV_SERVER_READY" } = {}) {
  const port = Number(process.env.EXINE_PORT ?? 4173);
  return server.listen(port, process.env.EXINE_HOST ?? "127.0.0.1", () => {
    process.stdout.write(`${readyBanner} http://127.0.0.1:${server.address().port}\n`);
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const server = createBff({ assetDirectory: dist });
  const { buildApp, buildTarget } = await import("./build.mjs");
  await buildApp({ target: buildTarget(process.argv.slice(2), process.env.EXINE_BUILD_TARGET) });
  listenBff(server);
  const shutdown = () => server.close(() => process.exit(0));
  process.once("SIGINT", shutdown); process.once("SIGTERM", shutdown);
}
