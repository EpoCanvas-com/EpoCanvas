// PREVIEW UX-1（ALPHA-1-UX-1-20261107）U5：建置期產生 PWA 資產——PNG 圖示（內建編碼器，決定性輸出）、manifest 與 service worker。
// service worker 只預先快取本版外殼清單（頁面、app.js／app.css、crypto-worker.js、manifest、圖示），只回應站內頁面導覽與清單內資源；
// /api、/ecas、version.json 等其他請求一律不攔截、不快取（支援 Static Routing API 時更直接繞過 service worker）。
// 新版安裝後不自動接手：等頁面上使用者確認（SKIP_WAITING）再啟用並重新載入。未簽發；無 secure 宣稱。
import { deflateSync } from "node:zlib";

const CRC_TABLE = Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit += 1) value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  return value >>> 0;
});

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) crc = CRC_TABLE[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, crc]);
}

function encodePng(size, rgba) {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header[8] = 8; // bit depth
  header[9] = 6; // RGBA
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y += 1) {
    raw[y * (size * 4 + 1)] = 0; // filter: none
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk("IHDR", header),
    pngChunk("IDAT", deflateSync(raw, { level: 9 })),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function insideRoundedRect(u, v, left, top, right, bottom, radius) {
  if (u < left || u > right || v < top || v > bottom) return false;
  const cx = Math.min(Math.max(u, left + radius), right - radius);
  const cy = Math.min(Math.max(v, top + radius), bottom - radius);
  return (u - cx) ** 2 + (v - cy) ** 2 <= radius ** 2;
}

function insideTriangle(u, v, [ax, ay], [bx, by], [cx, cy]) {
  const sign = (px, py, qx, qy, rx, ry) => (px - rx) * (qy - ry) - (qx - rx) * (py - ry);
  const d1 = sign(u, v, ax, ay, bx, by);
  const d2 = sign(u, v, bx, by, cx, cy);
  const d3 = sign(u, v, cx, cy, ax, ay);
  return !((d1 < 0 || d2 < 0 || d3 < 0) && (d1 > 0 || d2 > 0 || d3 > 0));
}

/** 圖示：品牌綠底、白色對話泡泡。maskable 版滿版底色、圖形縮在安全區內；一般版為圓角方形、角落透明。4×4 超取樣抗鋸齒。 */
export function iconPng(size, { maskable = false } = {}) {
  const background = [0x17, 0x6b, 0x5b];
  const scale = maskable ? 0.72 : 1;
  const map = (value) => 0.5 + (value - 0.5) / scale;
  const pixels = Buffer.alloc(size * size * 4);
  const samples = 4;
  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let bg = 0;
      let fg = 0;
      for (let sy = 0; sy < samples; sy += 1) {
        for (let sx = 0; sx < samples; sx += 1) {
          const u = (x + (sx + 0.5) / samples) / size;
          const v = (y + (sy + 0.5) / samples) / size;
          if (!(maskable || insideRoundedRect(u, v, 0, 0, 1, 1, 0.22))) continue;
          bg += 1;
          const mu = map(u);
          const mv = map(v);
          if (insideRoundedRect(mu, mv, 0.22, 0.24, 0.78, 0.66, 0.13) || insideTriangle(mu, mv, [0.32, 0.6], [0.28, 0.8], [0.5, 0.64])) fg += 1;
        }
      }
      const total = samples * samples;
      const offset = (y * size + x) * 4;
      const foreground = fg / Math.max(bg, 1);
      for (let channel = 0; channel < 3; channel += 1) {
        pixels[offset + channel] = Math.round(background[channel] * (1 - foreground) + 255 * foreground);
      }
      pixels[offset + 3] = Math.round((bg / total) * 255);
    }
  }
  return encodePng(size, pixels);
}

export const SHELL_ASSETS = ["/", "/index.html", "/assets/app.js", "/assets/app.css", "/assets/crypto-worker.js", "/manifest.webmanifest", "/icons/icon-192.png", "/icons/icon-512.png", "/icons/icon-maskable-512.png"];

export function manifestJson() {
  return `${JSON.stringify({
    id: "/",
    name: "Exine",
    short_name: "Exine",
    description: "端到端加密聊天（PREVIEW 預覽版）",
    lang: "zh-Hant",
    dir: "ltr",
    start_url: "/",
    scope: "/",
    display: "standalone",
    background_color: "#f7f8fa",
    theme_color: "#176b5b",
    icons: [
      { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
      { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
      { src: "/icons/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
    ],
  }, null, 2)}\n`;
}

export function serviceWorkerSource(buildId, target = "preview") {
  return `// Exine service worker（PREVIEW UX-1，建置 ${buildId}）：只快取本版外殼；/api、/ecas 與其他請求不攔截、不快取。
const BUILD = ${JSON.stringify(buildId)};
const TARGET = ${JSON.stringify(target)};
const PREFIX = "exine-shell-" + TARGET + "-";
const CACHE = PREFIX + BUILD;
async function changedTarget() {
  return (await caches.keys()).some(name => name.startsWith("exine-shell-") && !name.startsWith(PREFIX));
}
const SHELL = ${JSON.stringify(SHELL_ASSETS)};
const APP_ROUTE = /^\\/(?:|chat|settings(?:\\/.*)?|auth\\/.*)$/;

self.addEventListener("install", (event) => {
  if (typeof event.addRoutes === "function" && typeof URLPattern === "function") {
    try {
      event.addRoutes([
        { condition: { urlPattern: new URLPattern({ pathname: "/api/*" }) }, source: "network" },
        { condition: { urlPattern: new URLPattern({ pathname: "/ecas/*" }) }, source: "network" },
        { condition: { urlPattern: new URLPattern({ pathname: "/version.json" }) }, source: "network" },
      ]);
    } catch (error) {
      // 不支援時由下方 fetch 處理器放行（不呼叫 respondWith）。
    }
  }
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await cache.addAll(SHELL.map(url => new Request(url, { cache: "reload" })));
    if (await changedTarget()) await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const switchTarget = await changedTarget();
    for (const key of await caches.keys()) if (key.startsWith("exine-shell-") && key !== CACHE) await caches.delete(key);
    await self.clients.claim();
    if (switchTarget) {
      for (const client of await self.clients.matchAll({ type: "window" })) client.postMessage({ type: "TARGET_CHANGED" });
    }
  })());
});

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (request.mode === "navigate" && APP_ROUTE.test(url.pathname)) {
    event.respondWith(caches.open(CACHE).then((cache) => cache.match("/index.html")).then((cached) => cached || fetch(request)));
    return;
  }
  if (SHELL.includes(url.pathname)) {
    event.respondWith(caches.open(CACHE).then((cache) => cache.match(url.pathname)).then((cached) => cached || fetch(request)));
  }
});
`;
}
