import { createHash } from "node:crypto";
import { cp, mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";
import { iconPng, manifestJson, serviceWorkerSource } from "./pwa-assets.mjs";

const projectRoot = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(projectRoot, "dist");

// PREVIEW UX-1（ALPHA-1-UX-1-20261107）：版本與建置識別碼。建置識別碼由原始碼、index.html、本檔與 lockfile 的內容雜湊產生
// （同一份原始碼重建結果相同）；只注入 app.js，不注入 crypto-worker.js（黃金向量的 bundle md5 不受影響）。
export const APP_VERSION = "0.1.0-preview";

async function listFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(entries.map((entry) => {
    const full = path.join(directory, entry.name);
    return entry.isDirectory() ? listFiles(full) : [full];
  }));
  return nested.flat();
}

function checkedTarget(target) {
  if (target !== "preview" && target !== "full") throw new Error("target must be preview or full");
  return target;
}

export function buildTarget(args = [], fallback = "preview") {
  if (args.length === 0) return checkedTarget(fallback);
  if (args.length !== 1 || !args[0].startsWith("--target=")) throw new Error("expected --target=preview or --target=full");
  return checkedTarget(args[0].slice("--target=".length));
}

export async function computeBuildId(salt = "", target = "preview") {
  const files = [
    ...(await listFiles(path.join(projectRoot, "src"))),
    path.join(projectRoot, "index.html"),
    path.join(projectRoot, "build.mjs"),
    path.join(projectRoot, "pwa-assets.mjs"),
    path.resolve(projectRoot, "../../package-lock.json"),
  ].sort();
  const hash = createHash("sha256");
  for (const file of files) {
    hash.update(path.relative(projectRoot, file));
    hash.update("\0");
    hash.update(await readFile(file));
    hash.update("\0");
  }
  hash.update(APP_VERSION);
  hash.update("\0" + checkedTarget(target) + "\0");
  hash.update(salt);
  return hash.digest("hex").slice(0, 12);
}

export async function buildApp(options = {}) {
  const target = checkedTarget(options.target === undefined ? "preview" : options.target);
  const buildId = await computeBuildId(options.salt ?? "", target);
  await rm(dist, { recursive: true, force: true });
  await mkdir(path.join(dist, "assets"), { recursive: true });
  const app = await build({
    absWorkingDir: projectRoot,
    entryPoints: [path.join(projectRoot, "src/main.tsx")],
    metafile: true,
    bundle: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    outfile: path.join(dist, "assets/app.js"),
    sourcemap: false,
    jsx: "automatic",
    minifySyntax: true,
    define: { __EXINE_APP_VERSION__: JSON.stringify(APP_VERSION), __EXINE_BUILD_ID__: JSON.stringify(buildId),
      __EXINE_FULL__: String(target === "full") },
  });
  await build({
    absWorkingDir: projectRoot,
    entryPoints: [path.join(projectRoot, "src/crypto-worker.ts")],
    bundle: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    outfile: path.join(dist, "assets/crypto-worker.js"),
    sourcemap: false,
  });
  await cp(path.join(projectRoot, "index.html"), path.join(dist, "index.html"));
  await writeFile(path.join(dist, "version.json"), `${JSON.stringify({ version: APP_VERSION, build: buildId, target })}\n`);
  // PREVIEW UX-1（U5）：PWA 資產——manifest、圖示（建置時以內建 PNG 編碼器產生，決定性）、service worker（帶建置識別碼）。
  await mkdir(path.join(dist, "icons"), { recursive: true });
  await writeFile(path.join(dist, "manifest.webmanifest"), manifestJson());
  await writeFile(path.join(dist, "icons/icon-192.png"), iconPng(192));
  await writeFile(path.join(dist, "icons/icon-512.png"), iconPng(512));
  await writeFile(path.join(dist, "icons/icon-maskable-512.png"), iconPng(512, { maskable: true }));
  await writeFile(path.join(dist, "sw.js"), serviceWorkerSource(buildId, target));
  return { version: APP_VERSION, buildId, target, metafile: app.metafile };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await buildApp({ target: buildTarget(process.argv.slice(2)) });
