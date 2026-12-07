// FP-1 預建置發行執行入口：啟動前完成資產完整性與 SHA-256 清單核驗，不依賴 esbuild 或執行期編譯。
import { createHash } from "node:crypto";
import { lstat, readFile, readdir, realpath, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { createBff, listenBff } from "./dev-server.mjs";

const root = path.dirname(fileURLToPath(import.meta.url));
const defaultDist = path.join(root, "dist");
const defaultManifestPath = path.join(root, "release-manifest.json");
const MANIFEST_SCHEMA = "exine-release-manifest/v1";

const REQUIRED_RELEASE_ASSETS = Object.freeze([
  "index.html",
  "version.json",
  "manifest.webmanifest",
  "sw.js",
  "assets/app.js",
  "assets/app.css",
  "assets/crypto-worker.js",
  "icons/icon-192.png",
  "icons/icon-512.png",
  "icons/icon-maskable-512.png",
]);

function parseTarget(rawTarget) {
  if (rawTarget !== "preview" && rawTarget !== "full") {
    throw new Error("EXINE_BUILD_TARGET must be preview or full");
  }
  return rawTarget;
}

function sha256Hex(buffer) {
  return createHash("sha256").update(buffer).digest("hex");
}

async function scanStrictAssetTree(baseDir, currentDir = baseDir) {
  const entries = await readdir(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  const files = new Map();

  for (const entry of entries) {
    if (entry.name.startsWith(".")) {
      throw new Error(`hidden asset entry forbidden: ${entry.name}`);
    }
    const fullPath = path.join(currentDir, entry.name);
    const stat = await lstat(fullPath);
    if (stat.isSymbolicLink()) {
      throw new Error(`symbolic link forbidden in release assets: ${entry.name}`);
    }
    if (stat.isDirectory()) {
      const nested = await scanStrictAssetTree(baseDir, fullPath);
      if (nested.size === 0) {
        throw new Error(`empty directory forbidden in release assets: ${entry.name}`);
      }
      for (const [rel, meta] of nested.entries()) {
        files.set(rel, meta);
      }
      continue;
    }
    if (!stat.isFile()) {
      throw new Error(`non-regular file forbidden in release assets: ${entry.name}`);
    }
    if (stat.size <= 0) {
      throw new Error(`empty release asset forbidden: ${entry.name}`);
    }
    const realFile = await realpath(fullPath);
    const rel = path.relative(baseDir, realFile);
    if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`release asset escapes root: ${entry.name}`);
    }
    const posixRel = rel.split(path.sep).join("/");
    const bytes = await readFile(realFile);
    files.set(posixRel, {
      bytes: bytes.length,
      sha256: sha256Hex(bytes),
      content: posixRel === "version.json" || posixRel === "sw.js" || posixRel === "assets/app.js"
        ? bytes.toString("utf8")
        : null,
    });
  }
  return files;
}

function validateCoreMetadata(scannedFiles, expectedTarget) {
  for (const requiredAsset of REQUIRED_RELEASE_ASSETS) {
    if (!scannedFiles.has(requiredAsset)) {
      throw new Error(`missing required release asset: ${requiredAsset}`);
    }
  }
  let versionInfo;
  try {
    versionInfo = JSON.parse(scannedFiles.get("version.json").content ?? "");
  } catch {
    throw new Error("version.json is not valid JSON");
  }
  if (!versionInfo || typeof versionInfo !== "object" || Array.isArray(versionInfo)) {
    throw new Error("version.json must be an object");
  }
  if (versionInfo.target !== expectedTarget) {
    throw new Error(`version.json target mismatch: expected ${expectedTarget}, got ${String(versionInfo.target)}`);
  }
  if (typeof versionInfo.version !== "string" || versionInfo.version.length === 0) {
    throw new Error("version.json version is missing");
  }
  if (typeof versionInfo.build !== "string" || !/^[0-9a-f]{12}$/u.test(versionInfo.build)) {
    throw new Error("version.json build identifier is invalid");
  }
  const appJs = scannedFiles.get("assets/app.js").content ?? "";
  const swJs = scannedFiles.get("sw.js").content ?? "";
  if (!appJs.includes(versionInfo.build)) {
    throw new Error("assets/app.js build identifier mismatch");
  }
  if (!swJs.includes(versionInfo.build)) {
    throw new Error("sw.js build identifier mismatch");
  }
  return versionInfo;
}

export async function generateReleaseManifest({
  assetDirectory = defaultDist,
  manifestPath = defaultManifestPath,
  target = "preview",
} = {}) {
  const checkedTarget = parseTarget(target);
  const rootStat = await lstat(assetDirectory);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new Error("assetDirectory must be a real directory");
  }
  const realRoot = await realpath(assetDirectory);
  const scanned = await scanStrictAssetTree(realRoot);
  const versionInfo = validateCoreMetadata(scanned, checkedTarget);

  const filesObject = {};
  for (const relPath of [...scanned.keys()].sort()) {
    const meta = scanned.get(relPath);
    filesObject[relPath] = {
      bytes: meta.bytes,
      sha256: meta.sha256,
    };
  }
  const manifest = {
    schema: MANIFEST_SCHEMA,
    target: checkedTarget,
    version: versionInfo.version,
    build: versionInfo.build,
    files: filesObject,
  };
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  return manifest;
}

export async function verifyReleaseAssets({
  assetDirectory = process.env.EXINE_DIST_DIR ?? defaultDist,
  manifestPath = process.env.EXINE_RELEASE_MANIFEST_PATH ?? defaultManifestPath,
  expectedTarget = process.env.EXINE_BUILD_TARGET === undefined ? "preview" : process.env.EXINE_BUILD_TARGET,
} = {}) {
  const checkedTarget = parseTarget(expectedTarget);
  const rootStat = await lstat(assetDirectory);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new Error("release asset root must be a non-symlink directory");
  }
  const manifestStat = await lstat(manifestPath);
  if (!manifestStat.isFile() || manifestStat.isSymbolicLink()) {
    throw new Error("release manifest must be a regular non-symlink file");
  }

  let manifest;
  try {
    manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  } catch {
    throw new Error("release manifest JSON is malformed");
  }
  if (!manifest || typeof manifest !== "object" || manifest.schema !== MANIFEST_SCHEMA) {
    throw new Error("release manifest schema is invalid");
  }
  if (manifest.target !== checkedTarget) {
    throw new Error(`release manifest target mismatch: expected ${checkedTarget}, got ${String(manifest.target)}`);
  }
  if (!manifest.files || typeof manifest.files !== "object" || Array.isArray(manifest.files)) {
    throw new Error("release manifest files map is invalid");
  }

  const realRoot = await realpath(assetDirectory);
  const scanned = await scanStrictAssetTree(realRoot);
  const versionInfo = validateCoreMetadata(scanned, checkedTarget);
  if (versionInfo.build !== manifest.build || versionInfo.version !== manifest.version) {
    throw new Error("release manifest version/build does not match version.json");
  }

  const manifestKeys = Object.keys(manifest.files).sort();
  const scannedKeys = [...scanned.keys()].sort();
  if (JSON.stringify(manifestKeys) !== JSON.stringify(scannedKeys)) {
    throw new Error("release asset file set diverges from manifest (missing or unauthorized file)");
  }

  for (const relPath of manifestKeys) {
    const expected = manifest.files[relPath];
    const actual = scanned.get(relPath);
    if (!expected || typeof expected !== "object"
      || expected.bytes !== actual.bytes
      || expected.sha256 !== actual.sha256) {
      throw new Error(`release asset integrity mismatch: ${relPath}`);
    }
  }

  return Object.freeze({
    verified: true,
    realRoot,
    target: checkedTarget,
    version: versionInfo.version,
    build: versionInfo.build,
    workerSha256: scanned.get("assets/crypto-worker.js").sha256,
    allowedFiles: new Set(manifestKeys),
  });
}

function parseCliOption(args, prefix) {
  const matched = args.find((arg) => arg.startsWith(prefix));
  return matched ? matched.slice(prefix.length) : undefined;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const args = process.argv.slice(2);
  try {
    if (args.includes("--write-manifest")) {
      const target = parseTarget(parseCliOption(args, "--target=") ?? process.env.EXINE_BUILD_TARGET ?? "preview");
      const assetDirectory = parseCliOption(args, "--dist=") ?? process.env.EXINE_DIST_DIR ?? defaultDist;
      const manifestPath = parseCliOption(args, "--manifest=") ?? process.env.EXINE_RELEASE_MANIFEST_PATH ?? defaultManifestPath;
      const manifest = await generateReleaseManifest({ assetDirectory, manifestPath, target });
      process.stdout.write(`${JSON.stringify({ manifest_written: true, target: manifest.target, build: manifest.build, file_count: Object.keys(manifest.files).length })}\n`);
    } else if (args.includes("--verify-only")) {
      const targetOverride = parseCliOption(args, "--target=");
      const verified = await verifyReleaseAssets(targetOverride === undefined ? {} : { expectedTarget: targetOverride });
      process.stdout.write(`${JSON.stringify({ verified: true, target: verified.target, version: verified.version, build: verified.build, workerSha256: verified.workerSha256, file_count: verified.allowedFiles.size })}\n`);
    } else {
      const verified = await verifyReleaseAssets();
      const server = createBff({
        assetDirectory: verified.realRoot,
        releaseState: verified,
      });
      listenBff(server, { readyBanner: "EXINE_RELEASE_SERVER_READY" });
      const shutdown = () => server.close(() => process.exit(0));
      process.once("SIGINT", shutdown);
      process.once("SIGTERM", shutdown);
    }
  } catch (error) {
    process.stderr.write(`exine-release: ${error instanceof Error ? error.message : "startup failed"}\n`);
    process.exit(1);
  }
}
