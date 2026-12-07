import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const normalizer = require("./unicode-normalizer/pkg/epork_unicode_normalizer.js");
const PINNED_UNICODE_VERSION = "15.1.0";

if (normalizer.unicode_version() !== PINNED_UNICODE_VERSION) {
    throw new Error("pinned Unicode normalizer version mismatch");
}

export function normalizeNfc15_1(input) {
    return normalizer.normalize_nfc_15_1(input);
}

export function pinnedUnicodeVersion() {
    return PINNED_UNICODE_VERSION;
}
