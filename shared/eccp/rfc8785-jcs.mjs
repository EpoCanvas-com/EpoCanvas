// PREVIEW B-04c：RFC 8785 JSON Canonicalization Scheme（JCS）。可重用；凡進入簽章 preimage 的 JSON 一律經此模組。
// 規則：輸入須為 I-JSON（RFC 7493）——拒絕孤立代理字元、非有限數字、undefined／BigInt／函式／Symbol 與非純物件；
// 物件鍵依 UTF-16 code unit 排序；字串與數字採 ECMAScript JSON.stringify／Number 序列化（RFC 8785 §3.2.2）。
// 注意：sovereign-room-http.mjs、sovereign-fanout.mjs、sovereign-invite.mjs 內的本地 canonicalize 只排序鍵、
// 僅供本地雜湊，不得用於簽章。

const LONE_SURROGATE = /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/u;

function serializeString(value) {
    if (LONE_SURROGATE.test(value)) {
        throw new TypeError("RFC 8785: lone surrogate is not valid I-JSON");
    }
    return JSON.stringify(value);
}

function isPlainObject(value) {
    if (value === null || typeof value !== "object" || Array.isArray(value)) {
        return false;
    }
    const prototype = Object.getPrototypeOf(value);
    return prototype === Object.prototype || prototype === null;
}

function serialize(value) {
    if (value === null) {
        return "null";
    }
    switch (typeof value) {
        case "boolean":
            return value ? "true" : "false";
        case "number":
            if (!Number.isFinite(value)) {
                throw new TypeError("RFC 8785: non-finite number is not valid JSON");
            }
            return JSON.stringify(value);
        case "string":
            return serializeString(value);
        case "object":
            break;
        default:
            throw new TypeError(`RFC 8785: unsupported value type ${typeof value}`);
    }
    if (Array.isArray(value)) {
        const parts = [];
        for (let index = 0; index < value.length; index += 1) {
            parts.push(serialize(value[index]));
        }
        return `[${parts.join(",")}]`;
    }
    if (!isPlainObject(value)) {
        throw new TypeError("RFC 8785: only plain objects are canonicalizable");
    }
    // Array.prototype.sort 預設以 UTF-16 code unit 比較字串，正是 RFC 8785 §3.2.3 要求的順序。
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${serializeString(key)}:${serialize(value[key])}`).join(",")}}`;
}

/** 回傳 RFC 8785 規範化字串。 */
export function canonicalizeJcs(value) {
    return serialize(value);
}

/** 回傳 RFC 8785 規範化後的 UTF-8 位元組。 */
export function canonicalizeJcsBytes(value) {
    return Buffer.from(serialize(value), "utf8");
}
