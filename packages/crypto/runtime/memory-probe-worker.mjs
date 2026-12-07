import { parentPort, workerData } from "node:worker_threads";

if (parentPort === null) {
    throw new Error("memory probe requires a parent message port");
}

try {
    if (workerData.forceFailure === true) {
        throw new Error("forced probe failure");
    }
    const bytes = Number(workerData.candidateBytes);
    if (!Number.isSafeInteger(bytes) || bytes < 1024 * 1024) {
        throw new Error("invalid probe candidate");
    }
    const buffer = new ArrayBuffer(bytes);
    const view = new Uint8Array(buffer);
    const pageBytes = 4096;
    for (let offset = 0; offset < view.length; offset += pageBytes) {
        view[offset] = 0xa5;
    }
    if (view.length > 0) {
        view[view.length - 1] = 0x5a;
    }
    parentPort.postMessage({ ok: true, candidateBytes: bytes });
} catch {
    parentPort.postMessage({ ok: false, outcome: "throw" });
}
