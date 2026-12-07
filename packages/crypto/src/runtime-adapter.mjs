import { runtimeModuleUrl } from "./contracts.mjs";

export async function loadMvp1Runtime(domain) {
    try {
        return await import(runtimeModuleUrl.href);
    } catch (cause) {
        const code = cause && typeof cause === "object" && "code" in cause ? cause.code : "unknown";
        throw new Error(
            `${domain} runtime adapter is absent at ${runtimeModuleUrl.pathname}; ` +
                `the clean-slate implementation has not started (${code}).`,
            { cause },
        );
    }
}
