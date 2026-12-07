// PREVIEW LIFECYCLE-1：同一行程內已提交的授權失效通知；不作跨實例通知或權威快取。
import { EventEmitter } from "node:events";
const changes = new EventEmitter();
changes.setMaxListeners(0);
export const notifyAuthorityChange = () => changes.emit("change");
export function subscribeAuthorityChange(listener) {
    changes.on("change", listener);
    return () => changes.off("change", listener);
}
