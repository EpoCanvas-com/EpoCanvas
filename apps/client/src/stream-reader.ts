/**
 * fetch()-based SSE reader implementing the ECCP §8.2 Exine SSE client
 * contract. EventSource is prohibited: it cannot attach the ECAS
 * Authorization header, and access tokens must never appear in the stream URL
 * (URLs are recorded by proxies and server access logs).
 */

/** `event` is present only when the frame names an event type (e.g. the PREVIEW AUTHZ-1 stream termination frame). */
export type SseEvent = { id: string | null; data: string; event?: string };

export type SseHandlers = {
  /** A complete `data:` frame was dispatched. */
  onEvent: (event: SseEvent) => void;
  /** Any raw line was received — including `: ping` heartbeat comments. */
  onFrame?: () => void;
};

/**
 * Incremental text/event-stream parser. Feed decoded text chunks; frames may
 * be split arbitrarily across chunks. Comment-only frames (heartbeats) invoke
 * `onFrame` but never `onEvent`.
 */
export function createSseParser(handlers: SseHandlers): (chunk: string) => void {
  let buffer = "";
  let eventId: string | null = null;
  let eventType: string | null = null;
  let dataLines: string[] = [];

  const dispatch = () => {
    if (dataLines.length > 0) {
      const data = dataLines.join("\n");
      handlers.onEvent(eventType === null ? { id: eventId, data } : { id: eventId, data, event: eventType });
    }
    eventId = null;
    eventType = null;
    dataLines = [];
  };

  return (chunk: string) => {
    buffer += chunk;
    let newlineIndex = buffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const rawLine = buffer.slice(0, newlineIndex);
      buffer = buffer.slice(newlineIndex + 1);
      const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
      handlers.onFrame?.();
      if (line === "") {
        dispatch();
      } else if (!line.startsWith(":")) {
        const colonIndex = line.indexOf(":");
        const field = colonIndex === -1 ? line : line.slice(0, colonIndex);
        let value = colonIndex === -1 ? "" : line.slice(colonIndex + 1);
        if (value.startsWith(" ")) value = value.slice(1);
        if (field === "data") dataLines.push(value);
        else if (field === "id") eventId = value;
        else if (field === "event") eventType = value;
      }
      newlineIndex = buffer.indexOf("\n");
    }
  };
}

/** Reconnection backoff parameters, canonical per ECCP §8.2. */
export const SSE_BACKOFF = {
  initialMs: 500,
  maxMs: 30_000,
  multiplier: 2,
  jitterFactor: 0.3,
} as const;

/** §8.2 heartbeat watchdog: 30s without any frame forces a reconnect. */
export const SSE_HEARTBEAT_TIMEOUT_MS = 30_000;

/** Exponential backoff with ±jitterFactor jitter, attempt is 0-based. */
export function backoffDelayMs(attempt: number): number {
  const base = Math.min(
    SSE_BACKOFF.maxMs,
    SSE_BACKOFF.initialMs * SSE_BACKOFF.multiplier ** attempt,
  );
  const jitter = base * SSE_BACKOFF.jitterFactor;
  return base - jitter + Math.random() * jitter * 2;
}
