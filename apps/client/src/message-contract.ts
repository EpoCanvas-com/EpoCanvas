// Message presentation contract with an explicit decryption state machine.
//
// Normative sources (verified in this round):
// - ECCP_V7_4_Frontend_UI_Implementation_Baseline_v1.0.md §8.6: "ViewModel 只暴露
//   页面需要的最小字段；原始 token、私钥、助记词、TOTP secret、消息明文和证书/JWT
//   不得进入 ViewModel." Plaintext therefore exists in exactly one place — the
//   `decrypted` branch — and only after the Worker has returned it.
// - ECCP_V7_4_Frontend_UI_Screen_Implementation_Spec_v2.0.md P-04 timeline
//   requirement: "时间线要有日期分隔、已解密消息、不可解密占位、per-DPS 缺口卡、
//   已知发送状态", i.e. an undecryptable message is a first-class rendered state,
//   not an empty string.
// - ECCP_V7_4_Frontend_UI_Implementation_Baseline_v1.0.md §10.3 C-02 delivery
//   states: offline-queued / sending / sent / partially-sent / failed.
// - ECCP_V7_4_COMPLETE_ARCHITECTURE.md L8255-8258 ratchet failure codes
//   (EC_RATCHET_HEADER_INVALID, EC_RATCHET_AEAD_AUTH_FAILED,
//   EC_RATCHET_ALL_ZERO_DH), which are the authority-supplied reasons a message
//   can be permanently undecryptable.
//
// Corrects audit finding AUDIT-EXINEUI-V1-20260823 item 4, where the design
// draft's `Message.text: string` implied "text is always directly renderable
// plaintext" and left no representation for the Worker decryption boundary.

/** Baseline §10.3 C-02 domain, verbatim. */
export type MessageDeliveryState =
  | "offline-queued"
  | "sending"
  | "sent"
  | "partially-sent"
  | "failed";

/**
 * Where a message body is with respect to the Worker boundary.
 *
 * `encrypted`   — envelope held locally, decryption not yet requested.
 * `decrypting`  — request dispatched to the Worker, no plaintext on the main thread.
 * `decrypted`   — the Worker returned plaintext; this is the only branch that carries it.
 * `undecryptable` — the Worker rejected the envelope with an authority error code.
 */
export type MessageBodyState = "encrypted" | "decrypting" | "decrypted" | "undecryptable";

export type MessageBody =
  | { readonly state: "encrypted" }
  | { readonly state: "decrypting" }
  | {
      readonly state: "decrypted";
      /** Present only after the Worker has decrypted. Never a transport field. */
      readonly plaintext: string;
    }
  | {
      readonly state: "undecryptable";
      /**
       * Authority error code, e.g. `EC_RATCHET_AEAD_AUTH_FAILED`
       * (architecture L8258). Rendered as a placeholder, never as empty text.
       */
      readonly code: string;
      readonly retry: "allowed" | "forbidden";
    };

/**
 * A timeline message. `id` is the opaque authority `message_id`; no field on
 * this type can hold ciphertext, key material, or a ratchet header, per
 * Baseline §8.6.
 */
export interface TimelineMessage {
  readonly id: string;
  readonly authorship: "local" | "remote";
  readonly body: MessageBody;
  readonly delivery: MessageDeliveryState;
  readonly source: "authority" | "fixture";
}

/**
 * The only accessor that yields plaintext, and it yields it solely for the
 * `decrypted` branch. Callers cannot accidentally render a placeholder as if it
 * were message content.
 */
export function messagePlaintext(message: TimelineMessage): string | null {
  return message.body.state === "decrypted" ? message.body.plaintext : null;
}

/**
 * Conversation-row preview. Screen Spec v2.0 P-03 requires the row to show
 * "last-message preview /安全占位". For a Sovereign Room the preview must be
 * produced locally from already-decrypted content and never fetched as
 * server-held plaintext (audit item 4, integration conflict 2), so a preview is
 * only available when the underlying body is `decrypted`.
 */
export type ConversationPreview =
  | { readonly kind: "local_plaintext"; readonly text: string }
  | { readonly kind: "security_placeholder"; readonly bodyState: MessageBodyState };

export function previewFor(message: TimelineMessage): ConversationPreview {
  const plaintext = messagePlaintext(message);
  return plaintext === null
    ? { kind: "security_placeholder", bodyState: message.body.state }
    : { kind: "local_plaintext", text: plaintext };
}
