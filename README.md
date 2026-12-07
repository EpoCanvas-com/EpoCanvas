# EpoCanvas

EpoCanvas is an open source secure messaging core built around the EpoCanvas Communication Protocol. This repository contains the client, cryptographic runtime, account authority, Sovereign Room service, PostgreSQL migrations, and the shared transport and coordination modules used by the current public product line.

The project is maintained as the home of future public releases. The current `0.1.0-preview` line is intended for architecture review, interoperability work, and implementation feedback. It is not a production readiness or independent cryptographic audit claim.

## What is included

- **Browser client** in `apps/client/`: React UI, PWA assets, encrypted message handling, device linking, recovery, and the browser Worker boundary.
- **Cryptographic runtime** in `packages/crypto/`: Worker protocol, X3DH, Double Ratchet support, message AEAD, key wrapping, recovery, and the pinned Unicode 15.1 normalizer.
- **Account authority** in `services/authority/`: account access, sessions, device registry, TOTP, PreKey lifecycle, revocation, and authority coordination.
- **Sovereign Room service** in `services/rooms/`: rooms, invitations, acceptance, encrypted envelopes, fan-out, acknowledgements, and EpoSync delivery.
- **Shared infrastructure** in `shared/`: identifiers, canonical JSON, internal service transport, PostgreSQL coordination, and split database verification.
- **Single-node entrypoints** in `runtime/single-node/`: strict secret loading and split service startup boundaries.

The repository intentionally keeps the core implementation small enough to review. Generated build output, local databases, credentials, and test evidence are excluded by `.gitignore`.

## Architecture

```text
Browser client
    │  same-origin BFF / SSE
    ▼
Account authority ───────► Sovereign Room service
    │                              │
    └──────────── PostgreSQL ──────┘
```

The browser owns plaintext and key material at the application boundary. Services handle authenticated control data, encrypted envelopes, routing, and coordination. Runtime secrets are supplied through protected files or environment variables; no secret values belong in the repository.

## Requirements

- Node.js **22.18 or newer**
- npm **11 or newer**
- PostgreSQL for the authority and room services
- A protected runtime secret file or the required environment variables for service startup

The client build can be inspected without starting PostgreSQL. Running the complete service topology requires a separately provisioned database and key material.

## Quick start

```bash
npm install

# Type check the browser client
npm run typecheck

# Build the preview client
npm run build

# Build the full client surface
npm run build:full
```

The client development server requires two explicit upstream URLs and refuses to guess them:

```bash
EXINE_ECAS_BASE_URL=https://authority.example \
EXINE_ROOM_BASE_URL=https://rooms.example \
npm run dev
```

For a release asset, build first and then verify the generated manifest:

```bash
npm run build:release
npm run start:client
```

Service startup is deliberately fail-closed. Configure the database profile, PostgreSQL URL and instance identity for the authority, then provide the issuer keyring and room route key material through a protected deployment mechanism. See the source-level configuration names in `services/authority/src/database.mjs`, `services/authority/src/issuer-keyring.mjs`, and `services/rooms/src/sovereign-room-main.mjs`.

## Repository layout

| Path | Purpose |
| --- | --- |
| `apps/client/` | Browser application and release server |
| `packages/` | Cryptographic and protocol modules |
| `services/authority/` | Account and device authority |
| `services/rooms/` | Sovereign Room and encrypted envelope service |
| `runtime/single-node/` | Strict single-node secret and service entrypoints |
| `shared/` | Shared protocol, transport, and PostgreSQL helpers |

## Release track

The public release sequence is kept in this repository. Releases should:

1. update the version and release notes;
2. review the public file set for credentials, private state, generated output, and internal-only material;
3. run the type check and the relevant build target;
4. verify release assets with `serve-release.mjs --verify-only`;
5. publish a signed Git tag and GitHub release after review.

The current preview line is `0.1.0-preview`. Release names and claims must match the evidence available for that tag.

## Security

Please do not report vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md) for private reporting and handling guidance.

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Changes to cryptographic behavior, wire formats, key handling, or authorization boundaries require focused review and clear validation evidence.

## License

EpoCanvas is distributed under the [Apache License 2.0](LICENSE).
