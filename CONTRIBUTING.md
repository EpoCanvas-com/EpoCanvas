# Contributing to EpoCanvas

Thank you for helping improve EpoCanvas. This repository is the public home for the core implementation and future releases.

## Before you start

- Use Node.js 22.18 or newer.
- Do not commit credentials, key material, database files, generated output, or private deployment state.
- Keep changes focused and explain the user-visible or protocol-level behavior they affect.
- Read [SECURITY.md](SECURITY.md) before reporting a security issue.

## Local checks

From the repository root:

```bash
npm install
npm run typecheck
npm run build
```

Use `npm run build:full` when your change touches the full client surface. Service changes should also be checked against their configured PostgreSQL schema and deployment profile.

## Pull requests

Please include:

- a short description of the behavior and the files changed;
- the commands used for validation and their result;
- migration notes for database changes;
- compatibility notes for wire, crypto, authentication, or authorization changes;
- a note when the change is preview-only or depends on infrastructure outside this repository.

Do not include secret values, access tokens, private keys, recovery phrases, or production connection strings in issues, pull requests, logs, or screenshots.

## Code and review expectations

Keep security boundaries explicit. Prefer closed parsers, strict validation, fail-closed startup, and tests or reproducible checks that demonstrate the behavior being changed. Avoid unrelated formatting churn in protocol and cryptographic files.

Changes to cryptographic primitives, key derivation, message formats, device linking, recovery, or authorization require maintainer review before merge.
