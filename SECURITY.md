# Security policy

EpoCanvas handles account authority, device identity, encrypted envelopes, and cryptographic key material. Please report suspected vulnerabilities privately so they can be assessed before public disclosure.

## Reporting

Use GitHub's private vulnerability reporting for this repository when it is enabled. If that channel is unavailable, contact the repository maintainers through the organization account and include:

- the affected version or commit;
- the affected component and a concise reproduction;
- the security impact and any required privileges;
- a minimal proof of concept, with all credentials and personal data removed.

Do not open a public issue for an unpatched vulnerability. Do not send live secrets, private keys, recovery phrases, database dumps, or production URLs.

## Scope

In scope are the browser crypto boundary, X3DH and ratchet behavior, message encryption and decryption, device linking and recovery, authentication and authorization, encrypted envelope handling, service-to-service transport, and deployment secret handling.

The `0.1.0-preview` line is under active development and has not been presented as independently audited or production ready. Security reports are still welcome and should identify the exact release or commit tested.

## Disclosure

Maintainers will acknowledge a report, reproduce it, coordinate a fix, and publish release notes or an advisory when appropriate. Please allow reasonable time for remediation before public disclosure.
