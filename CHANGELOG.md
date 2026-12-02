# Changelog

## 0.1.0-preview.4 (candidate, unpublished)

- Add complete single-credential PasskeyData serialization with a shared versioned CBOR + PKCS#8 core: explicit unencrypted, password-protected, and external-key-protected forms, plus binary core APIs for application-owned encryption.
- Add freshly authenticated SQLite single-credential exports, conflict-checked transactional import, and separate per-credential backup-state management. Preserve existing vault and backup formats and check source usage leases during portable export.
- Bound and serialize active Argon2 jobs across portable protection and vault operations; retain explicit parameter, input-size and cancellation checks.
- Add a runnable business TEXT-field store and CSV/XLSX example, fixed public synthetic vectors, independent Python envelope verification, RSA-4096/long-metadata checks, and independent RP registration-to-new-process-authentication tests.
- Propagate vault KDF cancellation, make repeated backup-state assignments a no-op, and verify the new APIs with isolated package consumers and an account-field adapter example.

## 0.1.0-preview.3

Early preview; not production-ready. Public APIs and vault formats may change. Use disposable credentials.

### SDK and storage

- Add RS256 and pure Ed25519 alongside ES256, including COSE/SPKI encoding, protected credential restoration and algorithm negotiation.
- Accept `direct` attestation requests while continuing to return `none`, an empty attestation statement and zero AAGUID. RP policy must permit `none`; no hardware or enterprise attestation is supplied.
- Add versioned encrypted backups, atomic conflict-checked import, managed backup-state flags and explicit SQLite v1-to-v2 upgrade. Old SDKs reject upgraded vaults.
- Bind queued management calls to the original unlocked session and preserve ownership of temporary backup files during cleanup.

### Local API source distribution

- Add the separate interactive HTTPS localhost host, local application pairing, exact RP/Origin scopes, bounded operations, cancellation/revocation, one-time results, encrypted backup transfer and protected OpenAPI.
- Add a Python standard-library caller sample; site HTTP sessions remain the caller's responsibility, and vault/backup passwords remain in the service terminal.
- Final review fixes await local authorization cleanup before starting another prompt, cancel input reception on revocation/shutdown or its time limit, and revalidate persistent vault state before releasing a result.
- Restrict Python endpoint parsing to the canonical localhost origin and reject redirects that could forward a bearer token.

### Distribution and verified scope

- NuGet IDs remain `PasskeySharp` and optional `PasskeySharp.Storage.Sqlite`, with matching symbol packages. The main package does not require SQLite or ASP.NET Core.
- `PasskeySharp.Api` and the Python sample are delivered through the versioned repository source, not as a third NuGet package, installer, container or platform binary release. Research and tests remain development sources; they are excluded from the NuGet payloads and symbols.
- SDK validation covers Windows x64 on .NET 10 and .NET 11; the standalone HTTPS host has been exercised on .NET 10 and its integration pipeline on both runtimes. Linux, macOS, AOT, browser-provider integration, production security and FIDO certification are not claimed.
- Chromium virtual authenticator research is retained for future independently scoped work. This release adds no virtual-testing package, CTAP2 implementation or unsafe test mode.

## 0.1.0-preview.2

- Add the optional encrypted SQLite vault, fresh local password verification, session-bound signing and persistent demo/RP restart validation.
- Require SQLite 3.54.1 native assets to include the upstream Windows WAL reopen fix.
- Publish both SDK packages and their symbols through GitHub Actions / NuGet Trusted Publishing.

## 0.1.0-preview.1

- Initial single-assembly .NET SDK preview with ES256, standard WebAuthn JSON responses, trusted client context, explicit user interaction and caller-owned in-memory storage.
