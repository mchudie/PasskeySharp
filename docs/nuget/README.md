# PasskeySharp

**Early preview — not production-ready. APIs may change. The default in-memory store loses credentials when the process exits.**

PasskeySharp is an in-process C# WebAuthn software authenticator SDK targeting .NET 10. The single `PasskeySharp` package contains the implementation in `PasskeySharp.dll`; Core and WebAuthn remain separate namespaces, not extra packages. Actual runtime validation is limited to Windows x64 on .NET 10 and .NET 11.

## Install

```sh
dotnet add package PasskeySharp --prerelease
```

## High-level API

Your application obtains standard WebAuthn options through its own legitimate website session and submits the returned response. The SDK does not perform website HTTP requests or manage cookies, RP challenges, or login sessions.

```csharp
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

// Supply a host-owned implementation that obtains actual consent/presence/verification.
// Do not echo the request's requested UV value as if verification had occurred.
IUserInteraction interaction = yourHostInteraction;

using var credentials = new InMemoryCredentialStore();
var client = new PasskeyClient(
    credentials,
    new FixedClientContextProvider("https://login.example.com"),
    interaction);

var registration = await client.RegisterAsync(registrationOptionsJson, cancellationToken);
string registrationJson = registration.ToJson(); // Your application submits it to the RP.

var authentication = await client.AuthenticateAsync(authenticationOptionsJson, cancellationToken);
string authenticationJson = authentication.ToJson(); // Submit through the same legitimate session.
```

The variables representing options, cancellation, and interaction belong to your application. You do not construct CBOR, COSE, authenticatorData, or clientDataJSON. Input accepts the publicKey options object or an outer object containing publicKey. Output uses standard unpadded base64url JSON fields, including the Level 3 registration authenticatorData, publicKeyAlgorithm, and SPKI publicKey fields.

Missing interaction defaults to denial. `CallbackUserInteraction` adapts a host-owned asynchronous function. The request exposes the actual verification preference, an operation ID, RP/origin display context, and scoped candidates. Return the matching operation ID, actual consent/UP/UV results, and a presented credential ID when multiple accounts are available. A confirmation click alone is not UV. Required UV without a real local verifier is refused.

A new client can reuse the same store within the process. The caller owns and disposes the store. No browser, REST service, desktop UI, Windows Hello, TPM, or physical key is required by the SDK.

The optional `PasskeySharp.Storage.Sqlite` package supplies an encrypted SQLite vault, password unlock, and per-operation local password verification. It depends on this main package; installing only PasskeySharp does not install SQLite or BouncyCastle. Version 0.1.0-preview.2 is prepared as a local candidate until the maintainer decides to publish. See the repository's `docs/stage-3-demo.md` for usage and persistence validation. Core exposes authenticated encrypted storage envelopes, session invalidation, and a short signing guard for trusted adapters without adding database dependencies to this package.

## Security and scope

- Only ES256/P-256 with SHA-256, DER assertion signatures, none attestation, and discoverable credentials are implemented.
- The client validates HTTPS DNS origins and RP domain relationships using a pinned complete offline Public Suffix List. HTTP localhost requires explicit host policy.
- The origin provider must derive context from a trusted application/session. A supplied string does not prove the caller is a particular website. The low-level `SoftwareAuthenticator` API is for trusted clients only.
- Consent, UP, and UV are distinct. This main package has no built-in password/PIN/biometric verifier; an optional repository vault adapter supplies password verification. Automatic approval exists only in tests, not as a production default.
- Cancellation is cooperative. Asynchronous interaction/context waits are bounded; custom providers and stores must return promptly, honor cancellation, and release pending UI/input ownership. The SDK cannot abort arbitrary synchronously blocking host code. Cancellation after a store commit does not undo it.
- Counter is always 0; the software credential profile has BE=1 and BS=0. No backup or synchronization implementation is included.
- Explicit null values for known options, malformed Unicode, duplicate JSON properties, invalid types, and documented size limits are rejected.
- The main package includes no persistent storage provider. Import/export, RS256, Ed25519, CTAP, browser extension/provider, and transparent navigator.credentials integration remain unimplemented.
- Cross-origin/related-origin flows, conditional/silent mediation, roaming attachment, non-none attestation requests, and required unsupported extensions are outside this preview's profile. Optional unknown extensions do not produce fabricated results.
- Only Windows x64 with .NET 10 and .NET 11 has been exercised. Linux, macOS, AOT, trimming, WASM, browser integration, and production security have not been validated.
- This is not a certified FIDO authenticator and does not provide hardware-backed non-exportability.

Use disposable test credentials. Do not rely on this preview for accounts that require durable credential storage.

## Source, symbols, and licenses

[Project repository](https://github.com/mchudie/PasskeySharp)

PasskeySharp source code is MIT licensed. The embedded Public Suffix List remains MPL-2.0, so the package license expression is `MIT AND MPL-2.0`. The package includes LICENSE, THIRD-PARTY-NOTICES.md, the full PSL license, and the unmodified PSL source data.

Portable PDBs include SourceLink metadata and embedded product source. A separate symbol package is also produced. GitHub Actions builds published packages from the source commit shown in the workflow run. Local packaging requires a clean committed tree; remote source retrieval requires that commit to be pushed. Package validation checks embedded source and commit mapping offline. Embedded source supports offline inspection/debugging.

The runtime dependencies are System.Formats.Cbor and Nager.PublicSuffix. Fido2 and test frameworks are used only in validation projects and are not dependencies of this package.
