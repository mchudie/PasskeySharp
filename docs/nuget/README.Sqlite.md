# PasskeySharp.Storage.Sqlite

**Early preview — not production-ready. APIs and the vault format may change. Use disposable test credentials.**

Optional in-process SQLite credential storage and local password verification for PasskeySharp. Targets .NET 10; actually exercised on Windows x64 with .NET 10 and .NET 11. This package depends on the main PasskeySharp package; installing only PasskeySharp does not install SQLite. The main package uses BouncyCastle for pure Ed25519.

```sh
dotnet add package PasskeySharp.Storage.Sqlite --version 0.1.0-preview.4
```

This README describes the current source/package version. See the repository release record for published versions; stage 4 additions are not part of the older preview.2 package.

```csharp
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

// Use CreateAsync once, in an explicit initialization flow. Never recreate on open/unlock failure.
await using var vault = await SqliteCredentialStore.OpenAsync(vaultPath, cancellationToken: ct);
try { await vault.UnlockAsync(passwordCharacters, ct); }
finally { Array.Clear(passwordCharacters); }

var interaction = new VaultUserInteraction(vault, hostConsentAndAccountPicker,
    (request, cancellation) => PromptLocalPasswordAsync(request, cancellation));
var client = new PasskeyClient(vault, trustedClientContext, interaction);
var registrationJson = (await client.RegisterAsync(registrationOptionsJson, ct)).ToJson();
var authenticationJson = (await client.AuthenticateAsync(authenticationOptionsJson, ct)).ToJson();
```

The host supplies the paths, options, cancellation token, trusted origin context, real consent/account selection, and local password prompt. PromptLocalPasswordAsync returns a `ValueTask<char[]?>`: null denies/cancels; ownership of the array transfers to the adapter and it is cleared after verification. Keep passwords out of command lines, HTTP, and logs. An earlier unlock does not count as per-operation UV.

AES-256-GCM protects metadata and PKCS#8 separately. A random data key is wrapped with a key derived by Argon2id v1.3 (default 64 MiB, three iterations, four lanes). Creation never overwrites an existing file. Locking, password changes, and re-unlocking invalidate old sessions. A short signing lease rechecks the exact record and session; writable vaults serialize signing against mutations using a SQLite transaction. Read-only handles additionally check a fresh snapshot before releasing a signature.

The caller owns/disposes the vault. Lock after inactivity defaults to five minutes. Use ChangePasswordAsync to atomically rewrap the data key; successful password changes lock the current instance. Other instances detect changes at their next operation. Synchronous SQLite and KDF work use cooperative cancellation, not guaranteed immediate interruption.

The adapter explicitly requires native SQLite 3.54.1 or later through SQLitePCLRaw's maintained packages, including the upstream Windows WAL shared-memory reopen fix. The main PasskeySharp package has no SQLite dependency.

Encrypted ExportBackupAsync/ImportBackupAsync require a fresh vault password and a backup password. Imports are atomic and reject conflicting identities. UpgradeAsync explicitly upgrades older v1 vaults before new-format writes; old SDKs then refuse them. Export publishes the backup file before recording BS; BackupStateNotRecorded means a file may exist despite the failed database update. See the stage 4 guide before using these methods.

No automatic synchronization, password recovery, whole-file rollback/deletion protection or hardware non-exportability is provided. Copied old databases retain their old password. Memory clearing is best effort. This is not a certified FIDO authenticator or a substitute for an independent security audit. Linux, macOS, AOT/trimming, WASM and browser-provider integration have not been validated.

Original code is MIT licensed. Dependencies retain their licenses: Microsoft.Data.Sqlite (MIT), BouncyCastle.Cryptography (MIT), SQLitePCLRaw (Apache-2.0), SQLite engine (public domain), and PasskeySharp (MIT code with MPL-2.0 PSL data). License text and third-party notices are included; dependency packages supply their own notices.

See the [repository](https://github.com/mchudie/PasskeySharp) for the demo, source-distributed local API host, CHANGELOG and validation records. This package contains only the optional storage adapter, not the API host, tests or research documents. Portable PDBs contain SourceLink and embedded product source. A symbol package is supplied; remote source availability depends on the release commit being pushed.

## Single-credential portability (preview.4 candidate)

This preview.4 candidate adds `ExportCredentialUnencryptedAsync`, `ExportCredentialWithPasswordAsync`,
`ExportCredentialWithKeyAsync`, `ImportCredentialAsync`, and `SetCredentialBackupStateAsync`.
Exports require fresh vault authentication and trusted-host consent; portable serialization respects
record/session usage guards. Unencrypted output contains the complete private credential. Imports
are transactional, reject conflicts, and preserve existing target backup state for identical records.
Serialization/export alone does not mark a backup complete. Original encrypted vault/backup formats
and the local HTTP API remain unchanged. These methods are not in published preview.3.
See `docs/passkey-data.md` in the repository for the versioned format and runnable example.
