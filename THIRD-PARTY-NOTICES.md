# Third-party notices

PasskeySharp original source code is licensed under the [MIT License](LICENSE). Third-party dependencies and data retain their own licenses. The main PasskeySharp package declares **MIT AND MPL-2.0** because it includes MPL-licensed data in addition to MIT code. The optional PasskeySharp.Storage.Sqlite package contains original MIT code and declares MIT; referenced packages retain their own licenses.

## Embedded Public Suffix List

The full list is sourced from [publicsuffix/list](https://github.com/publicsuffix/list/blob/c65e8b3e1e823bd6027a6532769b51d05e6c107e/public_suffix_list.dat), commit c65e8b3e1e823bd6027a6532769b51d05e6c107e.

The data remains under the **Mozilla Public License 2.0**, not MIT. Its original source headers and comments are retained. The complete license is in [third-party/publicsuffix/LICENSE](third-party/publicsuffix/LICENSE).

Repository source: src/PasskeySharp/WebAuthn/Data/public_suffix_list.dat. The nupkg also contains the unmodified source at third-party/publicsuffix/public_suffix_list.dat, so recipients have the source form in addition to the embedded binary resource.

SHA-256: 457C31334137A1EB0759A4B81C87D0EECD4E1F6D3EE25A05B7C2837CBC2AA7F2.

MPL obligations apply to the covered data; the original PasskeySharp code remains MIT. Preserve these notices, both licenses, and the data's source availability when redistributing.

## Runtime dependencies

- System.Formats.Cbor 10.0.15 — .NET Foundation / Microsoft and contributors; MIT.
- Nager.PublicSuffix 3.8.0 — nager.at and contributors; MIT.
- BouncyCastle.Cryptography 2.7.0 — Legion of the Bouncy Castle Inc.; MIT. Stage 4 uses its pure Ed25519 implementation in the main package.
- Nager's Microsoft.Extensions abstractions — .NET Foundation / Microsoft and contributors; MIT.

These dependencies are referenced as NuGet packages, not merged or copied into PasskeySharp.dll. Their own packages retain their license metadata and notices. The main package has Cbor, Nager and BouncyCastle as direct runtime dependencies; no SQLite dependency is brought into the main package.

## Optional SQLite adapter dependencies

The development-stage `PasskeySharp.Storage.Sqlite` project additionally references:

- Microsoft.Data.Sqlite / Microsoft.Data.Sqlite.Core 10.0.15 — Microsoft and contributors; MIT.
- BouncyCastle.Cryptography 2.7.0 — Legion of the Bouncy Castle Inc.; MIT. The adapter also uses it for Argon2id. Package repository commit: 4007498b13582d90ee1eda5d9920c324428b98b3.
- SQLitePCLRaw.core, bundle_e_sqlite3, config.e_sqlite3 and provider.e_sqlite3 3.0.5 — SourceGear / Eric Sink and contributors; Apache-2.0.
- SQLite 3.54.1 — native engine builds distributed under the package's LICENSE.txt; SQLite itself is dedicated to the [public domain](https://www.sqlite.org/copyright.html). The explicit native version includes the upstream Windows WAL shared-memory reopen fix and the subsequent 3.54.1 patch. This does not replace SQLitePCLRaw's own Apache-2.0 license.

These remain separate NuGet dependencies, not copied sources. The SQLite family is confined to the optional adapter; BouncyCastle is shared with the main package for Ed25519. Their license expressions were checked against resolved package metadata. The RP demo also uses Microsoft.Data.Sqlite and its native dependencies. Registry publication remains a separate maintainer decision.

## Development-only dependencies

The separate stage 5 API host references Microsoft.AspNetCore.OpenApi 10.0.15 and its Microsoft.OpenApi 2.13.0 dependency (MIT). They are not dependencies of the PasskeySharp or PasskeySharp.Storage.Sqlite SDK packages. API integration validation adds Microsoft.AspNetCore.TestHost 10.0.15 (MIT) only to the test project. The Python API sample itself uses the standard library.

Fido2 / Fido2.Models (MIT), NSec.Cryptography (MIT), libsodium (ISC), xUnit v3 and its runner/analyzers (Apache-2.0), and Microsoft test infrastructure (MIT) are used in validation. They are not dependencies or contents of the PasskeySharp package.

Fixed versions and content hashes are recorded in Directory.Packages.props and packages.lock.json. No GPL or unlicensed research-project implementation has been copied into the product.

The independent Python verifier uses python-fido2 2.2.1 (BSD-2-Clause), cryptography 50.0.2 (Apache-2.0 OR BSD-3-Clause), cffi 2.1.1 (MIT-0), and pycparser 3.12 (BSD-3-Clause). It is not included in either product package. Versions and distribution hashes are pinned in eng/python-verifier/uv.lock; no verifier source has been copied into product code.

## Symbols and sources

The portable PDB in the main package and the separate symbol package contain the original MIT-licensed product C# sources for offline debugging, together with SourceLink mappings to the recorded repository commit. They do not include test approval providers, application credentials, private keys, or IDE configuration.
