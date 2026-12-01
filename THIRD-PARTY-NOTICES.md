# Third-party notices

PasskeySharp original source code is licensed under the [MIT License](LICENSE). Third-party dependencies and data retain their own licenses. The distributable package declares **MIT AND MPL-2.0** because it includes MPL-licensed data in addition to MIT code.

## Embedded Public Suffix List

The full list is sourced from [publicsuffix/list](https://github.com/publicsuffix/list/blob/c65e8b3e1e823bd6027a6532769b51d05e6c107e/public_suffix_list.dat), commit c65e8b3e1e823bd6027a6532769b51d05e6c107e.

The data remains under the **Mozilla Public License 2.0**, not MIT. Its original source headers and comments are retained. The complete license is in [third-party/publicsuffix/LICENSE](third-party/publicsuffix/LICENSE).

Repository source: src/PasskeySharp/WebAuthn/Data/public_suffix_list.dat. The nupkg also contains the unmodified source at third-party/publicsuffix/public_suffix_list.dat, so recipients have the source form in addition to the embedded binary resource.

SHA-256: 457C31334137A1EB0759A4B81C87D0EECD4E1F6D3EE25A05B7C2837CBC2AA7F2.

MPL obligations apply to the covered data; the original PasskeySharp code remains MIT. Preserve these notices, both licenses, and the data's source availability when redistributing.

## Runtime dependencies

- System.Formats.Cbor 10.0.15 — .NET Foundation / Microsoft and contributors; MIT.
- Nager.PublicSuffix 3.8.0 — nager.at and contributors; MIT.
- Nager's Microsoft.Extensions abstractions — .NET Foundation / Microsoft and contributors; MIT.

These dependencies are referenced as NuGet packages, not merged or copied into PasskeySharp.dll. Their own packages retain their license metadata and notices. The main package has only Cbor and Nager as direct runtime dependencies.

## Development-only dependencies

Fido2 / Fido2.Models (MIT), NSec.Cryptography (MIT), libsodium (ISC), xUnit v3 and its runner/analyzers (Apache-2.0), and Microsoft test infrastructure (MIT) are used in validation. They are not dependencies or contents of the PasskeySharp package.

Fixed versions and content hashes are recorded in Directory.Packages.props and packages.lock.json. No GPL or unlicensed research-project implementation has been copied into the product.

## Symbols and sources

The portable PDB in the main package and the separate symbol package contain the original MIT-licensed product C# sources for offline debugging, together with SourceLink mappings to the recorded repository commit. They do not include test approval providers, application credentials, private keys, or IDE configuration.
