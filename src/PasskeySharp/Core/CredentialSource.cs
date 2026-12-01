using System.Buffers.Text;
using System.Security.Cryptography;

namespace PasskeySharp.Core;

/// <summary>
/// Owned in-memory credential source for trusted stores. Copy before retaining; dispose to clear the PKCS#8 buffer.
/// Persistence uses authenticated encrypted envelopes; no plaintext private-key export or arbitrary signing API is exposed.
/// </summary>
public sealed class CredentialSource : IDisposable
{
    private readonly object _gate = new();
    private byte[]? _privateKey;
    private readonly byte[] _cosePublicKey;
    private readonly byte[] _publicKeySpki;
    private readonly Func<IDisposable>? _acquireUsageLease;

    private CredentialSource(CredentialInfo info, byte[] privateKey, byte[] cosePublicKey, byte[] publicKeySpki,
        Func<IDisposable>? acquireUsageLease = null)
    {
        Info = info;
        _privateKey = privateKey;
        _cosePublicKey = cosePublicKey;
        _publicKeySpki = publicKeySpki;
        _acquireUsageLease = acquireUsageLease;
    }

    /// <summary>Immutable public metadata; accessing it never exports private key material.</summary>
    public CredentialInfo Info { get; }

    internal static CredentialSource Generate(string rpId, PasskeyUser user, bool discoverable = true)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = AuthenticatorEncoding.EncodePublicKey(key.ExportParameters(false));
        var info = new CredentialInfo(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)), rpId, user, discoverable);
        var publicKeySpki = key.ExportSubjectPublicKeyInfo();
        return new CredentialSource(info, key.ExportPkcs8PrivateKey(), publicKey, publicKeySpki);
    }

    /// <summary>Creates an independently owned copy for a trusted store. The caller must dispose the result.</summary>
    public CredentialSource Copy()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_privateKey is null, this);
            return new CredentialSource(Info, (byte[])_privateKey.Clone(), (byte[])_cosePublicKey.Clone(), (byte[])_publicKeySpki.Clone(), _acquireUsageLease);
        }
    }

    internal byte[] CosePublicKey => (byte[])_cosePublicKey.Clone();
    internal byte[] PublicKeySpki => (byte[])_publicKeySpki.Clone();

    /// <summary>Encrypts metadata and the private key separately for a trusted store using AES-256-GCM.</summary>
    /// <remarks>The nonempty context must bind the vault and record identity. No plaintext private key is returned.</remarks>
    public ProtectedCredential ProtectForStorage(ReadOnlySpan<byte> protectionKey, ReadOnlySpan<byte> context)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_privateKey is null, this);
            var metadata = CredentialProtection.EncodeMetadata(Info);
            try
            {
                var protectedMetadata = CredentialProtection.Encrypt(metadata, protectionKey, context, "metadata");
                var protectedKey = CredentialProtection.Encrypt(_privateKey, protectionKey, context, "private-key", SHA256.HashData(protectedMetadata));
                return new ProtectedCredential(protectedMetadata, protectedKey);
            }
            finally { CryptographicOperations.ZeroMemory(metadata); }
        }
    }

    /// <summary>Authenticates and reads metadata without decrypting or importing the private key.</summary>
    public static CredentialInfo ReadProtectedMetadata(ReadOnlySpan<byte> protectedMetadata, ReadOnlySpan<byte> protectionKey, ReadOnlySpan<byte> context)
    {
        var plaintext = CredentialProtection.Decrypt(protectedMetadata, protectionKey, context, "metadata", 4096);
        try { return CredentialProtection.DecodeMetadata(plaintext); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    /// <summary>Restores an owned credential from authenticated storage envelopes; rejects other algorithms and malformed keys.</summary>
    /// <param name="credential">Authenticated encrypted envelopes.</param>
    /// <param name="protectionKey">The 256-bit storage key.</param>
    /// <param name="context">The bound vault and record identity.</param>
    /// <param name="acquireUsageLease">Optional trusted-store guard, acquired before signing and disposed before returning the signature.
    /// It must reject an invalid session or changed record, serialize revocation, and release resources even when disposal throws.
    /// Copies retain this guard. No UI or asynchronous user interaction belongs in this short synchronous lease.</param>
    public static CredentialSource FromProtectedStorage(ProtectedCredential credential, ReadOnlySpan<byte> protectionKey, ReadOnlySpan<byte> context,
        Func<IDisposable>? acquireUsageLease = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var metadata = credential.Metadata;
        var info = ReadProtectedMetadata(metadata, protectionKey, context);
        var keyBytes = CredentialProtection.Decrypt(credential.Secret, protectionKey, context, "private-key", 1024, SHA256.HashData(metadata));
        try
        {
            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(keyBytes, out var read);
            var parameters = key.ExportParameters(false);
            if (read != keyBytes.Length || parameters.Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw CredentialProtection.Invalid();
            var result = new CredentialSource(info, keyBytes, AuthenticatorEncoding.EncodePublicKey(parameters), key.ExportSubjectPublicKeyInfo(), acquireUsageLease);
            keyBytes = []; // Ownership transferred; only the returned source may clear this buffer now.
            return result;
        }
        catch (CryptographicException) { throw CredentialProtection.Invalid(); }
        finally { CryptographicOperations.ZeroMemory(keyBytes); }
    }


    internal byte[] Sign(ReadOnlySpan<byte> data)
    {
        // Acquire the store guard before the key lock: stores may hold their gate while copying a source.
        using var lease = _acquireUsageLease?.Invoke();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_privateKey is null, this);
            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(_privateKey, out var bytesRead);
            if (bytesRead != _privateKey.Length)
                throw new PasskeyException(PasskeyError.InvalidCredential, "Invalid private key.");
            return key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
    }

    /// <summary>Clears this instance's private-key buffer. Other owned copies are not revoked.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_privateKey is null) return;
            CryptographicOperations.ZeroMemory(_privateKey);
            _privateKey = null;
        }
    }
}
