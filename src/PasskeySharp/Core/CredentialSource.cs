using System.Buffers.Text;
using System.Security.Cryptography;

namespace PasskeySharp.Core;

/// <summary>
/// Owned in-memory credential source for trusted stores. Copy before retaining; dispose to clear the PKCS#8 buffer.
/// Persistence can use authenticated encrypted envelopes. Explicit PasskeyData serialization exports complete credentials.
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

    internal static CredentialSource Generate(string rpId, PasskeyUser user, bool discoverable = true, int algorithm = PasskeyAlgorithms.Es256)
    {
        var info = new CredentialInfo(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)), rpId, user, discoverable, algorithm, false);
        var material = CredentialCryptography.Generate(algorithm);
        return new CredentialSource(info, material.PrivateKey, material.Cose, material.Spki);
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

    internal static CredentialSource FromPortableStorage(CredentialInfo info, byte[] pkcs8)
    {
        var material = CredentialCryptography.ValidateAndEncode(info.Algorithm, pkcs8);
        return new CredentialSource(info, (byte[])pkcs8.Clone(), material.Cose, material.Spki);
    }

    // Export is a credential use, just like signing. Acquire the store guard before the key lock.
    // Callers do password derivation before entering this short lease; no UI or async work belongs here.
    internal T Export<T>(Func<CredentialInfo, byte[], T> encode)
    {
        T? result = default;
        var returned = false;
        try
        {
            using (_acquireUsageLease?.Invoke())
            {
                lock (_gate)
                {
                    ObjectDisposedException.ThrowIf(_privateKey is null, this);
                    result = encode(Info, _privateKey);
                }
            }
            returned = true;
            return result;
        }
        finally
        {
            if (!returned && result is byte[] bytes) CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Returns only the public SubjectPublicKeyInfo, useful to trusted stores when checking import identity.</summary>
    public byte[] ExportSubjectPublicKeyInfo() => (byte[])_publicKeySpki.Clone();

    /// <summary>Copies this source with updated backup state. Only trusted management code that knows the backup outcome should use this.</summary>
    public CredentialSource WithBackupState(bool backedUp)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_privateKey is null, this);
            var info = new CredentialInfo(Info.Id, Info.RpId, Info.User, Info.Discoverable, Info.Algorithm, backedUp);
            return new CredentialSource(info, (byte[])_privateKey.Clone(), (byte[])_cosePublicKey.Clone(), (byte[])_publicKeySpki.Clone(), _acquireUsageLease);
        }
    }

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
    /// <param name="acquireUsageLease">Optional trusted-store guard, acquired before signing or portable export and disposed before returning the result.
    /// It must reject an invalid session or changed record, serialize revocation, and release resources even when disposal throws.
    /// Copies retain this guard. No UI or asynchronous user interaction belongs in this short synchronous lease.</param>
    public static CredentialSource FromProtectedStorage(ProtectedCredential credential, ReadOnlySpan<byte> protectionKey, ReadOnlySpan<byte> context,
        Func<IDisposable>? acquireUsageLease = null)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var metadata = credential.Metadata;
        var info = ReadProtectedMetadata(metadata, protectionKey, context);
        var keyBytes = CredentialProtection.Decrypt(credential.Secret, protectionKey, context, "private-key", 4096, SHA256.HashData(metadata));
        try
        {
            var material = CredentialCryptography.ValidateAndEncode(info.Algorithm, keyBytes);
            var result = new CredentialSource(info, keyBytes, material.Cose, material.Spki, acquireUsageLease);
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
            return CredentialCryptography.Sign(Info.Algorithm, _privateKey, data);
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
