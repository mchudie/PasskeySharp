using System.Buffers.Text;
using System.Security.Cryptography;

namespace PasskeySharp.Core;

/// <summary>
/// Owned in-memory credential source for trusted stores. Copy before retaining; dispose to clear the PKCS#8 buffer.
/// No public private-key export or arbitrary signing operation is exposed in phase 2.
/// </summary>
public sealed class CredentialSource : IDisposable
{
    private readonly object _gate = new();
    private byte[]? _privateKey;
    private readonly byte[] _cosePublicKey;
    private readonly byte[] _publicKeySpki;

    private CredentialSource(CredentialInfo info, byte[] privateKey, byte[] cosePublicKey, byte[] publicKeySpki)
    {
        Info = info;
        _privateKey = privateKey;
        _cosePublicKey = cosePublicKey;
        _publicKeySpki = publicKeySpki;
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
            return new CredentialSource(Info, (byte[])_privateKey.Clone(), (byte[])_cosePublicKey.Clone(), (byte[])_publicKeySpki.Clone());
        }
    }

    internal byte[] CosePublicKey => (byte[])_cosePublicKey.Clone();
    internal byte[] PublicKeySpki => (byte[])_publicKeySpki.Clone();

    internal byte[] Sign(ReadOnlySpan<byte> data)
    {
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
