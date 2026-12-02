using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;

namespace PasskeySharp.Core;

/// <summary>Versioned complete-credential serialization. Unencrypted output contains the private key.</summary>
/// <remarks>All methods preserve backup state. The trusted host must authorize exporting.
/// Password derivation is synchronous and bounded; cancellation waits for an active Argon2 calculation to finish.
/// Dispose restored sources, clear owned binary output, and never log serialized credentials.</remarks>
public static class PasskeyData
{
    /// <summary>Maximum accepted single-line text length, including its five-character prefix.</summary>
    public const int MaximumTextLength = 11_269;
    /// <summary>Maximum unencrypted CBOR payload length.</summary>
    public const int MaximumPayloadBytes = 8192;
    private const int MaximumPackageBytes = 8448;
    private const string PlainPrefix = "psku:";
    private const string PasswordPrefix = "pskp:";
    private const string KeyPrefix = "pskk:";
    private static ReadOnlySpan<byte> Domain => "PasskeySharp.PasskeyData.Protection.v1\0"u8;
    private static ReadOnlySpan<byte> KeyInfo => "PasskeySharp.PasskeyData.Key.v1"u8;

    /// <summary>Reads only an unauthenticated format hint; does not validate the credential or prove its protection.</summary>
    public static PasskeyDataProtection GetProtection(string data)
    {
        ArgumentNullException.ThrowIfNull(data);
        CheckTextLength(data);
        if (data.StartsWith(PlainPrefix, StringComparison.Ordinal)) return PasskeyDataProtection.Unencrypted;
        if (data.StartsWith(PasswordPrefix, StringComparison.Ordinal)) return PasskeyDataProtection.Password;
        if (data.StartsWith(KeyPrefix, StringComparison.Ordinal)) return PasskeyDataProtection.ExternalKey;
        throw WrongProtection();
    }

    /// <summary>Explicitly exports a single-line, unencrypted complete credential. Base64Url is encoding, not encryption.</summary>
    public static string SerializeUnencrypted(CredentialSource credential)
        => Export(credential, core => EncodeText(PlainPrefix, core));

    /// <summary>Exports the same unencrypted core CBOR bytes for application-owned encryption. The caller must clear them.</summary>
    public static byte[] SerializeUnencryptedBytes(CredentialSource credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return credential.Export(EncodeCore);
    }

    /// <summary>Restores only the unencrypted format, without any database, password or external key.</summary>
    public static CredentialSource DeserializeUnencrypted(string data)
    {
        var core = DecodeText(data, PlainPrefix);
        try { return DecodeCore(core); }
        finally { CryptographicOperations.ZeroMemory(core); }
    }

    /// <summary>Restores core CBOR bytes after any application-owned decryption. The caller retains ownership of input.</summary>
    public static CredentialSource DeserializeUnencryptedBytes(ReadOnlyMemory<byte> data)
    {
        CheckPayloadLength(data.Length);
        var owned = data.ToArray();
        try { return DecodeCore(owned); }
        finally { CryptographicOperations.ZeroMemory(owned); }
    }

    /// <summary>Exports the common core with optional Argon2id/AES-256-GCM password protection.</summary>
    public static string SerializeWithPassword(CredentialSource credential, ReadOnlySpan<char> password,
        PasskeyDataPasswordOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePassword(password, creating: true);
        var cost = options ?? new(); cost.Validate();
        var salt = RandomNumberGenerator.GetBytes(16);
        var header = EncodeHeader(1, salt, cost);
        var key = PasswordKeyDerivation.Derive(password, salt, cost.MemoryKiB, cost.Iterations, cost.Parallelism, cancellationToken);
        try { return Export(credential, core => Protect(core, header, key, PasswordPrefix, cancellationToken)); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Authenticates and restores a password-protected credential; never falls back to unencrypted decoding.</summary>
    public static CredentialSource DeserializeWithPassword(string data, ReadOnlySpan<char> password,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidatePassword(password, creating: false);
        var package = DecodeText(data, PasswordPrefix);
        var envelope = ReadEnvelope(package, 1);
        var key = PasswordKeyDerivation.Derive(password, envelope.Salt, envelope.Cost!.MemoryKiB,
            envelope.Cost.Iterations, envelope.Cost.Parallelism, cancellationToken);
        try { return Unprotect(envelope, key, PasswordPrefix, cancellationToken); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Exports the common core with HKDF-SHA256/AES-256-GCM protection using an external 32-byte high-entropy key.</summary>
    public static string SerializeWithKey(CredentialSource credential, ReadOnlySpan<byte> key)
    {
        ArgumentNullException.ThrowIfNull(credential); ValidateKey(key);
        var salt = RandomNumberGenerator.GetBytes(16); var header = EncodeHeader(2, salt, null);
        var derived = DeriveExternal(key, salt);
        try { return Export(credential, core => Protect(core, header, derived, KeyPrefix, default)); }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }

    /// <summary>Authenticates and restores external-key protection. The original 32-byte key is required.</summary>
    public static CredentialSource DeserializeWithKey(string data, ReadOnlySpan<byte> key)
    {
        ValidateKey(key);
        var envelope = ReadEnvelope(DecodeText(data, KeyPrefix), 2);
        var derived = DeriveExternal(key, envelope.Salt);
        try { return Unprotect(envelope, derived, KeyPrefix, default); }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }

    private static T Export<T>(CredentialSource credential, Func<byte[], T> action)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return credential.Export((info, pkcs8) =>
        {
            var core = EncodeCore(info, pkcs8);
            try { return action(core); }
            finally { CryptographicOperations.ZeroMemory(core); }
        });
    }

    internal static byte[] EncodeCore(CredentialInfo info, byte[] pkcs8)
    {
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical);
        try
        {
            w.WriteStartArray(9); w.WriteInt32(1);
            w.WriteByteString(Validation.CredentialId(info.Id)); w.WriteTextString(info.RpId);
            w.WriteByteString(info.User.UserHandle); w.WriteTextString(info.User.Name); w.WriteTextString(info.User.DisplayName);
            w.WriteInt32((info.Discoverable ? 1 : 0) | (info.BackupState ? 2 : 0));
            w.WriteInt32(info.Algorithm); w.WriteByteString(pkcs8); w.WriteEndArray();
            var bytes = w.Encode(); CheckPayloadLength(bytes.Length); return bytes;
        }
        finally { w.Reset(); }
    }

    private static CredentialSource DecodeCore(byte[] data)
    {
        CheckPayloadLength(data.Length);
        byte[]? pkcs8 = null;
        try
        {
            var r = new CborReader(data, CborConformanceMode.Ctap2Canonical);
            if (r.ReadStartArray() != 9) throw Invalid();
            if (r.ReadInt32() != 1) throw Version();
            var id = Base64Url.EncodeToString(r.ReadByteString()); var rp = r.ReadTextString();
            var user = new PasskeyUser(r.ReadByteString(), r.ReadTextString(), r.ReadTextString());
            var flags = r.ReadInt32(); if ((flags & ~3) != 0) throw Invalid();
            var algorithm = r.ReadInt32(); pkcs8 = r.ReadByteString();
            if (pkcs8.Length is < 1 or > 4096) throw Invalid();
            r.ReadEndArray(); if (r.BytesRemaining != 0) throw Invalid();
            var info = new CredentialInfo(id, rp, user, (flags & 1) != 0, algorithm, (flags & 2) != 0);
            var canonical = EncodeCore(info, pkcs8);
            try { if (!canonical.AsSpan().SequenceEqual(data)) throw Invalid(); }
            finally { CryptographicOperations.ZeroMemory(canonical); }
            return CredentialSource.FromPortableStorage(info, pkcs8);
        }
        catch (Exception e) when (e is CborContentException or InvalidOperationException or ArgumentException or OverflowException or PasskeyException or CryptographicException)
        { throw Invalid(); }
        finally { if (pkcs8 is not null) CryptographicOperations.ZeroMemory(pkcs8); }
    }

    private sealed record Envelope(byte[] Header, byte[] Sealed, byte[] Salt, PasskeyDataPasswordOptions? Cost);
    private static byte[] EncodeHeader(int suite, byte[] salt, PasskeyDataPasswordOptions? cost)
    {
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical);
        w.WriteStartArray(suite == 1 ? 6 : 3); w.WriteInt32(1); w.WriteInt32(suite);
        if (suite == 1) { w.WriteInt32(cost!.MemoryKiB); w.WriteInt32(cost.Iterations); w.WriteInt32(cost.Parallelism); }
        w.WriteByteString(salt); w.WriteEndArray(); return w.Encode();
    }

    private static Envelope ReadEnvelope(byte[] package, int suite)
    {
        try
        {
            var r = new CborReader(package, CborConformanceMode.Ctap2Canonical);
            if (r.ReadStartArray() != 2) throw Invalid();
            var header = r.ReadByteString(); var sealedBytes = r.ReadByteString();
            r.ReadEndArray();
            if (r.BytesRemaining != 0 || header.Length > 128 || sealedBytes.Length is < 29 or > MaximumPayloadBytes + 28) throw Invalid();
            if (!EncodeEnvelope(header, sealedBytes).AsSpan().SequenceEqual(package)) throw Invalid();
            var h = new CborReader(header, CborConformanceMode.Ctap2Canonical);
            if (h.ReadStartArray() != (suite == 1 ? 6 : 3)) throw WrongProtection();
            if (h.ReadInt32() != 1) throw Version();
            if (h.ReadInt32() != suite) throw WrongProtection();
            PasskeyDataPasswordOptions? cost = null;
            if (suite == 1)
            {
                cost = new() { MemoryKiB = h.ReadInt32(), Iterations = h.ReadInt32(), Parallelism = h.ReadInt32() };
                cost.Validate(); // Before allocating any Argon2 memory or running the KDF.
            }
            var salt = h.ReadByteString(); h.ReadEndArray();
            if (salt.Length != 16 || h.BytesRemaining != 0 || !EncodeHeader(suite, salt, cost).AsSpan().SequenceEqual(header)) throw Invalid();
            return new(header, sealedBytes, salt, cost);
        }
        catch (Exception e) when (e is CborContentException or InvalidOperationException or ArgumentException or OverflowException)
        { throw Invalid(); }
    }

    private static string Protect(byte[] core, byte[] header, byte[] key, string prefix, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var sealedBytes = new byte[core.Length + 28]; RandomNumberGenerator.Fill(sealedBytes.AsSpan(0, 12));
        using var cipher = new AesGcm(key, 16);
        cipher.Encrypt(sealedBytes.AsSpan(0, 12), core, sealedBytes.AsSpan(12, core.Length), sealedBytes.AsSpan(12 + core.Length, 16), Aad(prefix, header));
        token.ThrowIfCancellationRequested();
        return EncodeText(prefix, EncodeEnvelope(header, sealedBytes));
    }

    private static byte[] EncodeEnvelope(byte[] header, byte[] sealedBytes)
    {
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical);
        w.WriteStartArray(2); w.WriteByteString(header); w.WriteByteString(sealedBytes); w.WriteEndArray();
        return w.Encode();
    }

    private static CredentialSource Unprotect(Envelope envelope, byte[] key, string prefix, CancellationToken token)
    {
        var core = new byte[envelope.Sealed.Length - 28];
        try
        {
            token.ThrowIfCancellationRequested();
            var s = envelope.Sealed;
            using var cipher = new AesGcm(key, 16);
            try { cipher.Decrypt(s.AsSpan(0, 12), s.AsSpan(12, core.Length), s.AsSpan(12 + core.Length, 16), core, Aad(prefix, envelope.Header)); }
            catch (CryptographicException) { throw Authentication(); }
            token.ThrowIfCancellationRequested();
            return DecodeCore(core);
        }
        finally { CryptographicOperations.ZeroMemory(core); }
    }

    private static byte[] Aad(string prefix, byte[] header) => [.. Domain, .. Encoding.ASCII.GetBytes(prefix), .. header];
    private static byte[] DeriveExternal(ReadOnlySpan<byte> key, byte[] salt)
    {
        var result = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, result, salt, KeyInfo);
        return result;
    }
    private static string EncodeText(string prefix, byte[] bytes) => prefix + Base64Url.EncodeToString(bytes);
    private static byte[] DecodeText(string data, string prefix)
    {
        ArgumentNullException.ThrowIfNull(data); CheckTextLength(data);
        if (!data.StartsWith(prefix, StringComparison.Ordinal)) throw WrongProtection();
        var encoded = data.AsSpan(prefix.Length);
        foreach (var c in encoded) if (!char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_') throw Invalid();
        byte[]? bytes = null;
        var returned = false;
        try
        {
            bytes = Base64Url.DecodeFromChars(encoded);
            if (bytes.Length > MaximumPackageBytes || !encoded.SequenceEqual(Base64Url.EncodeToString(bytes))) throw Invalid();
            returned = true;
            return bytes;
        }
        catch (FormatException) { throw Invalid(); }
        finally
        {
            if (!returned && bytes is not null) CryptographicOperations.ZeroMemory(bytes);
        }
    }
    private static void CheckTextLength(string data)
    {
        if (data.Length > MaximumTextLength) throw Limit();
        if (data.Length <= 5) throw Invalid();
    }
    private static void CheckPayloadLength(int length) { if (length > MaximumPayloadBytes) throw Limit(); if (length == 0) throw Invalid(); }
    private static void ValidateKey(ReadOnlySpan<byte> key) { if (key.Length != 32) throw new ArgumentException("A 32-byte high-entropy key is required.", nameof(key)); }
    private static void ValidatePassword(ReadOnlySpan<char> password, bool creating)
    {
        if (password.Length > 1024 || password.Length < (creating ? 12 : 1))
            throw new ArgumentException("Passwords must contain 12–1024 characters when creating protection, and 1–1024 when unlocking.", nameof(password));
        try { _ = new UTF8Encoding(false, true).GetByteCount(password); }
        catch (EncoderFallbackException) { throw new ArgumentException("Password contains invalid Unicode.", nameof(password)); }
    }
    private static PasskeyDataException Invalid() => new(PasskeyDataError.InvalidData, "PasskeyData is invalid.");
    private static PasskeyDataException Version() => new(PasskeyDataError.UnsupportedVersion, "Unsupported PasskeyData version.");
    private static PasskeyDataException WrongProtection() => new(PasskeyDataError.WrongProtection, "PasskeyData does not use the requested protection format.");
    private static PasskeyDataException Authentication() => new(PasskeyDataError.AuthenticationFailed, "Unlock material or authenticated PasskeyData is incorrect.");
    private static PasskeyDataException Limit() => new(PasskeyDataError.ResourceLimitExceeded, "PasskeyData exceeds the supported size.");
}
