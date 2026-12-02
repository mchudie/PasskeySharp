using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;

namespace PasskeySharp.Core;

/// <summary>Opaque authenticated ciphertext for storage; never a plaintext private-key export.</summary>
public sealed class ProtectedCredential
{
    private readonly byte[] _metadata;
    private readonly byte[] _secret;
    /// <summary>Copies a stored metadata envelope and private-key envelope with bounded lengths.</summary>
    public ProtectedCredential(ReadOnlySpan<byte> metadata, ReadOnlySpan<byte> secret)
    {
        CredentialProtection.ValidateEnvelope(metadata, 4096);
        CredentialProtection.ValidateEnvelope(secret, 4096);
        _metadata = metadata.ToArray();
        _secret = secret.ToArray();
    }
    /// <summary>A copy of the encrypted metadata envelope.</summary>
    public byte[] Metadata => (byte[])_metadata.Clone();
    /// <summary>A copy of the encrypted PKCS#8 envelope, bound to this metadata ciphertext.</summary>
    public byte[] Secret => (byte[])_secret.Clone();
}

internal static class CredentialProtection
{
    private const int Overhead = 29; // version + 96-bit nonce + 128-bit tag
    internal static void ValidateEnvelope(ReadOnlySpan<byte> value, int maximum)
    {
        if (value.Length < Overhead || value.Length > maximum + Overhead || value[0] != 1)
            throw Invalid();
    }

    private static byte[] Aad(string purpose, ReadOnlySpan<byte> context, ReadOnlySpan<byte> metadata = default)
    {
        if (context.Length is < 1 or > 1024) throw new ArgumentException("A nonempty bounded storage context is required.", nameof(context));
        var prefix = Encoding.UTF8.GetBytes("PasskeySharp.Credential.v1/" + purpose + "\0");
        return [.. prefix, .. context, .. metadata];
    }

    internal static byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> context,
        string purpose, ReadOnlySpan<byte> metadataHash = default)
    {
        if (key.Length != 32) throw new ArgumentException("A 256-bit protection key is required.", nameof(key));
        var output = new byte[Overhead + plaintext.Length];
        output[0] = 1;
        RandomNumberGenerator.Fill(output.AsSpan(1, 12));
        using var cipher = new AesGcm(key, 16);
        cipher.Encrypt(output.AsSpan(1, 12), plaintext, output.AsSpan(Overhead), output.AsSpan(13, 16), Aad(purpose, context, metadataHash));
        return output;
    }

    internal static byte[] Decrypt(ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> key, ReadOnlySpan<byte> context,
        string purpose, int maximum, ReadOnlySpan<byte> metadataHash = default)
    {
        ValidateEnvelope(envelope, maximum);
        if (key.Length != 32) throw new ArgumentException("A 256-bit protection key is required.", nameof(key));
        var plaintext = new byte[envelope.Length - Overhead];
        try
        {
            using var cipher = new AesGcm(key, 16);
            cipher.Decrypt(envelope.Slice(1, 12), envelope[Overhead..], envelope.Slice(13, 16), plaintext, Aad(purpose, context, metadataHash));
            return plaintext;
        }
        catch (CryptographicException) { CryptographicOperations.ZeroMemory(plaintext); throw Invalid(); }
    }

    internal static byte[] EncodeMetadata(CredentialInfo info)
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartArray(11);
        writer.WriteInt32(2);
        writer.WriteByteString(Validation.CredentialId(info.Id));
        writer.WriteTextString(info.RpId);
        writer.WriteByteString(info.User.UserHandle);
        writer.WriteTextString(info.User.Name);
        writer.WriteTextString(info.User.DisplayName);
        writer.WriteBoolean(info.Discoverable);
        writer.WriteInt32(info.Algorithm);
        writer.WriteBoolean(info.BackupEligible);
        writer.WriteBoolean(info.BackupState);
        writer.WriteUInt32(0);
        writer.WriteEndArray();
        return writer.Encode();
    }

    internal static CredentialInfo DecodeMetadata(byte[] plaintext)
    {
        try
        {
            var reader = new CborReader(plaintext, CborConformanceMode.Ctap2Canonical);
            if (reader.ReadStartArray() != 11) throw Invalid();
            var version = reader.ReadInt32();
            if (version is not (1 or 2)) throw Invalid();
            var id = System.Buffers.Text.Base64Url.EncodeToString(reader.ReadByteString());
            var rp = reader.ReadTextString();
            var handle = reader.ReadByteString();
            var name = reader.ReadTextString();
            var display = reader.ReadTextString();
            var discoverable = reader.ReadBoolean();
            var algorithm = reader.ReadInt32();
            if (!reader.ReadBoolean()) throw Invalid(); // This profile has permanently BE=1.
            var backedUp = reader.ReadBoolean();
            if (reader.ReadUInt32() != 0 || (version == 1 && (algorithm != -7 || backedUp))) throw Invalid();
            reader.ReadEndArray();
            if (reader.BytesRemaining != 0) throw Invalid();
            return new CredentialInfo(id, rp, new PasskeyUser(handle, name, display), discoverable, algorithm, backedUp);
        }
        catch (Exception error) when (error is CborContentException or InvalidOperationException or ArgumentException or OverflowException or PasskeyException)
        { throw Invalid(); }
    }

    internal static PasskeyException Invalid() => new(PasskeyError.InvalidCredential, "Protected credential is invalid or failed authentication.");
}
