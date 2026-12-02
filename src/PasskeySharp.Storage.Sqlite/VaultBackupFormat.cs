using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using PasskeySharp.Core;

namespace PasskeySharp.Storage.Sqlite;

// Format v1: PKSB | version:u32 | bodyLength:u32 | wrapped random backup key (120) | CBOR ciphertext records | HMAC-SHA256.
// Per-record AES-GCM protects keys AND metadata. The domain-separated MAC authenticates the entire manifest before parsing.
internal static class VaultBackupFormat
{
    internal const int MaximumBytes = 64 * 1024 * 1024;
    private const int PrefixLength = 12 + VaultHeader.Length;
    internal static byte[] Encode(IReadOnlyList<CredentialSource> sources, char[] password, VaultKdfParameters kdf, CancellationToken token)
    {
        if (sources.Count > VaultDatabase.MaximumRecords) throw VaultHeader.Invalid();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var header = VaultHeader.Wrap(key, password, kdf, cancellationToken: token);
            var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
            writer.WriteStartArray(sources.Count);
            for (var i = 0; i < sources.Count; i++)
            {
                token.ThrowIfCancellationRequested();
                using var backedUp = sources[i].WithBackupState(true);
                var encrypted = backedUp.ProtectForStorage(key, Context(header.VaultId, i));
                writer.WriteStartArray(2); writer.WriteByteString(encrypted.Metadata); writer.WriteByteString(encrypted.Secret); writer.WriteEndArray();
            }
            writer.WriteEndArray();
            var body = writer.Encode();
            if (body.Length > MaximumBytes - PrefixLength - 32) throw VaultHeader.Invalid();
            var file = new byte[PrefixLength + body.Length + 32];
            "PKSB"u8.CopyTo(file);
            BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(4), 1);
            BinaryPrimitives.WriteInt32BigEndian(file.AsSpan(8), body.Length);
            header.Bytes.CopyTo(file, 12); body.CopyTo(file, PrefixLength);
            Mac(key, header.VaultId, file.AsSpan(0, file.Length - 32)).CopyTo(file, file.Length - 32);
            return file;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal static List<CredentialSource> Decode(byte[] file, char[] password, CancellationToken token)
    {
        if (file.Length is < PrefixLength + 33 or > MaximumBytes || !file.AsSpan(0, 4).SequenceEqual("PKSB"u8)
            || BinaryPrimitives.ReadInt32BigEndian(file.AsSpan(4)) != 1
            || BinaryPrimitives.ReadInt32BigEndian(file.AsSpan(8)) != file.Length - PrefixLength - 32) throw VaultHeader.Invalid();
        var header = new VaultHeader(file.AsSpan(12, VaultHeader.Length).ToArray());
        if (header.FormatVersion != 2) throw VaultHeader.Invalid();
        var key = header.Unwrap(password, token);
        var sources = new List<CredentialSource>();
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(Mac(key, header.VaultId, file.AsSpan(0, file.Length - 32)), file.AsSpan(file.Length - 32)))
                throw VaultHeader.Invalid();
            var reader = new CborReader(file.AsMemory(PrefixLength, file.Length - PrefixLength - 32), CborConformanceMode.Ctap2Canonical);
            var count = reader.ReadStartArray();
            if (count is null or < 0 or > VaultDatabase.MaximumRecords) throw VaultHeader.Invalid();
            var ids = new HashSet<string>(StringComparer.Ordinal);
            for (var i = 0; i < count; i++)
            {
                token.ThrowIfCancellationRequested();
                if (reader.ReadStartArray() != 2) throw VaultHeader.Invalid();
                var encrypted = new ProtectedCredential(reader.ReadByteString(), reader.ReadByteString()); reader.ReadEndArray();
                var source = CredentialSource.FromProtectedStorage(encrypted, key, Context(header.VaultId, i));
                sources.Add(source);
                if (!ids.Add(source.Info.Id) || !source.Info.BackupState) throw VaultHeader.Invalid();
            }
            reader.ReadEndArray();
            if (reader.BytesRemaining != 0) throw VaultHeader.Invalid();
            return sources;
        }
        catch (Exception error) when (error is CborContentException or PasskeyException or InvalidOperationException or ArgumentException or OverflowException)
        {
            foreach (var source in sources) source.Dispose();
            throw VaultHeader.Invalid();
        }
        catch { foreach (var source in sources) source.Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static byte[] Mac(byte[] key, byte[] id, ReadOnlySpan<byte> bytes)
    {
        var macKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, key, 32, id, "PasskeySharp.Backup.Manifest.v1"u8.ToArray());
        try { return HMACSHA256.HashData(macKey, bytes); }
        finally { CryptographicOperations.ZeroMemory(macKey); }
    }
    private static byte[] Context(byte[] id, int index)
    {
        var number = new byte[4]; BinaryPrimitives.WriteInt32BigEndian(number, index);
        return [.. "PasskeySharp.Backup.Record.v1\0"u8, .. id, .. number];
    }
}
