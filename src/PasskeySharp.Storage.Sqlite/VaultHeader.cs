using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace PasskeySharp.Storage.Sqlite;

internal sealed class VaultHeader
{
    internal const int Length = 120;
    internal byte[] Bytes { get; }
    internal int FormatVersion => BinaryPrimitives.ReadInt32BigEndian(Bytes.AsSpan(4, 4));
    internal byte[] VaultId => Bytes[8..24];
    internal long Generation => BinaryPrimitives.ReadInt64BigEndian(Bytes.AsSpan(36, 8));
    internal VaultKdfParameters Kdf => new()
    {
        MemoryKiB = BinaryPrimitives.ReadInt32BigEndian(Bytes.AsSpan(24, 4)),
        Iterations = BinaryPrimitives.ReadInt32BigEndian(Bytes.AsSpan(28, 4)),
        Parallelism = BinaryPrimitives.ReadInt32BigEndian(Bytes.AsSpan(32, 4))
    };

    internal VaultHeader(byte[] bytes)
    {
        if (bytes.Length != Length || !bytes.AsSpan(0, 4).SequenceEqual("PKSV"u8)
            || BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(4, 4)) is not (1 or 2)
            || BinaryPrimitives.ReadInt64BigEndian(bytes.AsSpan(36, 8)) < 1)
            throw Invalid();
        Bytes = (byte[])bytes.Clone();
        Kdf.Validate(); // Must happen before accepting attacker-controlled KDF costs.
    }

    internal static VaultHeader Wrap(ReadOnlySpan<byte> key, ReadOnlySpan<char> password, VaultKdfParameters parameters,
        byte[]? vaultId = null, long generation = 1, int formatVersion = 2)
    {
        if (formatVersion is not (1 or 2)) throw Invalid();
        parameters.Validate();
        ValidatePassword(password, creating: true);
        var bytes = new byte[Length];
        "PKSV"u8.CopyTo(bytes);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(4), formatVersion);
        (vaultId ?? RandomNumberGenerator.GetBytes(16)).CopyTo(bytes, 8);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(24), parameters.MemoryKiB);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(28), parameters.Iterations);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(32), parameters.Parallelism);
        BinaryPrimitives.WriteInt64BigEndian(bytes.AsSpan(36), generation);
        RandomNumberGenerator.Fill(bytes.AsSpan(44, 16));
        RandomNumberGenerator.Fill(bytes.AsSpan(60, 12));
        var derived = Derive(password, bytes.AsSpan(44, 16), parameters);
        try
        {
            using var cipher = new AesGcm(derived, 16);
            cipher.Encrypt(bytes.AsSpan(60, 12), key, bytes.AsSpan(72, 32), bytes.AsSpan(104, 16), bytes.AsSpan(0, 60));
            return new VaultHeader(bytes);
        }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }

    internal byte[] Unwrap(ReadOnlySpan<char> password)
    {
        ValidatePassword(password, creating: false);
        var derived = Derive(password, Bytes.AsSpan(44, 16), Kdf);
        var key = new byte[32];
        try
        {
            using var cipher = new AesGcm(derived, 16);
            cipher.Decrypt(Bytes.AsSpan(60, 12), Bytes.AsSpan(72, 32), Bytes.AsSpan(104, 16), key, Bytes.AsSpan(0, 60));
            return key;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new VaultException(VaultError.AuthenticationFailed, "Vault password or authenticated header is invalid.");
        }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }

    internal static byte[] Derive(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt, VaultKdfParameters parameters)
    {
        var encoding = new UTF8Encoding(false, true);
        byte[] input;
        try { input = new byte[encoding.GetByteCount(password)]; encoding.GetBytes(password, input); }
        catch (EncoderFallbackException) { throw new VaultException(VaultError.AuthenticationFailed, "Invalid password encoding."); }
        var builder = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13).WithMemoryAsKB(parameters.MemoryKiB)
            .WithIterations(parameters.Iterations).WithParallelism(parameters.Parallelism).WithSalt(salt.ToArray());
        var settings = builder.Build();
        var output = new byte[32];
        try
        {
            var generator = new Argon2BytesGenerator();
            generator.Init(settings);
            generator.GenerateBytes(input, output);
            return output;
        }
        catch { CryptographicOperations.ZeroMemory(output); throw; }
        finally { CryptographicOperations.ZeroMemory(input); settings.Clear(); builder.Clear(); }
    }

    internal static void ValidatePassword(ReadOnlySpan<char> password, bool creating)
    {
        if (password.Length > 1024 || password.Length < (creating ? 12 : 1))
            throw new VaultException(creating ? VaultError.InvalidFormat : VaultError.AuthenticationFailed,
                creating ? "New vault passwords must contain 12–1024 characters." : "Vault password is invalid.");
    }
    internal static VaultException Invalid() => new(VaultError.InvalidFormat, "Vault file or authenticated data is invalid.");
}
